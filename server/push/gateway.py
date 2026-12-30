"""Wakes a phone when a private message waits for it on the relay.

A sender's app publishes, next to the encrypted message, a "wake" event (kind
24302) that names only the recipient's public key. This service listens for
those events on the project's relay and asks Apple or Firebase to wake the
devices registered for that key. It never sees who wrote or what.

It stores, for each device that turned pushes on: the push token, the public
key, the platform and the day of the last registration. Nothing about messages
is stored or logged.
"""
import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field

import aiohttp
import httpx
from aiohttp import web
from coincurve import PublicKeyXOnly
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import service_account

WAKE_KIND = 24302
REGISTRATION_KIND = 24303
NETWORK_TAG = ["y", "1"]
MAX_CLOCK_SKEW = 600
MAX_DEVICES_PER_KEY = 5
DAY = 86400
# The apps register again at least once a week; a silent device is forgotten.
FORGET_AFTER_DAYS = 60

PLATFORM_IOS = "ios"
PLATFORM_ANDROID = "android"
PLATFORMS = {PLATFORM_IOS, PLATFORM_ANDROID}

APNS_URLS = {
    "production": "https://api.push.apple.com",
    "development": "https://api.sandbox.push.apple.com",
}
FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
log = logging.getLogger("push")


class Rejected(Exception):
    pass


def verify_event(event):
    """Checks id and signature of a Nostr event (NIP-01)."""
    try:
        serialized = json.dumps(
            [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
            separators=(",", ":"), ensure_ascii=False,
        ).encode()
        digest = hashlib.sha256(serialized).digest()
        valid = digest.hex() == event["id"] and PublicKeyXOnly(
            bytes.fromhex(event["pubkey"])
        ).verify(bytes.fromhex(event["sig"]), digest)
    except (KeyError, TypeError, ValueError) as error:
        raise Rejected("malformed event") from error
    if not valid:
        raise Rejected("bad signature")


def is_ios_token(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64,200}", value) is not None


def is_fcm_token(value):
    return isinstance(value, str) and 20 <= len(value) <= 4096 and re.fullmatch(r"[A-Za-z0-9_:-]+", value) is not None


def parse_registration(event, domain, now):
    """Returns (token, environment, platform, public key) of a valid registration.

    The signature proves that the device owns the key. Without it anyone could
    learn when a stranger receives messages.
    """
    if not isinstance(event, dict):
        raise Rejected("malformed event")
    verify_event(event)
    if event["kind"] != REGISTRATION_KIND or NETWORK_TAG not in event["tags"]:
        raise Rejected("not a registration")
    if ["relay", domain] not in event["tags"]:
        raise Rejected("meant for another server")
    if abs(now - event["created_at"]) > MAX_CLOCK_SKEW:
        raise Rejected("too old or from the future")
    try:
        content = json.loads(event["content"])
        token = content["token"]
        environment = content["environment"]
        platform = content.get("platform", PLATFORM_IOS)
    except (ValueError, KeyError, TypeError) as error:
        raise Rejected("malformed content") from error
    if platform not in PLATFORMS:
        raise Rejected("malformed content")
    if platform == PLATFORM_IOS:
        if environment not in APNS_URLS or not is_ios_token(token):
            raise Rejected("malformed content")
        return token.lower(), environment, platform, event["pubkey"]
    if environment not in APNS_URLS:
        raise Rejected("malformed content")
    if not is_fcm_token(token):
        raise Rejected("malformed content")
    return token, environment, platform, event["pubkey"]


class Devices:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS devices ("
            "token TEXT PRIMARY KEY, environment TEXT NOT NULL, pubkey TEXT NOT NULL, "
            "day INTEGER NOT NULL, platform TEXT NOT NULL DEFAULT 'ios')"
        )
        self._ensure_platform_column()
        self.db.execute("CREATE INDEX IF NOT EXISTS by_pubkey ON devices(pubkey)")
        self.db.execute("PRAGMA secure_delete = ON")

    def _ensure_platform_column(self):
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(devices)")}
        if "platform" not in columns:
            self.db.execute(
                f"ALTER TABLE devices ADD COLUMN platform TEXT NOT NULL DEFAULT '{PLATFORM_IOS}'"
            )
            self.db.commit()

    def add(self, token, environment, platform, pubkey, now):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO devices VALUES (?, ?, ?, ?, ?)",
                (token, environment, pubkey, int(now // DAY), platform),
            )
            self.db.execute(
                "DELETE FROM devices WHERE pubkey = ? AND token NOT IN "
                "(SELECT token FROM devices WHERE pubkey = ? ORDER BY day DESC, rowid DESC LIMIT ?)",
                (pubkey, pubkey, MAX_DEVICES_PER_KEY),
            )

    def remove(self, token):
        with self.db:
            self.db.execute("DELETE FROM devices WHERE token = ?", (token,))

    def forget_silent(self, now):
        with self.db:
            self.db.execute("DELETE FROM devices WHERE day < ?", (int(now // DAY) - FORGET_AFTER_DAYS,))

    def of(self, pubkey):
        return self.db.execute(
            "SELECT token, environment, platform FROM devices WHERE pubkey = ?", (pubkey,)
        ).fetchall()


@dataclass
class Limiter:
    """One push per device in [interval] seconds and [per_day] in a day.

    A wake that comes too early is dropped: the notification is already there.
    """
    interval: int = 20
    per_day: int = 200
    seen: dict = field(default_factory=dict)

    def allows(self, token, now):
        last, day, count = self.seen.get(token, (0, 0, 0))
        today = int(now // DAY)
        if day != today:
            count = 0
        if now - last < self.interval or count >= self.per_day:
            return False
        self.seen[token] = (now, today, count + 1)
        return True

    def prune(self, now):
        self.seen = {t: v for t, v in self.seen.items() if now - v[0] < DAY}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def fcm_payload(token):
    """High-priority data-only wake; no notification body or sender metadata."""
    return {
        "message": {
            "token": token,
            "android": {"priority": "HIGH"},
            "data": {"wake": "1"},
        }
    }


def fcm_token_is_dead(status_code, body):
    """True when Firebase says the registration token should be removed."""
    if status_code == 404:
        return True
    if status_code != 400:
        return False
    try:
        error = body.get("error", {})
    except AttributeError:
        return False
    for detail in error.get("details") or []:
        if detail.get("errorCode") in ("UNREGISTERED", "INVALID_ARGUMENT"):
            return True
    message = (error.get("message") or "").upper()
    return "INVALID_ARGUMENT" in message or "UNREGISTERED" in message


class Apns:
    PAYLOAD = {
        "aps": {
            "alert": {"loc-key": "You have a new message"},
            "sound": "default",
            "thread-id": "push",
        }
    }

    def __init__(self, key_pem, key_id, team_id, topic, urls=APNS_URLS):
        self.key = serialization.load_pem_private_key(key_pem, password=None)
        self.key_id, self.team_id, self.topic, self.urls = key_id, team_id, topic, urls
        self.http = httpx.AsyncClient(http2=True, timeout=15)
        self.jwt, self.jwt_time = None, 0

    def authorization(self, now):
        # Apple wants a token no older than an hour and not renewed too often.
        if self.jwt is None or now - self.jwt_time > 2400:
            head = b64url(json.dumps({"alg": "ES256", "kid": self.key_id}).encode())
            body = b64url(json.dumps({"iss": self.team_id, "iat": int(now)}).encode())
            r, s = decode_dss_signature(self.key.sign(f"{head}.{body}".encode(), ECDSA(hashes.SHA256())))
            signature = b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
            self.jwt, self.jwt_time = f"{head}.{body}.{signature}", now
        return f"bearer {self.jwt}"

    async def send(self, token, environment, platform, now):
        """Returns False when the token no longer works."""
        del platform
        response = await self.http.post(
            f"{self.urls[environment]}/3/device/{token}",
            json=self.PAYLOAD,
            headers={
                "authorization": self.authorization(now),
                "apns-topic": self.topic,
                "apns-push-type": "alert",
                "apns-priority": "10",
                "apns-expiration": str(int(now) + DAY),
                "apns-collapse-id": "message",
            },
        )
        if response.status_code == 200:
            return True
        try:
            reason = response.json().get("reason")
        except ValueError:
            reason = None
        log.warning("Apple refused a push: %s %s", response.status_code, reason)
        return not (response.status_code == 410 or reason in ("BadDeviceToken", "DeviceTokenNotForTopic"))


class Fcm:
    def __init__(self, credentials, project_id, http=None):
        self.credentials = credentials
        self.project_id = project_id
        self.http = http or httpx.AsyncClient(timeout=15)
        self.url = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"

    def access_token(self):
        if not self.credentials.valid:
            self.credentials.refresh(GoogleAuthRequest())
        return self.credentials.token

    async def send(self, token, environment, platform, now):
        """Returns False when the token no longer works."""
        del environment, now
        if platform != PLATFORM_ANDROID:
            return True
        response = await self.http.post(
            self.url,
            json=fcm_payload(token),
            headers={"Authorization": f"Bearer {self.access_token()}"},
        )
        if response.status_code == 200:
            return True
        try:
            body = response.json()
        except ValueError:
            body = {}
        log.warning("Firebase refused a push: %s %s", response.status_code, body.get("error", {}).get("status"))
        return not fcm_token_is_dead(response.status_code, body)


class PushRouter:
    def __init__(self, apns, fcm=None):
        self.apns = apns
        self.fcm = fcm

    async def send(self, token, environment, platform, now):
        if platform == PLATFORM_ANDROID:
            if self.fcm is None:
                return True
            return await self.fcm.send(token, environment, platform, now)
        return await self.apns.send(token, environment, platform, now)


class Gateway:
    def __init__(self, devices, sender, domain, relay_url, clock=time.time, android_push=False):
        self.devices, self.sender = devices, sender
        self.domain, self.relay_url, self.clock = domain, relay_url, clock
        self.android_push = android_push
        self.limiter = Limiter()

    async def register(self, request):
        try:
            token, environment, platform, pubkey = parse_registration(
                await read_json(request), self.domain, self.clock()
            )
        except Rejected as error:
            return web.json_response({"error": str(error)}, status=400)
        if platform == PLATFORM_ANDROID and not self.android_push:
            return web.json_response({"error": "android push not configured"}, status=503)
        self.devices.add(token, environment, platform, pubkey, self.clock())
        return web.Response(status=204)

    async def unregister(self, request):
        """Knowing the token is enough, so a wiped device needs no key for it."""
        try:
            body = await read_json(request)
            token = body.get("token")
        except Rejected:
            token = None
        except AttributeError:
            token = None
        if not is_ios_token(token) and not is_fcm_token(token):
            return web.json_response({"error": "malformed token"}, status=400)
        normalized = token.lower() if is_ios_token(token) else token
        self.devices.remove(normalized)
        return web.Response(status=204)

    async def wake(self, event):
        for tag in event["tags"]:
            if len(tag) >= 2 and tag[0] == "p":
                for token, environment, platform in self.devices.of(tag[1]):
                    now = self.clock()
                    if not self.limiter.allows(token, now):
                        continue
                    try:
                        if not await self.sender.send(token, environment, platform, now):
                            self.devices.remove(token)
                    except httpx.HTTPError as error:
                        log.warning("push provider is unreachable: %s", type(error).__name__)
                return  # one recipient per event

    async def listen(self):
        async with aiohttp.ClientSession() as session:
            while True:
                try:
                    async with session.ws_connect(self.relay_url, heartbeat=30) as socket:
                        await socket.send_json(
                            ["REQ", "wake", {"kinds": [WAKE_KIND], "#y": ["1"], "limit": 0}]
                        )
                        log.info("listening to the relay")
                        tasks = set()
                        async for message in socket:
                            if message.type is not aiohttp.WSMsgType.TEXT:
                                break
                            data = json.loads(message.data)
                            if data[0] == "EVENT" and len(tasks) < 1000:
                                task = asyncio.create_task(self.wake(data[2]))
                                tasks.add(task)
                                task.add_done_callback(tasks.discard)
                            elif data[0] == "CLOSED":
                                break
                except (aiohttp.ClientError, OSError) as error:
                    log.warning("relay is unreachable: %s", type(error).__name__)
                await asyncio.sleep(5)

    async def tidy(self):
        while True:
            self.devices.forget_silent(self.clock())
            self.limiter.prune(self.clock())
            await asyncio.sleep(3600)

    def app(self):
        app = web.Application(client_max_size=4096)
        app.router.add_post("/push/register", self.register)
        app.router.add_post("/push/unregister", self.unregister)

        async def background(app):
            tasks = [asyncio.create_task(self.listen()), asyncio.create_task(self.tidy())]
            yield
            for task in tasks:
                task.cancel()

        app.cleanup_ctx.append(background)
        return app


async def read_json(request):
    try:
        return await request.json()
    except ValueError as error:
        raise Rejected("not JSON") from error


def load_fcm(path, project_id_env):
    if not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path, encoding="utf-8") as file:
            info = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        log.warning("FCM service account unreadable: %s", type(error).__name__)
        return None
    project_id = project_id_env or info.get("project_id")
    if not project_id:
        raise SystemExit("FCM service account has no project_id; set FCM_PROJECT_ID")
    credentials = service_account.Credentials.from_service_account_file(path, scopes=[FCM_SCOPE])
    return Fcm(credentials, project_id)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its lines contain tokens
    env = os.environ
    urls = APNS_URLS
    if test_url := env.get("APNS_TEST_URL"):
        urls = {name: test_url for name in APNS_URLS}
    with open(env.get("APNS_KEY_FILE", "/run/secrets/apns_key"), "rb") as file:
        apns = Apns(
            file.read(), env["APNS_KEY_ID"], env["APNS_TEAM_ID"], env["APNS_TOPIC"], urls
        )
    fcm_path = env.get("FCM_SERVICE_ACCOUNT_FILE", "/run/secrets/fcm_service_account")
    fcm = load_fcm(fcm_path, env.get("FCM_PROJECT_ID"))
    if fcm:
        log.info("android push enabled (FCM HTTP v1)")
    sender = PushRouter(apns, fcm)
    gateway = Gateway(
        Devices(env.get("DATABASE", "/data/devices.db")),
        sender,
        env["RELAY_DOMAIN"],
        env.get("RELAY_URL", "ws://relay:7777"),
        android_push=fcm is not None,
    )
    web.run_app(gateway.app(), port=8080, access_log=None, print=None)


if __name__ == "__main__":
    main()
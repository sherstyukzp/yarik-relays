"""Wakes a phone when a private message waits for it on the relay.

A sender's app publishes, next to the encrypted message, a "wake" event (kind
24302) that names only the recipient's public key. This service listens for
those events on the project's relay and asks Apple to show a fixed text on the
devices registered for that key. It never sees who wrote or what.

It stores, for each device that turned pushes on: the push token, the public
key and the day of the last registration. Nothing about messages is stored or
logged.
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

WAKE_KIND = 24302
REGISTRATION_KIND = 24303
NETWORK_TAG = ["y", "1"]
MAX_CLOCK_SKEW = 600
MAX_DEVICES_PER_KEY = 5
DAY = 86400
# The apps register again at least once a week; a silent device is forgotten.
FORGET_AFTER_DAYS = 60

APNS_URLS = {
    "production": "https://api.push.apple.com",
    "development": "https://api.sandbox.push.apple.com",
}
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


def parse_registration(event, domain, now):
    """Returns (token, environment, public key) of a valid registration.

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
        token, environment = content["token"], content["environment"]
    except (ValueError, KeyError, TypeError) as error:
        raise Rejected("malformed content") from error
    if environment not in APNS_URLS or not is_token(token):
        raise Rejected("malformed content")
    return token.lower(), environment, event["pubkey"]


def is_token(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64,200}", value) is not None


class Devices:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS devices ("
            "token TEXT PRIMARY KEY, environment TEXT NOT NULL, pubkey TEXT NOT NULL, day INTEGER NOT NULL)"
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS by_pubkey ON devices(pubkey)")
        self.db.execute("PRAGMA secure_delete = ON")

    def add(self, token, environment, pubkey, now):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO devices VALUES (?, ?, ?, ?)",
                (token, environment, pubkey, int(now // DAY)),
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
            "SELECT token, environment FROM devices WHERE pubkey = ?", (pubkey,)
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

    async def send(self, token, environment, now):
        """Returns False when the token no longer works."""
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


class Gateway:
    def __init__(self, devices, sender, domain, relay_url, clock=time.time):
        self.devices, self.sender = devices, sender
        self.domain, self.relay_url, self.clock = domain, relay_url, clock
        self.limiter = Limiter()

    async def register(self, request):
        try:
            token, environment, pubkey = parse_registration(await read_json(request), self.domain, self.clock())
        except Rejected as error:
            return web.json_response({"error": str(error)}, status=400)
        self.devices.add(token, environment, pubkey, self.clock())
        return web.Response(status=204)

    async def unregister(self, request):
        """Knowing the token is enough, so a wiped device needs no key for it."""
        try:
            token = (await read_json(request)).get("token")
        except (Rejected, AttributeError):
            token = None
        if not is_token(token):
            return web.json_response({"error": "malformed token"}, status=400)
        self.devices.remove(token.lower())
        return web.Response(status=204)

    async def wake(self, event):
        for tag in event["tags"]:
            if len(tag) >= 2 and tag[0] == "p":
                for token, environment in self.devices.of(tag[1]):
                    now = self.clock()
                    if not self.limiter.allows(token, now):
                        continue
                    try:
                        if not await self.sender.send(token, environment, now):
                            self.devices.remove(token)
                    except httpx.HTTPError as error:
                        log.warning("Apple is unreachable: %s", type(error).__name__)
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


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its lines contain tokens
    environment = os.environ
    urls = APNS_URLS
    if test_url := environment.get("APNS_TEST_URL"):
        urls = {name: test_url for name in APNS_URLS}
    with open(environment.get("APNS_KEY_FILE", "/run/secrets/apns_key"), "rb") as file:
        sender = Apns(
            file.read(), environment["APNS_KEY_ID"], environment["APNS_TEAM_ID"], environment["APNS_TOPIC"], urls
        )
    gateway = Gateway(
        Devices(environment.get("DATABASE", "/data/devices.db")), sender,
        environment["RELAY_DOMAIN"], environment.get("RELAY_URL", "ws://relay:7777"),
    )
    web.run_app(gateway.app(), port=8080, access_log=None, print=None)


if __name__ == "__main__":
    main()

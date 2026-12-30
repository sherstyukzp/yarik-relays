"""python -m unittest, with the packages from requirements.txt. Synthetic data only."""
import hashlib
import json
import unittest
from unittest.mock import MagicMock

import coincurve
from aiohttp.test_utils import TestClient, TestServer

import gateway as g

NOW = 1_592_222_400
DOMAIN = "relay.example.com"
TOKEN = "ab" * 32
FCM_TOKEN = "e" * 32 + ":" + "f" * 140


def signed(key, kind=g.REGISTRATION_KIND, tags=None, content=None, created_at=NOW):
    event = {
        "pubkey": key.public_key.format()[1:].hex(), "created_at": created_at, "kind": kind,
        "tags": [["y", "1"], ["relay", DOMAIN]] if tags is None else tags,
        "content": json.dumps({"token": TOKEN, "environment": "production"}) if content is None else content,
    }
    fields = [0, event["pubkey"], created_at, kind, event["tags"], event["content"]]
    digest = hashlib.sha256(json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode()).digest()
    return event | {"id": digest.hex(), "sig": key.sign_schnorr(digest).hex()}


class Sender:
    def __init__(self, works=True):
        self.sent, self.works = [], works

    async def send(self, token, environment, platform, now):
        self.sent.append((token, platform))
        return self.works


class RegistrationTest(unittest.TestCase):
    def setUp(self):
        self.key = coincurve.PrivateKey()

    def refused(self, event):
        with self.assertRaises(g.Rejected):
            g.parse_registration(event, DOMAIN, NOW)

    def test_owner_of_the_key_registers(self):
        event = signed(self.key)
        self.assertEqual(
            g.parse_registration(event, DOMAIN, NOW),
            (TOKEN, "production", g.PLATFORM_IOS, event["pubkey"]),
        )

    def test_ios_platform_is_default(self):
        event = signed(self.key, content=json.dumps({"token": TOKEN, "environment": "production"}))
        parsed = g.parse_registration(event, DOMAIN, NOW)
        self.assertEqual(parsed[2], g.PLATFORM_IOS)

    def test_explicit_ios_platform(self):
        event = signed(
            self.key,
            content=json.dumps({"token": TOKEN, "environment": "development", "platform": "ios"}),
        )
        self.assertEqual(g.parse_registration(event, DOMAIN, NOW)[2], g.PLATFORM_IOS)

    def test_android_registration(self):
        event = signed(
            self.key,
            content=json.dumps(
                {"token": FCM_TOKEN, "environment": "production", "platform": "android"}
            ),
        )
        self.assertEqual(
            g.parse_registration(event, DOMAIN, NOW),
            (FCM_TOKEN, "production", g.PLATFORM_ANDROID, event["pubkey"]),
        )

    def test_bad_platform_refused(self):
        event = signed(
            self.key,
            content=json.dumps({"token": FCM_TOKEN, "environment": "production", "platform": "web"}),
        )
        self.refused(event)

    def test_nobody_registers_for_a_foreign_key(self):
        other = coincurve.PrivateKey().public_key.format()[1:].hex()
        self.refused(signed(self.key) | {"pubkey": other})
        self.refused(signed(self.key) | {"content": json.dumps({"token": "cd" * 32, "environment": "production"})})

    def test_replayed_foreign_and_malformed_registrations_are_refused(self):
        self.refused(signed(self.key, created_at=NOW - 3600))
        self.refused(signed(self.key, tags=[["y", "1"], ["relay", "other.example.com"]]))
        self.refused(signed(self.key, tags=[["relay", DOMAIN]]))
        self.refused(signed(self.key, kind=1))
        self.refused(signed(self.key, content="[]"))
        self.refused(signed(self.key, content=json.dumps({"token": "../x", "environment": "production"})))
        for junk in (None, [], {}, {"id": 1}):
            self.refused(junk)


class FcmPayloadTest(unittest.TestCase):
    def test_wake_data_message(self):
        payload = g.fcm_payload(FCM_TOKEN)
        self.assertEqual(payload["message"]["token"], FCM_TOKEN)
        self.assertEqual(payload["message"]["android"], {"priority": "HIGH"})
        self.assertEqual(payload["message"]["data"], {"wake": "1"})
        self.assertNotIn("notification", payload["message"])


class FcmTokenCleanupTest(unittest.TestCase):
    def test_unregistered_in_details(self):
        body = {"error": {"details": [{"errorCode": "UNREGISTERED"}]}}
        self.assertTrue(g.fcm_token_is_dead(400, body))

    def test_invalid_argument_in_details(self):
        body = {"error": {"details": [{"errorCode": "INVALID_ARGUMENT"}]}}
        self.assertTrue(g.fcm_token_is_dead(400, body))

    def test_not_found_status(self):
        self.assertTrue(g.fcm_token_is_dead(404, {}))

    def test_transient_errors_keep_token(self):
        body = {"error": {"status": "UNAVAILABLE"}}
        self.assertFalse(g.fcm_token_is_dead(503, body))


class FcmSendTest(unittest.IsolatedAsyncioTestCase):
    async def test_send_success(self):
        http = MagicMock()
        response = MagicMock()
        response.status_code = 200
        http.post = unittest.mock.AsyncMock(return_value=response)
        credentials = MagicMock(valid=True, token="tok")
        fcm = g.Fcm(credentials, "proj", http=http)
        self.assertTrue(await fcm.send(FCM_TOKEN, "production", g.PLATFORM_ANDROID, NOW))
        http.post.assert_called_once()
        call_kw = http.post.call_args
        self.assertIn("/projects/proj/messages:send", call_kw[0][0])
        self.assertEqual(call_kw[1]["json"], g.fcm_payload(FCM_TOKEN))

    async def test_send_drops_unregistered_token(self):
        http = MagicMock()
        response = MagicMock()
        response.status_code = 404
        response.json.return_value = {
            "error": {"details": [{"errorCode": "UNREGISTERED"}], "status": "NOT_FOUND"}
        }
        http.post = unittest.mock.AsyncMock(return_value=response)
        credentials = MagicMock(valid=True, token="tok")
        fcm = g.Fcm(credentials, "proj", http=http)
        self.assertFalse(await fcm.send(FCM_TOKEN, "production", g.PLATFORM_ANDROID, NOW))


class GatewayTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = NOW
        self.sender = Sender()
        self.devices = g.Devices(":memory:")
        self.gateway = g.Gateway(
            self.devices, self.sender, DOMAIN, "ws://unused", clock=lambda: self.now, android_push=True
        )

    async def test_wake_reaches_only_the_named_key_and_not_too_often(self):
        self.devices.add(TOKEN, "production", g.PLATFORM_IOS, "a", NOW)
        self.devices.add("cd" * 32, "production", g.PLATFORM_IOS, "b", NOW)
        wake = {"tags": [["p", "a"], ["y", "1"]]}
        await self.gateway.wake(wake)
        await self.gateway.wake(wake)
        self.assertEqual(self.sender.sent, [(TOKEN, g.PLATFORM_IOS)])
        self.now += 21
        await self.gateway.wake(wake)
        self.assertEqual(self.sender.sent, [(TOKEN, g.PLATFORM_IOS), (TOKEN, g.PLATFORM_IOS)])

    async def test_dead_and_silent_devices_are_forgotten(self):
        self.devices.add(TOKEN, "production", g.PLATFORM_IOS, "a", NOW)
        self.sender.works = False
        await self.gateway.wake({"tags": [["p", "a"]]})
        self.assertEqual(self.devices.of("a"), [])

        self.devices.add(TOKEN, "production", g.PLATFORM_IOS, "a", NOW)
        self.devices.forget_silent(NOW + 61 * g.DAY)
        self.assertEqual(self.devices.of("a"), [])

    async def test_a_device_belongs_to_one_key_and_a_key_has_few_devices(self):
        self.devices.add(TOKEN, "production", g.PLATFORM_IOS, "a", NOW)
        self.devices.add(TOKEN, "production", g.PLATFORM_IOS, "b", NOW)
        self.assertEqual(self.devices.of("a"), [])
        for index in range(10):
            self.devices.add(f"{index:064x}", "production", g.PLATFORM_IOS, "b", NOW + index * g.DAY)
        self.assertEqual(len(self.devices.of("b")), g.MAX_DEVICES_PER_KEY)

    async def test_http(self):
        self.gateway.listen = self.gateway.tidy  # no relay here
        async with TestClient(TestServer(self.gateway.app())) as client:
            event = signed(coincurve.PrivateKey())
            self.assertEqual((await client.post("/push/register", json=event)).status, 204)
            self.assertEqual(len(self.devices.of(event["pubkey"])), 1)
            self.assertEqual((await client.post("/push/register", data="junk")).status, 400)
            self.assertEqual((await client.post("/push/unregister", json=[])).status, 400)
            self.assertEqual((await client.post("/push/unregister", json={"token": TOKEN})).status, 204)
            self.assertEqual(self.devices.of(event["pubkey"]), [])

    async def test_android_registration_without_fcm_config(self):
        gateway = g.Gateway(
            self.devices, self.sender, DOMAIN, "ws://unused", clock=lambda: self.now, android_push=False
        )
        gateway.listen = gateway.tidy
        event = signed(
            coincurve.PrivateKey(),
            content=json.dumps(
                {"token": FCM_TOKEN, "environment": "production", "platform": "android"}
            ),
        )
        async with TestClient(TestServer(gateway.app())) as client:
            response = await client.post("/push/register", json=event)
            self.assertEqual(response.status, 503)


class LoadFcmTest(unittest.TestCase):
    def test_missing_file_returns_none(self):
        self.assertIsNone(g.load_fcm("/nonexistent/fcm.json", None))


if __name__ == "__main__":
    unittest.main()
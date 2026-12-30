# Yarik relay server

A [strfry](https://github.com/hoytech/strfry) relay for the Yarik apps, behind
Caddy, which obtains the TLS certificate. Nothing here is deployed yet.

## Start

Needs a Linux server with Docker, ports 80 and 443 open, and a domain whose DNS
record points to the server.

    cp .env.example .env    # put the real domain in RELAY_DOMAIN
    docker compose up -d --build

The first build compiles strfry. If it is killed for lack of memory, change
`make -j2` to `make -j1` in `strfry/Dockerfile`.

On a rented Ubuntu 24.04 server the same can happen without logging in: paste
`cloud-init.yaml`, with the real domain, into the user data field when creating
it. The build takes several minutes. Until the DNS record points to the server,
Caddy keeps retrying the certificate.

To update later, on the server:

    cd /opt/yarik-relays && git pull && cd server && docker compose up -d --build

## What it does

- Accepts only the event kinds that the apps publish (`strfry/yarik-policy.py`).
  A new kind in the apps has to be added there first.
- Deletes private envelopes and courier drops after 3 days, notes in places
  after 30 days, and place chat after an hour (`strfry/cleanup.sh`,
  `strfry/strfry.conf`).
- Keeps no access log. strfry sees only the proxy's address.

Private messages arrive already encrypted. Whoever runs the server can still
see the recipient's public key, the size and the time of each envelope, and
the text of place chats, which are public.

## Pushes

`push/` wakes iPhones and Android phones whose owners turned pushes on in the
app. It is off until the server has an APNs key (iOS). Android uses Firebase
Cloud Messaging (FCM HTTP v1) and is optional on top of that.

### iOS (required for the push service)

1. In the Apple Developer account create a key with "Apple Push Notifications
   service" and download the `.p8` file. Apple lets you download it only once.
2. Put it on the server as `secrets/apns.p8`, readable by everyone on the
   server (`chmod 644`), because the service runs as its own user. Never commit
   or send it.
3. Fill in `APNS_KEY_ID`, `APNS_TEAM_ID`, and optionally `APNS_TOPIC` (default
   `com.ukropsoft.Yarik`, the iOS bundle ID) in `.env`.
4. `docker compose --profile push up -d --build`

### Android (optional)

1. In the Firebase console for the Yarik Android app (`com.ukropsoft.yarik`),
   create a service account key (JSON) with permission to send FCM messages.
2. Put it on the server as `secrets/fcm-service-account.json` (never commit it).
3. Add to the `push` service in `compose.yaml` under `volumes`:

       - ./secrets/fcm-service-account.json:/run/secrets/fcm_service_account:ro

4. Optionally set `FCM_PROJECT_ID` in `.env` if the project id should not be
   read from the JSON file (`project_id` field).
5. Rebuild and restart the push container.

If the service account file is missing or empty, Android registrations are
rejected with HTTP 503 and iOS push behaves exactly as before.

### How it works

Next to an encrypted message, the sender's app publishes a "wake" event (kind
24302, signed with a one-time key) tagged with `["p", <recipient pubkey>]` and
`["y", "1"]`. The push gateway listens on the relay for those events.

When a recipient has registered a device token, the gateway asks Apple (iOS)
or Firebase (Android) to wake the device. iOS shows a generic alert keyed as
"You have a new message" (same text every time). Android receives a
high-priority **data-only** FCM message (no notification title/body and no
sender metadata); the app shows a local notification and/or connects to the
relay. Delivery confirmations send no wake.

### Push registration (kind 24303)

The app posts a signed Nostr registration event as JSON to
`https://<RELAY_DOMAIN>/push/register` (same host as the relay). Required tags:

- `["y", "1"]`
- `["relay", "<RELAY_DOMAIN>"]`

The event `content` is JSON:

**iOS** (default when `platform` is omitted):

```json
{
  "token": "<hex APNs device token>",
  "environment": "production",
  "platform": "ios"
}
```

Use `"environment": "development"` for debug builds (APNs sandbox).

**Android**:

```json
{
  "token": "<FCM registration token>",
  "environment": "production",
  "platform": "android"
}
```

`environment` must be `production` or `development` (FCM does not use separate
sandbox URLs; the field mirrors iOS for a uniform schema).

The signature must be from the user's main Nostr identity (`pubkey` on the
event). Unregister with `POST /push/unregister` and body `{"token":"<same token>"}`.

**FCM data payload** the Android app receives (no `notification` block):

```json
{
  "wake": "1"
}
```

Delivered with Android priority `HIGH` so the app can run in the background.

The service stores the push token, platform, public key and the day of the last
registration, and forgets a device after 60 silent days. So the server, and
Apple or Google at push time, learn that a device received a message, but not
from whom or what it says.

Tests: `cd push && pip install -r requirements.txt && python -m unittest`.

## Not covered

- There is no limit on how much one sender may publish. Watch the disk.
- Everything runs on one server. The apps should keep other relays as well.
- When upgrading strfry past 1.1.3, read the note about `restrictedReadKinds`
  in `strfry/strfry.conf` first, or private messages stop arriving.
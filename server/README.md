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

`push/` wakes iPhones whose owners turned pushes on in the app. It is off until
the server has an APNs key:

1. In the Apple Developer account create a key with "Apple Push Notifications
   service" and download the `.p8` file. Apple lets you download it only once.
2. Put it on the server as `secrets/apns.p8`, readable by everyone on the
   server (`chmod 644`), because the service runs as its own user. Never commit
   or send it.
3. Fill in `APNS_KEY_ID` and `APNS_TEAM_ID` in `.env`.
4. `docker compose --profile push up -d --build`

How it works: next to an encrypted message, the sender's app publishes a "wake"
event (kind 24302, signed with a one-time key) that names only the recipient's
public key. The service then asks Apple to show "You have a new message",
always the same text. Delivery confirmations send no wake.

The service stores the push token, the public key and the day of the last
registration, and forgets a device after 60 silent days. So the server, and
Apple through the time of a push, learn that a device received a message, but
not from whom or what it says. A registration needs a signature of that key.

Tests: `cd push && pip install -r requirements.txt && python -m unittest`.

## Not covered

- There is no limit on how much one sender may publish. Watch the disk.
- Everything runs on one server. The apps should keep other relays as well.
- When upgrading strfry past 1.1.3, read the note about `restrictedReadKinds`
  in `strfry/strfry.conf` first, or private messages stop arriving.

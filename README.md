# yarik-relays

Public relay data for the Yarik apps (iOS and Android). The setup of the project's
own relay is in [`server/`](server/README.md).

`online_relays_gps.csv` lists Nostr relays with approximate coordinates. The
apps use it to pick relays for geohash channels. They download it once a day
from:

https://raw.githubusercontent.com/sherstyukzp/yarik-relays/main/online_relays_gps.csv

## Rules

- This file is a published copy. The reviewed source of truth is
  `relays/online_relays_gps.csv` in the iOS repository, which imports upstream
  data through a validator PR. Copy it here byte-for-byte after that PR is
  merged. The Android bundled copy (`assets/nostr_relays.csv`) must match it too.
- Format: a CSV with the header `Relay URL,Latitude,Longitude` and one relay per
  row (`host[:port],lat,lon`). If any row is invalid, the apps reject the whole
  file and keep their previous list.
- Anyone who can push here can steer geohash traffic. Keep write access
  limited, protect `main`, and never commit anything other than reviewed data.

## Signature

`online_relays_gps.csv.sig` is an Ed25519 signature of the exact bytes of the
list, as one line of Base64. The apps carry the public key and ignore a list
without a matching signature, so access to this repository alone is not enough
to change their relays.

The private key is in the login keychain of the owner's Mac, in the item "Yarik
relay list signing key". After every change of the list, run on that Mac from
the root of this repository:

    swift tools/relay-list-key.swift sign
    swift tools/relay-list-key.swift verify

Commit the list and the signature together. Right after a push, GitHub may
serve one new and one old file for a few minutes; the apps keep their previous
list and try again later.

If the key is lost or leaked, make a new one and ship its public part in an app
update. Until then installed apps keep the list they have.

## Desktop versions

`desktop.json` tells Yarik for computers which version is the latest, and the
address, size and SHA-256 hash of each installer. The apps believe it only with
a signature by the same key. The `yarik-rust` repository makes the file for each
release. Publish the installers first, then run on the Mac with the key:

    swift tools/relay-list-key.swift sign desktop.json
    swift tools/relay-list-key.swift verify desktop.json

Commit `desktop.json` and `desktop.json.sig` together.

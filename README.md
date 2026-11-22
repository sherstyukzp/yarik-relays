# yarik-relays

Public relay data for the Yarik apps (iOS and Android).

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

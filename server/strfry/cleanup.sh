#!/bin/sh
# Deletes what the apps no longer ask for; strfry itself only honors
# expiration tags. Runs once an hour.
set -eu
DAY=86400
while true; do
    # Private envelopes and courier drops: the apps look one day back.
    strfry delete --age=$((3 * DAY)) --filter='{"kinds":[1059,4301]}'
    # Notes in places and deletion requests.
    strfry delete --age=$((30 * DAY)) --filter='{"kinds":[4300,5]}'
    sleep 3600
done

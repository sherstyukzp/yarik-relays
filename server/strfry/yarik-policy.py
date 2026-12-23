#!/usr/bin/env python3
"""strfry write policy: only events that the Yarik apps publish.

Kinds and the network tag come from docs/PROTOCOL_CONSTANTS.md in the app
repositories. This keeps other Nostr traffic out; it does not prove that an
event comes from a real app.
"""
import json
import sys

TAGGED_KINDS = {24300, 24301, 24302, 4300, 4301}  # place chat, presence, wake, notes, courier
PRIVATE_ENVELOPE = 1059
DELETION = 5


def allowed(event):
    kind = event["kind"]
    if kind == PRIVATE_ENVELOPE:
        return event["content"].startswith("v2:")  # standard NIP-44 has no such prefix
    if kind in TAGGED_KINDS:
        return ["y", "1"] in event["tags"]
    return kind == DELETION


def main():
    for line in sys.stdin:
        request = json.loads(line)
        event = request["event"]
        answer = {"id": event["id"], "action": "accept"}
        if not allowed(event):
            answer.update(action="reject", msg="blocked: only Yarik events")
        print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()

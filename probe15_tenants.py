#!/usr/bin/env python3
"""Find exact tenant keys for the target units (keys may differ from display names)."""
import json

d = json.load(open("tenants_dump.json"))
items = d["tenants"]["items"] if isinstance(d.get("tenants"), dict) else d

WANT = ["126", "212", "365", "381", "281", "59", "384", "231"]
hits = []
for key, name in items.items():
    num = key.split("WAYPOINT")[0].split("TRANSPORT")[0].split("LODESTAR")[0] \
        .split("BALLAST")[0].split("MANAGEMENT")[0] if isinstance(key, str) else None
    if any(num == w for w in WANT):
        hits.append((key, name))
for key, name in sorted(hits):
    print(f"{key:20s} -> {name}")

print("\nAll unique suffixes:")
sufs = sorted({k[len(k).split('WAYPOINT')[0].split('TRANSPORT')[0].split('LODESTAR')[0]
                 .split('BALLAST')[0].split('MANAGEMENT')[0]:] if False else
               ''.join(c for c in k if c.isalpha()) for k in items})
print(sufs)
#!/usr/bin/env python3
"""Probe 6: list currently-valid temporary permits (the 'safelist').

Goal: find known-good passcodes + which tenant they belong to, so we can
test whether a passcode's verdict is tenant-independent.

Tries several URL shapes with GET (GETs never trip the passcode lock).
"""
import json

import requests

LOCATION = "k564q1ekn15p9dyg0a57xrm178"
PROXY = "http://dc.oxylabs.io:8020"
PX = {"http": PROXY, "https": PROXY}

CANDIDATES = [
    f"https://api.propertyboss.io/v1/permits/temporary/valid?location={LOCATION}",
    f"https://api.propertyboss.io/v1/locations/{LOCATION}/permits/temporary/valid",
    f"https://api.propertyboss.io/v1/permits/temporary/valid",
]

for url in CANDIDATES:
    try:
        r = requests.get(url, timeout=15, proxies=PX)
        print(f"GET {url}\n  -> {r.status_code} len={len(r.text)}")
        if r.status_code == 200:
            try:
                d = r.json()
                print(json.dumps(d, indent=1)[:3000])
            except Exception:
                print(r.text[:2000])
            break
        else:
            print("  body:", r.text[:300])
    except requests.RequestException as exc:
        print(f"GET {url}\n  -> ERROR {exc}")

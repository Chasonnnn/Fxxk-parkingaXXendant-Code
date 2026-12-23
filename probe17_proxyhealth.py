#!/usr/bin/env python3
"""Re-test proxy pool health right now: GET (zero-lock) + POST (exchange)."""
import random
import time
import urllib.parse

import requests

lines = [l.strip() for l in open("proxies_free.txt") if l.strip()]
random.seed(7)
sample = random.sample(lines, 12)

API = "https://api.propertyboss.io"
LOC = "k564q1ekn15p9dyg0a57xrm178"
S = requests.Session()
S.headers.update({"accept": "application/json, text/plain, */*",
                  "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36"})

for line in sample:
    u = urllib.parse.urlparse(line if "//" in line else f"//{line}")
    px = {"http": f"http://{u.netloc}", "https": f"http://{u.netloc}"}
    tag = u.netloc
    t0 = time.time()
    try:
        r = S.get(f"{API}/v1/locations/{LOC}/tenants?limit=1", proxies=px, timeout=10)
        g = f"GET {r.status_code} {time.time()-t0:.1f}s"
    except Exception as e:
        g = f"GET ERR {type(e).__name__}"
    t0 = time.time()
    try:
        r = S.post(f"{API}/v1/accounts/auth/tokens",
                   data={"location": LOC, "tenant": "384TRANSPORT", "password": "9999", "limit": "permits"},
                   proxies=px, timeout=10)
        p = f"POST {r.status_code} {time.time()-t0:.1f}s"
    except Exception as e:
        p = f"POST ERR {type(e).__name__}"
    print(f"{tag:40s} {g:22s} {p}")
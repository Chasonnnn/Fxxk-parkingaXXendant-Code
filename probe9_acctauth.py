import time
import requests

LOC = "k564q1ekn15p9dyg0a57xrm178"
URL = "https://api.propertyboss.io/v1/accounts/auth/tokens"
PROXY = "http://dc.oxylabs.io:8015"
proxies = {"http": PROXY, "https": PROXY}

# Try tenant as name and as key; code 5000 (known DENIED on permits/temporary)
for tenant in ["281 Lodestar", "281LODESTAR"]:
    data = {"location": LOC, "tenant": tenant, "password": "5000", "limit": "permits"}
    try:
        r = requests.post(URL, data=data, proxies=proxies, timeout=30)
        print(f"tenant={tenant!r} -> {r.status_code}")
        print("  body:", r.text[:300])
    except Exception as e:
        print(f"tenant={tenant!r} ERR {e}")
    time.sleep(2)

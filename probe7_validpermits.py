import json
import requests
from datetime import datetime, timezone

LOC = "k564q1ekn15p9dyg0a57xrm178"
URL = f"https://api.propertyboss.io/v1/locations/{LOC}/permits/vehicles/temporary"
params = {"viewpoint": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")}
proxies = {"http": "http://dc.oxylabs.io:8013", "https": "http://dc.oxylabs.io:8013"}

r = requests.get(URL, params=params, proxies=proxies, timeout=30)
print("status:", r.status_code, "len:", len(r.text))
if r.status_code != 200:
    print(r.text[:500])
    raise SystemExit(1)

data = r.json()
json.dump(data, open("/tmp/valid_permits.json", "w"), indent=2)
print("saved to /tmp/valid_permits.json")

# Dump structure
def walk(obj, path="", depth=0):
    if depth > 4:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            print(f"{path}.{k}: {type(v).__name__}", end="")
            if isinstance(v, (str, int, float, bool)) or v is None:
                print(f" = {v!r}")
            else:
                print()
                walk(v, f"{path}.{k}", depth + 1)
    elif isinstance(obj, list):
        print(f"{path}[] len={len(obj)}")
        for i, item in enumerate(obj[:3]):
            walk(item, f"{path}[{i}]", depth + 1)

walk(data)

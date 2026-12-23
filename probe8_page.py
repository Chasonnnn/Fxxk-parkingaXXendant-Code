import requests, re

proxies = {"http": "http://dc.oxylabs.io:8014", "https": "http://dc.oxylabs.io:8014"}
urls = [
    "https://levity.parkingattendant.com/",
    "https://levity.parkingattendant.com/k564q1ekn15p9dyg0a57xrm178/permits/temporary",
    "https://levity.parkingattendant.com/k564q1ekn15p9dyg0a57xrm178/permits/temporary/valid",
]
for u in urls:
    try:
        r = requests.get(u, proxies=proxies, timeout=30)
        print(u, "->", r.status_code, "len", len(r.text))
        open("/tmp/page_" + u.rstrip("/").split("/")[-1 or "root"] + ".html", "w").write(r.text)
        # look for passcode-ish content
        for kw in ["passcode", "Passcode", "token", "5000", "safelist", "Safelist"]:
            hits = [m.start() for m in re.finditer(re.escape(kw), r.text)]
            if hits:
                print("   ", kw, len(hits), "hits; first ctx:", r.text[max(0,hits[0]-80):hits[0]+120].replace("\n"," ")[:200])
    except Exception as e:
        print(u, "ERR", e)

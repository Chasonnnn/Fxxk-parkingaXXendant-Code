#!/usr/bin/env python3
"""Collect free public proxies, test them against api.propertyboss.io, keep the live ones.

Hardened + resumable:
  - results stream to proxies_live.jsonl as they are found, so a crash keeps progress
  - rerunning skips already-probed addresses and resumes
  - per-thread sessions (fewer sockets), lower timeout, global traceback guard

Sources are scraped, normalized to http://ip:port, deduped, then every candidate is
probed with a zero-lock GET (the tenants endpoint) so testing costs no passcode budget.
Survivors are sorted by latency and written to proxies_free.txt / proxies_free.json.

Usage:
  .venv/bin/python fetch_proxies.py
  .venv/bin/python fetch_proxies.py --keep 80     # only keep the 80 fastest distinct IPs
"""
import argparse
import concurrent.futures as cf
import ipaddress
import json
import os
import re
import threading
import time
import traceback

import requests

LOCATION = "k564q1ekn15p9dyg0a57xrm178"
# Zero-lock probe: a GET consumes no passcode/IP lock budget.
PROBE_URL = f"https://api.propertyboss.io/v1/locations/{LOCATION}/tenants?limit=1"
IP_ECHO = "https://api.ipify.org?format=json"
LIVE_FILE = "proxies_live.jsonl"

SOURCES = [
    ("proxyscrape", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=yes&anonymity=all", "lines"),
    ("proxy-list.download", "https://www.proxy-list.download/api/v1/get?type=http", "lines"),
    ("spys.me", "https://spys.me/proxy.txt", "spys"),
    ("TheSpeedX", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "lines"),
    ("monosans", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "lines"),
    ("geonode", "https://proxylist.geonode.com/api/proxy-list?limit=200&page=1&protocols=http%2Chttps", "geonode"),
    ("free-proxy-list", "https://www.free-proxy-list.net/", "html"),
]

IPPORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\b")
_local = threading.local()


def session():
    s = getattr(_local, "s", None)
    if s is None:
        s = requests.Session()
        s.headers.update({"User-Agent": "Mozilla/5.0", "Accept": "*/*"})
        _local.s = s
    return s


def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def parse_lines(text):
    out = set()
    for line in text.splitlines():
        m = IPPORT_RE.search(line)
        if m and valid_ip(m.group(1)) and 1 <= int(m.group(2)) <= 65535:
            out.add(f"{m.group(1)}:{m.group(2)}")
    return out


def parse_spys(text):
    out = set()
    for line in text.splitlines():
        parts = line.split()
        first = parts[0] if parts else ""
        m = IPPORT_RE.fullmatch(first)
        if m and valid_ip(m.group(1)):
            out.add(f"{m.group(1)}:{m.group(2)}")
    return out


def parse_geonode(text):
    out = set()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out
    for item in data.get("data", []):
        ip, port = item.get("ip"), str(item.get("port", ""))
        if ip and valid_ip(ip) and port.isdigit():
            out.add(f"{ip}:{port}")
    return out


PARSERS = {"lines": parse_lines, "spys": parse_spys, "geonode": parse_geonode, "html": parse_lines}


def fetch_source(name, url, kind):
    try:
        r = session().get(url, timeout=25)
        r.raise_for_status()
        return name, PARSERS[kind](r.text), None
    except Exception as exc:  # noqa: BLE001
        return name, set(), repr(exc)[:80]


def probe_proxy(addr):
    """GET the tenants endpoint through the proxy. Returns a dict on HTTP success, else None."""
    url = f"http://{addr}"
    proxies = {"http": url, "https": url}
    t0 = time.monotonic()
    try:
        r = session().get(PROBE_URL, proxies=proxies, timeout=6)
        latency = time.monotonic() - t0
        if r.status_code == 200:
            return {"addr": addr, "latency": round(latency, 2), "status": 200}
        return {"addr": addr, "latency": round(latency, 2), "status": r.status_code}
    except Exception:  # noqa: BLE001
        return None


def get_exit_ip(addr):
    url = f"http://{addr}"
    try:
        r = session().get(IP_ECHO, proxies={"http": url, "https": url}, timeout=6)
        return r.json().get("ip")
    except Exception:  # noqa: BLE001
        return None


def load_progress():
    """Return (probed_set, live_results_list) from the incremental file."""
    probed, live = set(), []
    if not os.path.exists(LIVE_FILE):
        return probed, live
    with open(LIVE_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            probed.add(rec["addr"])
            if rec.get("live"):
                live.append(rec)
    return probed, live


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", type=int, default=0, help="only keep the N fastest distinct IPs (0 = all)")
    ap.add_argument("--workers", type=int, default=60)
    ap.add_argument("--fresh", action="store_true", help="ignore prior progress and re-probe everything")
    args = ap.parse_args()

    if args.fresh and os.path.exists(LIVE_FILE):
        os.remove(LIVE_FILE)

    # ---- Stage 1: gather ----
    all_addrs = set()
    with cf.ThreadPoolExecutor(max_workers=len(SOURCES)) as ex:
        futs = [ex.submit(fetch_source, *s) for s in SOURCES]
        for f in cf.as_completed(futs):
            name, found, err = f.result()
            print(f"  {name:22s} {len(found):5d} proxies" + (f"  ERROR {err}" if err else ""))
            all_addrs |= found
    print(f"Total unique candidates: {len(all_addrs)}")
    if not all_addrs:
        print("No proxies found.")
        return

    # ---- Stage 2: probe (zero-lock GET), resumable ----
    probed, live = load_progress()
    todo = sorted(all_addrs - probed)
    print(f"Resuming: {len(probed)} already probed, {len(todo)} to go, {len(live)} live so far")
    done = 0
    with open(LIVE_FILE, "a", encoding="utf-8") as fh, cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(probe_proxy, a): a for a in todo}
        for f in cf.as_completed(futs):
            addr = futs[f]
            done += 1
            try:
                res = f.result()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
                res = None
            if res:
                rec = {"addr": addr, "latency": res["latency"], "status": res["status"], "live": True}
            else:
                rec = {"addr": addr, "live": False}
            fh.write(json.dumps(rec) + "\n")
            if res:
                live.append(rec)
            if done % 250 == 0:
                fh.flush()
                print(f"  probed {done}/{len(todo)}, live so far {len(live)}")
        fh.flush()

    live.sort(key=lambda x: x["latency"])
    print(f"Live proxies: {len(live)} / {len(all_addrs)}")
    if not live:
        print("No live proxies. All failed.")
        return

    # ---- Stage 3: exit IP for the live ones (distinct-budget signal) ----
    with cf.ThreadPoolExecutor(max_workers=40) as ex:
        ip_futs = {a["addr"]: ex.submit(get_exit_ip, a["addr"]) for a in live}
        for a in live:
            try:
                a["exit_ip"] = ip_futs[a["addr"]].result()
            except Exception:  # noqa: BLE001
                a["exit_ip"] = None

    # Dedupe by exit IP where known: keep fastest per exit IP.
    by_ip = {}
    for a in live:
        key = a.get("exit_ip") or a["addr"]
        if key not in by_ip or a["latency"] < by_ip[key]["latency"]:
            by_ip[key] = a
    deduped = sorted(by_ip.values(), key=lambda x: x["latency"])
    distinct = sum(1 for a in live if a.get("exit_ip"))
    print(f"Distinct exit IPs among live: {distinct}; deduped list: {len(deduped)}")

    keep = deduped if args.keep <= 0 else deduped[: args.keep]
    with open("proxies_free.txt", "w", encoding="utf-8") as fh:
        for a in keep:
            fh.write(f"http://{a['addr']}\n")
    with open("proxies_free.json", "w", encoding="utf-8") as fh:
        json.dump(keep, fh, indent=2)

    print(f"\nWrote {len(keep)} proxies to proxies_free.txt and proxies_free.json")
    print("Fastest 15:")
    for a in keep[:15]:
        print(f"  {a['addr']:24s} {a['latency']:6.2f}s  exit={a.get('exit_ip') or '?'}")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        raise SystemExit(1)
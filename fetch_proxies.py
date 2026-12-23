#!/usr/bin/env python3
"""Collect free public proxies, test them against api.propertyboss.io, keep the live ones.

Hardened + resumable:
  - results stream to proxies_live.jsonl / proxies_post.jsonl / proxies_exit.jsonl
    as they are found, so a crash keeps progress
  - rerunning skips already-probed addresses and resumes
  - per-thread sessions (fewer sockets), lower timeout, global traceback guard

Pipeline:
  1. scrape sources, normalize to ip:port, dedupe
  2. zero-lock GET probe (tenants endpoint) — cheap first filter
  3. POST validation against the real exchange endpoint with an unknown tenant
     (422 proves the round trip, zero real-tenant footprint) — GET health does
     not predict POST health
  4. exit-IP lookup, dedupe by exit IP, rank by POST latency
Survivors are written to proxies_free.txt / proxies_free.json.

Usage:
  .venv/bin/python fetch_proxies.py
  .venv/bin/python fetch_proxies.py --keep 80     # only keep the 80 fastest distinct IPs
  .venv/bin/python fetch_proxies.py --fresh       # re-probe everything from scratch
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
# POST probe: the real exchange call. Any HTTP status means the proxy round-tripped;
# 401 "Invalid passcode" is the healthy wrong-code answer.
AUTH_URL = "https://api.propertyboss.io/v1/accounts/auth/tokens"
POLICY_ID = "vrx2zeq3515h56pkzg02kjy9kc"
IP_ECHO = "https://api.ipify.org?format=json"
LIVE_FILE = "proxies_live.jsonl"
POST_FILE = "proxies_post.jsonl"
EXIT_FILE = "proxies_exit.jsonl"
POST_TIMEOUT = 10
# Validation tenant: a deliberately-unknown key. The API answers 422 "Tenant not
# found", which still proves the proxy completed a full POST round trip — but it
# burns NO real-tenant lock budget and adds no recognizable tenant key to the
# server's view (the lowest-footprint way to test POST health).
UNKNOWN_TENANT = "000UNKNOWN"

SOURCES = [
    ("proxyscrape", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=yes&anonymity=all", "lines"),
    ("proxy-list.download", "https://www.proxy-list.download/api/v1/get?type=http", "lines"),
    ("spys.me", "https://spys.me/proxy.txt", "spys"),
    ("TheSpeedX", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "lines"),
    ("monosans", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "lines"),
    ("geonode", "https://proxylist.geonode.com/api/proxy-list?limit=200&page=1&protocols=http%2Chttps", "geonode"),
    ("free-proxy-list", "https://www.free-proxy-list.net/", "html"),
    # Added 2026-12-22: fresh, actively-updated pools (old pool was too slow on POST).
    ("proxifly-http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "lines"),
    ("proxy-free", "https://raw.githubusercontent.com/proxy-free/free-proxy-list/main/http.txt", "lines"),
    ("Vann-Dev", "https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/http.txt", "lines"),
    ("clarketm", "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list.txt", "lines"),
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


def post_probe(addr):
    """POST the real exchange form through the proxy. Any HTTP status (422 tenant-not-
    found, 401, 403, 200...) means the proxy completed the round trip; only exceptions
    are failures. The unknown tenant burns no real tenant's lock budget."""
    url = f"http://{addr}"
    payload = {"location": LOCATION, "tenant": UNKNOWN_TENANT, "password": "9999",
               "limit": "permits", "context": POLICY_ID}
    t0 = time.monotonic()
    try:
        r = session().post(AUTH_URL, data=payload,
                           proxies={"http": url, "https": url}, timeout=POST_TIMEOUT)
        latency = time.monotonic() - t0
        return {"addr": addr, "latency": round(latency, 2),
                "status": r.status_code, "tenant": UNKNOWN_TENANT}
    except Exception:  # noqa: BLE001
        return None


def load_post_progress():
    """Return {addr: record} of proxies that already answered a POST probe."""
    done = {}
    if not os.path.exists(POST_FILE):
        return done
    with open(POST_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            done[rec["addr"]] = rec
    return done


def load_exit_progress():
    """Return {addr: exit_ip} from the resumable exit-IP file."""
    done = {}
    if not os.path.exists(EXIT_FILE):
        return done
    with open(EXIT_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            done[rec["addr"]] = rec.get("exit_ip")
    return done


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

    if args.fresh:
        for path in (LIVE_FILE, POST_FILE, EXIT_FILE):
            if os.path.exists(path):
                os.remove(path)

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
    print(f"Live after GET probe: {len(live)} / {len(all_addrs)}")
    if not live:
        print("No live proxies. All failed.")
        return

    # ---- Stage 3: POST validation against the real exchange endpoint ----
    # GET health does not predict POST health (measured: many GET-dead proxies
    # answer POST, and vice versa). Validate with an unknown tenant: the API returns
    # 422 tenant-not-found, which proves the POST round trip without burning any
    # real tenant's lock budget or widening the tenant-key footprint.
    post_done = load_post_progress()
    todo_post = [a for a in live if a["addr"] not in post_done]
    print(f"POST validation: {len(post_done)} already done, {len(todo_post)} to go")
    post_live = []
    with open(POST_FILE, "a", encoding="utf-8") as fh, \
            cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(post_probe, a["addr"]): a for a in todo_post}
        done = 0
        for f in cf.as_completed(futs):
            addr = futs[f]["addr"]
            done += 1
            try:
                res = f.result()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
                res = None
            if res:
                rec = {"addr": addr, "latency": res["latency"], "status": res["status"],
                       "tenant": res["tenant"], "post_ok": True}
                post_live.append(rec)
            else:
                rec = {"addr": addr, "post_ok": False}
            fh.write(json.dumps(rec) + "\n")
            if done % 250 == 0:
                fh.flush()
                print(f"  POST-validated {done}/{len(todo_post)}, healthy so far {len(post_live)}")
        fh.flush()
    # Merge with results from previous runs.
    for rec in post_done.values():
        if rec.get("post_ok"):
            post_live.append(rec)
    post_live.sort(key=lambda x: x["latency"])
    print(f"POST-healthy proxies: {len(post_live)} / {len(live)} GET-live")
    if not post_live:
        print("No proxies survived POST validation.")
        return

    # ---- Stage 4: exit IP for the POST-healthy ones (resumable) ----
    exit_done = load_exit_progress()
    with open(EXIT_FILE, "a", encoding="utf-8") as fh, \
            cf.ThreadPoolExecutor(max_workers=40) as ex:
        futs = {}
        for a in post_live:
            if a["addr"] in exit_done:
                a["exit_ip"] = exit_done[a["addr"]]
            else:
                futs[ex.submit(get_exit_ip, a["addr"])] = a["addr"]
        for f in cf.as_completed(futs):
            addr = futs[f]
            try:
                ip = f.result()
            except Exception:  # noqa: BLE001
                ip = None
            exit_done[addr] = ip
            fh.write(json.dumps({"addr": addr, "exit_ip": ip}) + "\n")
            for a in post_live:
                if a["addr"] == addr:
                    a["exit_ip"] = ip
        fh.flush()

    # Dedupe by exit IP where known: keep fastest POST latency per exit IP.
    by_ip = {}
    for a in post_live:
        key = a.get("exit_ip") or a["addr"]
        if key not in by_ip or a["latency"] < by_ip[key]["latency"]:
            by_ip[key] = a
    deduped = sorted(by_ip.values(), key=lambda x: x["latency"])
    distinct = sum(1 for a in post_live if a.get("exit_ip"))
    print(f"Distinct exit IPs among POST-healthy: {distinct}; deduped list: {len(deduped)}")

    keep = deduped if args.keep <= 0 else deduped[: args.keep]
    with open("proxies_free.txt", "w", encoding="utf-8") as fh:
        for a in keep:
            fh.write(f"http://{a['addr']}\n")
    with open("proxies_free.json", "w", encoding="utf-8") as fh:
        json.dump(keep, fh, indent=2)

    print(f"\nWrote {len(keep)} proxies to proxies_free.txt and proxies_free.json")
    print("Fastest 15 (by POST latency):")
    for a in keep[:15]:
        print(f"  {a['addr']:24s} {a['latency']:6.2f}s  HTTP {a.get('status')}  "
              f"exit={a.get('exit_ip') or '?'}")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        raise SystemExit(1)
import json, os, time
import probe_runner as bf

# Keep the test checkpoint out of the real attempts.jsonl.
bf.ATTEMPTS_LOG = os.path.join(os.environ.get("TMPDIR", "/tmp"), "attempts_test.jsonl")

# 1. classify()
cases = [
    ((200, "{}"), "MATCH"), ((201, "{}"), "MATCH"),
    ((429, "slow down"), "RATE_LIMITED"),
    ((403, '{"message":"Policy is locked for 5 minutes"}'), "LOCKED"),
    ((401, "Invalid passcode"), "DENIED"), ((403, "Invalid passcode"), "DENIED"),
    ((500, "boom"), "UNEXPECTED"),
]
for (status, body), want in cases:
    got = bf.classify(status, body)
    assert got == want, f"classify({status}) = {got}, want {want}"
print("classify OK")

# 2. checkpoint loader (exchange-stage records only)
with open(bf.ATTEMPTS_LOG, "w") as fh:
    fh.write(json.dumps({"stage": "exchange", "target": "384 Transport", "code": "5001",
                         "outcome": "DENIED", "final": True}) + "\n")
    fh.write(json.dumps({"stage": "exchange", "target": "384 Transport", "code": "5002",
                         "outcome": "LOCKED", "final": False}) + "\n")
    fh.write(json.dumps({"stage": "exchange", "target": "384 Transport", "code": "5004",
                         "outcome": "ERROR", "final": False}) + "\n")
    fh.write("not json\n")
    fh.write(json.dumps({"stage": "exchange", "target": "126 Waypoint", "code": "5003",
                         "outcome": "MATCH", "final": True}) + "\n")
    fh.write(json.dumps({"stage": "issue", "target": "126 Waypoint", "code": "5003",
                         "outcome": "MATCH", "final": True}) + "\n")
done, matches = bf.load_checkpoint()
assert done == {("384 Transport", "5001"), ("126 Waypoint", "5003")}, done
assert matches == {"126 Waypoint": "5003"}, matches
print("checkpoint OK")

# 3. lock waiting (per-tenant deadline)
bf.TENANT_LOCK_UNTIL["T"] = time.monotonic() + 1.5
t0 = time.monotonic()
bf.wait_if_locked("T")
assert 1.3 < time.monotonic() - t0 < 2.5, time.monotonic() - t0
bf.TENANT_LOCK_UNTIL.clear()
bf.wait_if_locked("T")
print("lock wait OK")

# 4. pacing
t0 = time.monotonic()
for _ in range(4):
    bf.wait_for_slot(0.25)
elapsed = time.monotonic() - t0
assert elapsed >= 0.6, elapsed  # 4 slots at 0.25s spacing -> ~0.75s
print(f"pacing OK ({elapsed:.2f}s for 4 slots)")

# 4b. round-robin proxies
bf.PROXY_LIST[:] = ["http://a:1", "http://b:2", "http://c:3"]
bf.NEXT_PROXY = 0
picks = [bf.pick_proxy("T") for _ in range(7)]
assert picks == ["http://a:1", "http://b:2", "http://c:3",
                 "http://a:1", "http://b:2", "http://c:3", "http://a:1"], picks
print("round-robin OK")

# 4c. lock kind detection
assert bf.lock_kind('{"message":"Account is locked for 5 minutes after too many failed login attempts"}') == "account"
assert bf.lock_kind('{"message":"Policy is locked for 5 minutes after too many failed passcode attempts"}') == "policy"
assert bf.lock_kind('{"message":"Passcode attempts from this IP are locked for 24 hours"}') == "ip"
assert bf.lock_kind('{"message":"Invalid passcode"}') is None
print("lock kind OK")

# 4d. exit-IP ban: siblings behind one exit IP are skipped for that tenant only
bf.PROXY_LIST[:] = ["http://a:1", "http://b:2", "http://c:3"]
bf.PROXY_EXIT_IP.clear()
bf.PROXY_EXIT_IP.update({"http://a:1": "1.1.1.1", "http://b:2": "1.1.1.1",
                         "http://c:3": "2.2.2.2"})
bf.EXIT_IP_BANS.clear()
bf.PROXY_COOL_DOWN.clear()
bf.ban_exit_ip("http://a:1", "TENANT-X")
bf.NEXT_PROXY = 0
picks = [bf.pick_proxy("TENANT-X") for _ in range(4)]
assert picks == ["http://c:3", "http://c:3", "http://c:3", "http://c:3"], picks
picks = [bf.pick_proxy("TENANT-Y") for _ in range(3)]
assert picks == ["http://a:1", "http://b:2", "http://c:3"], picks
print("exit-IP ban OK")

# 5. lock duration parsing: message first, then Retry-After, then defaults
assert bf.lock_seconds("Account is locked for 5 minutes after too many failed login attempts", {}, "account") == 300
assert bf.lock_seconds("Passcode attempts from this IP are locked for 24 hours", {}, "ip") == 86400
assert bf.lock_seconds("no duration here", {"Retry-After": "90"}, "policy") == 90
assert bf.lock_seconds("no duration here", {}, "account") == bf.ACCOUNT_LOCK_FALLBACK
assert bf.lock_seconds("no duration here", {}, "ip") == bf.LOCK_24H
print("lock seconds OK")

# 6. tunnel fix: CONNECT tunnels carry Host + Proxy-Connection.
#    Proxy-Connection is the real assertion: urllib3 2.6.x (mini) sends no
#    CONNECT headers at all; 2.8.x sends Host itself but never
#    Proxy-Connection, so only the patch produces both.
import tunnel_fix
import urllib3.connection as u3
_conn = u3.HTTPSConnection("example.com")
_conn.set_tunnel("tunnel.example.com", 843)
_hdrs = getattr(_conn, "_tunnel_headers", None) or getattr(_conn, "proxy_headers", None) or {}
assert _hdrs.get("Host") == "tunnel.example.com:843", _hdrs
assert _hdrs.get("Proxy-Connection") == "keep-alive", _hdrs
tunnel_fix.apply()  # idempotent: second call must be a no-op
print("tunnel fix OK")

# 7. speed metrics: wait accounting, latency window, metrics beat renders.
bf.note_wait("lock", 2.0)
bf.note_wait("req", 3.0)
bf.note_wait("pool", -1.0)  # negative is ignored
# T_LOCK already holds ~1.5s from the lock-wait test above.
assert bf.T_REQ == 3.0 and bf.T_POOL == 0.0, (bf.T_REQ, bf.T_POOL)
assert bf.T_LOCK >= 3.4, bf.T_LOCK
bf.LATENCIES.clear()
bf.LATENCIES.extend([100, 200, 300, 400])
bf.WORKER_COUNT = 4
bf.INFLIGHT = 2
bf.RETRY_COUNT = 1
bf.LOCK_N["T"] += 1
bf.FINAL_COUNT = 10
bf.PREV_METRIC = (time.monotonic() - 10, 5)
bf.maybe_metrics(10, 100, 90)  # due via count%10; must render without raising
assert bf.PREV_METRIC[1] == 10
print("speed metrics OK")

# 8. validate_code retry counter: network errors must bump RETRY_COUNT in the
#    module namespace. A missing `global` once raised UnboundLocalError inside
#    validate_code, which the collector caught as a crash and dropped the pair
#    from the run (it was only recovered on the next resume).
class _Args:
    interval = 0
    timeout = 5
    no_stage_2 = True
    verbose = False

_saved_list = list(bf.PROXY_LIST)
bf.PROXY_LIST[:] = []  # direct connection: no proxy cooldown side effects
bf.RETRY_COUNT = 0
_verdicts = iter([("error", None, "test net failure", 0),
                  ("error", None, "test net failure", 0),
                  ("denied", None, "Invalid passcode", 0)])
_real_exchange = bf.exchange_code
bf.exchange_code = lambda target, code, proxy, args: next(_verdicts)
try:
    result = bf.validate_code({"tenant": "T", "name": "T"}, "0001", _Args())
finally:
    bf.exchange_code = _real_exchange
    bf.PROXY_LIST[:] = _saved_list
assert result is not None and result["outcome"] == "DENIED", result
assert bf.RETRY_COUNT == 2, bf.RETRY_COUNT
print("validate_code retry counter OK")

# 9. all-matched stop: the sweep scans all targets, but as soon as every
#    target has a MATCH it must stop instead of burning the rest of the
#    code range. (--stop-on-match keeps first-match behavior.)
class _SweepArgs:
    interval = 0
    timeout = 5
    verbose = False
    fresh = True
    stop_on_match = False
    no_stage_2 = True
    no_proxy = True
    proxy_file = None
    start = 0
    end = 9
    workers = 2

_targets9 = [{"name": "T1", "tenant": "T1"}, {"name": "T2", "tenant": "T2"}]
_seen9 = []

def _fake_validate(target, code, args):
    _seen9.append((target["name"], code))
    time.sleep(0.05)  # let the collector process results as they land
    return {"target": target["name"], "code": code, "outcome": "MATCH",
            "message": "test", "status": 200}

_real_validate9 = bf.validate_code
bf.validate_code = _fake_validate
bf.FINAL_RESULTS = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                "results_test.json")
try:
    bf.STOP.clear()
    bf.MATCHES.clear()
    for _k in list(bf.STATS):
        bf.STATS[_k] = 0
    bf.FINAL_COUNT = 0
    bf.run_probe_sweep(targets=_targets9,
                       codes=[f"{i:04d}" for i in range(10)],
                       args=_SweepArgs())
    assert bf.STOP.is_set(), "sweep must stop once every target matched"
    assert set(bf.MATCHES) == {"T1", "T2"}, bf.MATCHES
    assert bf.STATS["MATCH"] >= 2, bf.STATS
    assert len(_seen9) < 20, f"no early stop: ran {len(_seen9)} of 20 tasks"
finally:
    bf.validate_code = _real_validate9
os.remove(bf.FINAL_RESULTS)
print("all-matched stop OK")

# 10. mid-run pruning: a target that MATCHes while the sweep is running must
#     have its still-queued futures cancelled, so workers move on to the
#     remaining targets instead of burning guaranteed DENIEDs (the
#     running-process twin of the startup filter).
class _SweepArgs10:
    interval = 0
    timeout = 5
    verbose = False
    fresh = True
    stop_on_match = False
    no_stage_2 = True
    no_proxy = True
    proxy_file = None
    start = 0
    end = 4
    workers = 1

_targets10 = [{"name": "T1", "tenant": "T1"}, {"name": "T2", "tenant": "T2"}]
_seen10 = []

def _fake_validate10(target, code, args):
    _seen10.append((target["name"], code))
    if target["name"] == "T1" and code == "0000":
        time.sleep(0.15)  # let the collector land T1's MATCH and prune
    elif target["name"] == "T2":
        time.sleep(0.05)  # give the collector time to prune between picks
    if target["name"] == "T1":
        return {"target": target["name"], "code": code, "outcome": "MATCH",
                "message": "test", "status": 200}
    return {"target": target["name"], "code": code, "outcome": "DENIED",
            "message": "test", "status": 401}

_real_validate10 = bf.validate_code
bf.validate_code = _fake_validate10
bf.FINAL_RESULTS = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                "results_test10.json")
try:
    bf.STOP.clear()
    bf.MATCHES.clear()
    for _k in list(bf.STATS):
        bf.STATS[_k] = 0
    bf.FINAL_COUNT = 0
    bf.run_probe_sweep(targets=_targets10,
                       codes=[f"{i:04d}" for i in range(5)],
                       args=_SweepArgs10())
    assert bf.MATCHES == {"T1": "0000"}, bf.MATCHES
    t1_seen = [c for (n, c) in _seen10 if n == "T1"]
    t2_seen = [c for (n, c) in _seen10 if n == "T2"]
    assert t1_seen == ["0000"], f"T1 must run exactly once, saw {t1_seen}"
    assert sorted(t2_seen) == [f"{i:04d}" for i in range(5)], t2_seen
    assert bf.STATS["MATCH"] == 1 and bf.STATS["DENIED"] == 5, bf.STATS
finally:
    bf.validate_code = _real_validate10
os.remove(bf.FINAL_RESULTS)
print("mid-run pruning OK")

os.remove(bf.ATTEMPTS_LOG)
print("ALL OFFLINE TESTS PASS")
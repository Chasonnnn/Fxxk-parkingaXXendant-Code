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
    fh.write("not json\n")
    fh.write(json.dumps({"stage": "exchange", "target": "126 Waypoint", "code": "5003",
                         "outcome": "MATCH", "final": True}) + "\n")
    fh.write(json.dumps({"stage": "issue", "target": "126 Waypoint", "code": "5003",
                         "outcome": "MATCH", "final": True}) + "\n")
done, matches = bf.load_checkpoint()
assert done == {("384 Transport", "5001"), ("126 Waypoint", "5003")}, done
assert matches == {"126 Waypoint": "5003"}, matches
print("checkpoint OK")

# 3. lock waiting
bf.LOCK_UNTIL = time.monotonic() + 1.5
t0 = time.monotonic()
bf.wait_if_locked()
assert 1.3 < time.monotonic() - t0 < 2.5, time.monotonic() - t0
bf.LOCK_UNTIL = 0
bf.wait_if_locked()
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

# 5. retry-after parsing (24h is the known lock duration on this path)
assert bf.lock_seconds_from({"Retry-After": "45"}) == bf.LOCK_24H  # never below 24h
assert bf.lock_seconds_from({"Retry-After": "90000"}) == 90000
assert bf.lock_seconds_from({}) == bf.LOCK_24H
print("retry-after OK")

os.remove(bf.ATTEMPTS_LOG)
print("ALL OFFLINE TESTS PASS")
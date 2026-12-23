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

# 2. checkpoint loader
with open(bf.ATTEMPTS_LOG, "w") as fh:
    fh.write(json.dumps({"target": "384 Transport", "code": "5001", "outcome": "DENIED", "final": True}) + "\n")
    fh.write(json.dumps({"target": "384 Transport", "code": "5002", "outcome": "LOCKED", "final": False}) + "\n")
    fh.write("not json\n")
    fh.write(json.dumps({"target": "384 Transport", "code": "5003", "outcome": "MATCH", "final": True}) + "\n")
done, match = bf.load_checkpoint()
assert done == {("384 Transport", "5001"), ("384 Transport", "5003")}, done
assert match == "5003", match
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
picks = [bf.pick_proxy() for _ in range(7)]
assert picks == ["http://a:1", "http://b:2", "http://c:3",
                 "http://a:1", "http://b:2", "http://c:3", "http://a:1"], picks
print("round-robin OK")

# 4c. lock kind detection
assert bf.lock_kind('{"message":"Policy is locked for 5 minutes after too many failed passcode attempts"}') == "policy"
assert bf.lock_kind('{"message":"Passcode attempts from this IP are locked for 24 hours"}') == "ip"
assert bf.lock_kind('{"message":"Invalid passcode"}') is None
print("lock kind OK")

# 5. retry-after parsing
assert bf.lock_seconds_from({"Retry-After": "45"}) == 300  # never below the known 5 min
assert bf.lock_seconds_from({"Retry-After": "600"}) == 600
assert bf.lock_seconds_from({}) == 300
print("retry-after OK")

os.remove(bf.ATTEMPTS_LOG)
print("ALL OFFLINE TESTS PASS")

#!/usr/bin/env python3
"""Start probe_runner.py detached so it survives the session that launched it.

A `nohup ... &` inside a Rex/SSH block dies when the session ends because the
whole process group gets signalled. This launcher double-forks: the sweep ends
up in its own session with no controlling terminal, so nothing outside can
kill it by accident. All output goes to sweep.log; the daemon PID goes to
sweep.pid. On macOS the sweep is wrapped in `caffeinate -is` so the machine
does not sleep mid-run.

Usage:
  .venv/bin/python sweep_launcher.py [probe_runner.py args...]

Example:
  .venv/bin/python sweep_launcher.py --proxy-file proxies_dataimpulse.txt --no-stage-2

Stops with:  kill $(cat sweep.pid)   (or pkill -f probe_runner.py)
"""
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(REPO, "sweep.log")
PIDFILE = os.path.join(REPO, "sweep.pid")
RUNNER = os.path.join(REPO, "probe_runner.py")


def sweep_pid():
    """PID of a running sweep from the pidfile, or None. Verifies with ps that
    the PID is really a probe_runner/caffeinate process (PIDs get reused)."""
    try:
        with open(PIDFILE, encoding="utf-8") as fh:
            pid = int(fh.read().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    try:
        out = subprocess.run(["ps", "-p", str(pid), "-o", "command="],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return pid  # ps unavailable; trust the kill check
    return pid if ("probe_runner" in out or "caffeinate" in out) else None


def main():
    pid = sweep_pid()
    if pid:
        print(f"Sweep already running (pid {pid}). Log: {LOG}")
        sys.exit(1)

    args = sys.argv[1:]
    if sys.platform == "darwin":
        # Keep the machine awake for the duration of the sweep.
        cmd = ["caffeinate", "-is", sys.executable, "-u", RUNNER] + args
    else:
        cmd = [sys.executable, "-u", RUNNER] + args

    # Drop any pidfile from a previous run so the wait loop below cannot read
    # a stale PID as the new daemon's.
    try:
        os.remove(PIDFILE)
    except OSError:
        pass

    # First fork: leave the launcher's process group.
    if os.fork() > 0:
        # Launcher: give the daemon a moment to write its pidfile, then report.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if os.path.exists(PIDFILE):
                with open(PIDFILE, encoding="utf-8") as fh:
                    print(f"Sweep started (pid {fh.read().strip()}). Log: {LOG}")
                break
            time.sleep(0.1)
        else:
            print("Launcher did not produce a pidfile; check sweep.log")
            sys.exit(1)
        os._exit(0)

    # Daemon child: new session, then fork again so we can never reacquire a
    # controlling terminal.
    os.setsid()
    if os.fork() > 0:
        os._exit(0)

    os.chdir(REPO)
    log = open(LOG, "a", buffering=1)
    os.dup2(log.fileno(), 1)
    os.dup2(log.fileno(), 2)
    with open(os.devnull, "rb", 0) as devnull:
        os.dup2(devnull.fileno(), 0)
    with open(PIDFILE, "w", encoding="utf-8") as fh:
        fh.write(f"{os.getpid()}\n")
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""axiom.py — Axiom-0 stack control: start / stop / status / restart.

Usage (from the axiom directory on the server):
  python3 axiom.py start    # daemonize the supervisor, wait for services
  python3 axiom.py stop     # graceful shutdown of the whole stack
  python3 axiom.py status   # supervisor + per-service state (exit 0 iff all up)
  python3 axiom.py restart  # stop, then start
"""

import argparse
import os
import signal
import subprocess
import sys
import time

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import ping  # noqa: E402


def _load_config(path):
    with open(path) as f:
        return yaml.safe_load(f)


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False
    except OSError:
        return False


def _read_pid(path):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (FileNotFoundError, ValueError):
        return None


class Stack:
    def __init__(self, config_path):
        self.config_path = os.path.abspath(config_path)
        self.base = os.path.dirname(self.config_path)
        self.cfg = _load_config(self.config_path)
        self.run_dir = os.path.join(self.base, "run")
        self.log_dir = os.path.join(self.base, "logs")
        os.makedirs(self.run_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)

    def _sup_pid(self):
        return _read_pid(os.path.join(self.run_dir, "supervisor.pid"))

    def _sock(self, name):
        return os.path.join(self.base, self.cfg["services"][name]["socket"])

    def start(self):
        pid = self._sup_pid()
        if pid and _pid_alive(pid):
            print("supervisor already running (pid %d)" % pid)
            return True
        log_path = os.path.join(self.log_dir, "supervisor.log")
        logf = open(log_path, "ab")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(self.base, "supervisor.py"),
             "--config", self.config_path],
            cwd=self.base,
            stdout=logf,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        print("supervisor started (pid %d); waiting for services..." % proc.pid)
        deadline = time.time() + 20
        up = {}
        while time.time() < deadline:
            for name in self.cfg["services"]:
                if name not in up:
                    if ping(self._sock(name), timeout=2.0):
                        up[name] = True
                        print("  %s: up" % name)
            if len(up) == len(self.cfg["services"]):
                print("all %d services up" % len(up))
                return True
            time.sleep(1)
        missing = [n for n in self.cfg["services"] if n not in up]
        print("FAILED: services not up after 20s: %s" % ", ".join(missing))
        print("see logs/supervisor.log and logs/<service>.log")
        return False

    def stop(self):
        pid = self._sup_pid()
        if pid and _pid_alive(pid):
            print("stopping supervisor (pid %d)..." % pid)
            os.kill(pid, signal.SIGTERM)
            deadline = time.time() + 10
            while time.time() < deadline:
                if not _pid_alive(pid):
                    break
                time.sleep(0.5)
            if _pid_alive(pid):
                print("supervisor did not stop; killing")
                os.kill(pid, signal.SIGKILL)
                time.sleep(1)
        # safety net: any service still alive gets SIGTERM directly
        for name in self.cfg["services"]:
            spid = _read_pid(os.path.join(self.run_dir, name + ".pid"))
            if spid and _pid_alive(spid):
                print("stopping orphaned %s (pid %d)" % (name, spid))
                os.kill(spid, signal.SIGTERM)
        time.sleep(1)
        for name in self.cfg["services"]:
            spid = _read_pid(os.path.join(self.run_dir, name + ".pid"))
            if spid and _pid_alive(spid):
                os.kill(spid, signal.SIGKILL)
        print("stack stopped")
        return True

    def status(self):
        pid = self._sup_pid()
        sup_ok = bool(pid and _pid_alive(pid))
        print("supervisor: %s" % ("running (pid %d)" % pid if sup_ok else "stopped"))
        all_up = sup_ok
        for name in self.cfg["services"]:
            spid = _read_pid(os.path.join(self.run_dir, name + ".pid"))
            alive = bool(spid and _pid_alive(spid))
            ok = alive and ping(self._sock(name), timeout=2.0)
            all_up = all_up and ok
            print(
                "  %-6s pid=%-8s alive=%-5s answers=%s"
                % (name, spid or "-", alive, "yes" if ok else "no")
            )
        print("overall: %s" % ("UP" if all_up else "DOWN"))
        return all_up

    def restart(self):
        self.stop()
        time.sleep(1)
        return self.start()


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 stack control")
    ap.add_argument("command", choices=["start", "stop", "status", "restart"])
    ap.add_argument("--config", default=None)
    args = ap.parse_args()
    config = args.config or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "axiom.yaml"
    )
    stack = Stack(config)
    fn = {"start": stack.start, "stop": stack.stop,
          "status": stack.status, "restart": stack.restart}[args.command]
    ok = fn()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

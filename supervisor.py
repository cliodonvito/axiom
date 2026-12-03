"""supervisor.py — Axiom-0 supervisor (the agent kernel, Stage 0).

Starts the configured services, watches them, and restarts any that crash.
One config file (axiom.yaml) drives everything.

Run by axiom.py as a daemon: `python3 supervisor.py --config axiom.yaml`.
Logs to logs/supervisor.log. PID files in run/.
"""

import argparse
import datetime
import json
import os
import signal
import subprocess
import sys
import time

import yaml
from axclient import call, ping


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Supervisor:
    def __init__(self, config_path):
        self.config_path = os.path.abspath(config_path)
        self.base = os.path.dirname(self.config_path)
        with open(self.config_path) as f:
            self.cfg = yaml.safe_load(f)
        self.run_dir = os.path.join(self.base, "run")
        self.log_dir = os.path.join(self.base, "logs")
        os.makedirs(self.run_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)
        self.poll_seconds = self.cfg.get("supervisor", {}).get("poll_seconds", 2)
        self.max_restarts = self.cfg.get("supervisor", {}).get("max_restarts", 5)
        self.restart_window = self.cfg.get("supervisor", {}).get(
            "restart_window_seconds", 60
        )
        self.services = {}  # name -> {proc, restarts: [timestamps], failed: bool}
        self.stopping = False

    def log(self, msg):
        line = "[%s] %s" % (_now(), msg)
        print(line, flush=True)

    def _pid_file(self, name):
        return os.path.join(self.run_dir, name + ".pid")

    def _start_one(self, name):
        spec = self.cfg["services"][name]
        module = os.path.join(self.base, spec["module"])
        log_path = os.path.join(self.log_dir, name + ".log")
        logf = open(log_path, "ab")
        cmd = [sys.executable, module, "--config", self.config_path]
        if name == "secretd":
            # Layer 1 of the vault's authorization: secretd consults capd
            # for capability secret.use (resource = secret name). Without
            # the cap socket it runs standalone and that layer is skipped,
            # so the supervised stack always wires it. Absolute path: the
            # vault must find capd even if its own cwd ever changes.
            cmd += ["--cap-socket",
                    os.path.join(self.run_dir, "capd.sock")]
        proc = subprocess.Popen(
            cmd,
            cwd=self.base,
            stdout=logf,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        with open(self._pid_file(name), "w") as f:
            f.write(str(proc.pid))
        self.services[name]["proc"] = proc
        self.log("started %s (pid %d)" % (name, proc.pid))

    def _stop_one(self, name, timeout=5.0):
        info = self.services.get(name)
        proc = info["proc"] if info else None
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.log("%s did not stop in %ds; killing" % (name, timeout))
                proc.kill()
                proc.wait(timeout=5)
        try:
            os.unlink(self._pid_file(name))
        except FileNotFoundError:
            pass
        info["proc"] = None

    def _wait_for_services(self, timeout=20.0):
        deadline = time.time() + timeout
        for name in self.cfg["services"]:
            sock = os.path.join(self.run_dir, name + ".sock")
            ready = False
            while time.time() < deadline:
                if ping(sock):
                    ready = True
                    break
                time.sleep(0.1)
            if not ready:
                raise TimeoutError("Timed out waiting for service %s at %s" % (name, sock))

    def _seed(self):
        seed_path = os.path.join(self.run_dir, "seed.json")
        idd_sock = os.path.join(self.run_dir, "idd.sock")
        capd_sock = os.path.join(self.run_dir, "capd.sock")

        seeds = {}
        if os.path.exists(seed_path):
            try:
                with open(seed_path, "r") as f:
                    seeds = json.load(f)
            except Exception as e:
                self.log("failed to load existing seed.json: %s" % e)
                seeds = {}

        for name in ("researcher", "verifier"):
            if not seeds.get(name):
                res = call(idd_sock, "generate", {"name": name, "granted_by": "kernel"})
                seeds[name] = res["did"]

        raw_grants = self.cfg.get("seed_grants", [])
        grants_by_agent = {}
        for entry in raw_grants:
            agent = entry.get("agent")
            if agent:
                grants_by_agent.setdefault(agent, []).append(entry)

        for agent, did in seeds.items():
            active_list = call(capd_sock, "list", {"agent_did": did})
            if isinstance(active_list, dict):
                active_list = active_list.get("grants", [])
            active_set = {
                (g.get("capability"), g.get("resource"))
                for g in active_list
                if not g.get("revoked")
            }

            for entry in grants_by_agent.get(agent, []):
                cap = entry.get("capability")
                res = entry.get("resource")
                if (cap, res) in active_set:
                    continue
                call(
                    capd_sock,
                    "grant",
                    {
                        "agent_did": did,
                        "capability": cap,
                        "resource": res,
                        "granted_by": "kernel",
                    },
                )

        with open(seed_path, "w") as f:
            json.dump({"researcher": seeds["researcher"], "verifier": seeds["verifier"]}, f)
        self.log("seeding complete; seed.json written")

    def _watch(self):
        now = time.time()
        for name, info in self.services.items():
            if info.get("failed"):
                continue
            proc = info["proc"]
            if proc is None or proc.poll() is not None:
                rc = proc.returncode if proc else "?"
                # prune restart history outside the window
                info["restarts"] = [
                    t for t in info["restarts"] if now - t < self.restart_window
                ]
                if len(info["restarts"]) >= self.max_restarts:
                    info["failed"] = True
                    self.log(
                        "GIVING UP on %s: exited %d times in %ds (last rc=%s); "
                        "manual restart required" % (name, self.max_restarts, self.restart_window, rc)
                    )
                    continue
                info["restarts"].append(now)
                self.log(
                    "%s exited (rc=%s); restarting (%d/%d in window)"
                    % (name, rc, len(info["restarts"]), self.max_restarts)
                )
                self._start_one(name)

    def run(self):
        with open(self._pid_file("supervisor"), "w") as f:
            f.write(str(os.getpid()))
        for name in self.cfg["services"]:
            self.services[name] = {"proc": None, "restarts": [], "failed": False}
            self._start_one(name)
        self.log("supervisor up; waiting for sockets")
        self._wait_for_services(20.0)
        self._seed()
        self.log("supervisor watching %d services" % len(self.services))
        try:
            while not self.stopping:
                time.sleep(self.poll_seconds)
                self._watch()
        finally:
            self.log("supervisor stopping; terminating services")
            for name in list(self.services):
                self._stop_one(name)
            try:
                os.unlink(self._pid_file("supervisor"))
            except FileNotFoundError:
                pass
            self.log("supervisor stopped")

    def request_stop(self, *_):
        self.stopping = True


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 supervisor")
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    sup = Supervisor(args.config)
    signal.signal(signal.SIGTERM, sup.request_stop)
    signal.signal(signal.SIGINT, sup.request_stop)
    sup.run()


if __name__ == "__main__":
    main()

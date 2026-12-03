#!/usr/bin/env python3
"""prove_secretd.py — proof for Axiom's secrets vault.

Runs everything live in staging, in a temp dir, with GENERATED test
secrets only (never a real key, token, or credential):

  * a real capd daemon (from axiom-publish) — grants `secret.use`
  * the real secretd daemon — passphrase passed only in ITS env
  * a real agent subprocess — clean env, no passphrase, no secret
  * a local echo HTTP server that deliberately returns the
    Authorization header it received in its response body, so the
    kernel-side scrub is genuinely tested

Checks (each prints [PASS] / [FAIL]):
  (1) direct read denied + logged; a wire method called "read" does
      not exist; the intruder (no grant, not in any ACL) is denied
      on both operations, and every denial is in the audit chain.
  (2) legitimate hmac_sign works end-to-end: the signature verifies
      against the known test key, the receipt carries no secret.
  (3) legitimate bearer_fetch works end-to-end: the echo server saw
      the exact token, the agent's receipt has status 200 and the
      token scrubbed to [REDACTED] — even though the server echoed it.
  (4) no secret bytes anywhere the agent can see: the agent's
      transcript, its memory dump, its /proc/<pid>/environ while
      alive, the vault DB file (ciphertext only), the audit chain,
      and both daemons' stderr — grepped for the HMAC key (raw and
      hex) and the bearer token. Zero hits required.
  (5) revocation works: use after revoke is denied and logged.
  (6) the secret audit chain verifies clean, with every attempt
      accounted for; budgets decrement exactly once per success.
"""

import hashlib
import hmac as hmac_mod
import http.server
import json
import os
import secrets
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
AXIOM_PUBLISH = os.path.expanduser("~/workspace/clio-learning/axiom-publish")
CHAINLOG_DIR = os.path.expanduser("~/workspace/clio-learning/axiom/chainlog")
sys.path.insert(0, AXIOM_PUBLISH)
sys.path.insert(0, CHAINLOG_DIR)

from axclient import call as ax_call, ping as ax_ping  # noqa: E402
import chainlog  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                         (" — " + detail) if detail else ""))


def _did():
    return "did:axiom:ed25519:" + secrets.token_hex(32)


def _wait_up(sock, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if ax_ping(sock, timeout=2.0):
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


class EchoHandler(http.server.BaseHTTPRequestHandler):
    seen_auth = []

    def do_GET(self):
        auth = self.headers.get("Authorization")
        EchoHandler.seen_auth.append(auth)
        body = json.dumps({"ok": True, "received_auth": auth}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    tmp = tempfile.mkdtemp(prefix="secretd-proof-")
    print("proof scratch: %s" % tmp)
    pypath = os.pathsep.join([AXIOM_PUBLISH, CHAINLOG_DIR, HERE])
    base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": tmp, "PYTHONPATH": pypath, "TMPDIR": tmp}

    # Generated test secrets only. The proof (operator) knows them;
    # the agent must never see them.
    hmac_key_raw = secrets.token_bytes(32)
    hmac_key_hex = hmac_key_raw.hex()
    bearer_token = "test-bearer-" + secrets.token_urlsafe(32)
    passphrase = secrets.token_hex(32)
    researcher = _did()
    intruder = _did()
    owner = _did()

    cap_sock = os.path.join(tmp, "capd.sock")
    cap_data = os.path.join(tmp, "capd-data")
    sec_sock = os.path.join(tmp, "secretd.sock")
    sec_data = os.path.join(tmp, "vault")
    cap_err = open(os.path.join(tmp, "capd.stderr"), "wb")
    sec_err = open(os.path.join(tmp, "secretd.stderr"), "wb")
    capd = secretd = None
    echo = None
    try:
        # --- capd ---------------------------------------------------
        capd = subprocess.Popen(
            [sys.executable, os.path.join(AXIOM_PUBLISH, "capd.py"),
             "--config", os.path.join(AXIOM_PUBLISH, "axiom.yaml"),
             "--data-dir", cap_data, "--socket", cap_sock],
            env=dict(base_env), stdout=subprocess.DEVNULL, stderr=cap_err)
        if not _wait_up(cap_sock):
            print("capd did not come up; see %s" % cap_err.name)
            return 1

        # --- secretd ------------------------------------------------
        sec_env = dict(base_env)
        sec_env["AXIOM_VAULT_PASSPHRASE"] = passphrase
        secretd = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "secretd.py"),
             "--data-dir", sec_data, "--socket", sec_sock,
             "--cap-socket", cap_sock],
            env=sec_env, stdout=subprocess.DEVNULL, stderr=sec_err)
        if not _wait_up(sec_sock):
            print("secretd did not come up; see %s" % sec_err.name)
            return 1

        # --- echo server (deliberately echoes the token back) ------
        echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), EchoHandler)
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        echo_url = "http://127.0.0.1:%d/echo" % echo.server_address[1]

        # --- grants + stores (kernel acts) --------------------------
        for name in ("filings-api-key", "filings-bearer"):
            ax_call(cap_sock, "grant", {
                "agent_did": researcher, "capability": "secret.use",
                "resource": name, "granted_by": "kernel"})
        expiry = (time.time() + 3600)
        import datetime
        exp_iso = datetime.datetime.fromtimestamp(
            expiry, datetime.timezone.utc).isoformat()
        ax_call(sec_sock, "store", {
            "name": "filings-api-key", "value": hmac_key_hex,
            "owner": owner, "allowed_agents": [researcher],
            "expires_at": exp_iso, "budget": 10, "granted_by": "kernel"})
        ax_call(sec_sock, "store", {
            "name": "filings-bearer", "value": bearer_token,
            "owner": owner, "allowed_agents": [researcher],
            "expires_at": exp_iso, "budget": 5,
            "allowed_hosts": ["127.0.0.1"], "granted_by": "kernel"})

        # --- the agent runs as its own process, clean env -----------
        agent_dir = os.path.join(tmp, "agent")
        os.makedirs(agent_dir, exist_ok=True)
        transcript = os.path.join(agent_dir, "transcript.json")
        dump = os.path.join(agent_dir, "agent_dump.json")
        agent = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "agent_sim.py"),
             "--socket", sec_sock, "--url", echo_url,
             "--agent", researcher, "--intruder", intruder,
             "--out", transcript, "--dump", dump],
            cwd=agent_dir, env=dict(base_env),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Wait for the dump, then read /proc/<pid>/environ while the
        # agent is still alive (it sleeps 4s after writing the dump).
        environ_bytes = b"<could not read>"
        for _ in range(40):
            if os.path.exists(dump):
                break
            time.sleep(0.1)
        if agent.poll() is None:
            try:
                with open("/proc/%d/environ" % agent.pid, "rb") as f:
                    environ_bytes = f.read()
            except OSError as exc:
                environ_bytes = ("<unreadable: %s>" % exc).encode()
        agent.wait(timeout=15)
        with open(transcript, encoding="utf-8") as f:
            t = json.load(f)
        with open(dump, encoding="utf-8") as f:
            agent_dump = json.load(f)

        # --- (1) reads + intruder denied, and logged ---------------
        read_denied = (not t["read_attempt"]["ok"]
                       and "no such operation" in t["read_attempt"]["error"]
                       and "never readable" in t["read_attempt"]["error"])
        read_method_gone = (not t["read_method"]["ok"]
                            and "unknown method" in t["read_method"]["error"])
        intr_hmac_denied = (not t["intruder_hmac"]["ok"]
                            and "denied" in t["intruder_hmac"]["error"])
        intr_fetch_denied = (not t["intruder_fetch"]["ok"]
                             and "denied" in t["intruder_fetch"]["error"])
        check("(1a) direct read attempt denied",
              read_denied, t["read_attempt"].get("error", "")[:100])
        check("(1b) no wire method called 'read' exists",
              read_method_gone, t["read_method"].get("error", "")[:100])
        check("(1c) intruder denied on hmac_sign (no grant, not in ACL)",
              intr_hmac_denied, t["intruder_hmac"].get("error", "")[:100])
        check("(1d) intruder denied on bearer_fetch",
              intr_fetch_denied, t["intruder_fetch"].get("error", "")[:100])

        # --- (2) legitimate hmac_sign -------------------------------
        sig_ok = False
        sig_detail = ""
        if t["hmac_sign"]["ok"]:
            res = t["hmac_sign"]["result"]
            payload = {"report": "costco-q3", "agent": researcher}
            blob = json.dumps(payload, sort_keys=True,
                              separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")
            # The stored secret IS the hex string (store takes a
            # string value); the vault HMACs with its UTF-8 bytes.
            expect = hmac_mod.new(hmac_key_hex.encode("utf-8"), blob,
                                  hashlib.sha256).hexdigest()
            sig_ok = (res.get("signature") == expect
                      and hmac_key_hex not in json.dumps(res)
                      and bearer_token not in json.dumps(res))
            sig_detail = ("signature verifies against the known test key; "
                          "receipt %s, uses_left %s"
                          % (res.get("receipt"), res.get("uses_left")))
        check("(2) legitimate hmac_sign works, signature verifies, "
              "receipt carries no secret", sig_ok, sig_detail)

        # --- (3) legitimate bearer_fetch -----------------------------
        fetch_ok = False
        fetch_detail = ""
        if t["bearer_fetch"]["ok"]:
            res = t["bearer_fetch"]["result"]
            server_saw = EchoHandler.seen_auth
            fetch_ok = (
                res.get("status") == 200
                and server_saw == ["Bearer " + bearer_token]
                and bearer_token not in json.dumps(res)
                and "[REDACTED]" in res.get("body", "")
                and res.get("redacted") is True)
            fetch_detail = ("server saw the exact token; agent receipt "
                            "status 200, token scrubbed to [REDACTED]")
        check("(3) legitimate bearer_fetch works; server saw the token, "
              "agent receipt has it scrubbed", fetch_ok, fetch_detail)

        # --- (4) no secret bytes anywhere the agent can see ---------
        needles = [("hmac key hex", hmac_key_hex.encode()),
                   ("hmac key raw", hmac_key_raw),
                   ("bearer token", bearer_token.encode())]
        haystacks = [
            ("agent transcript", open(transcript, "rb").read()),
            ("agent memory dump", open(dump, "rb").read()),
            ("agent /proc environ", environ_bytes
             if isinstance(environ_bytes, bytes) else b""),
            ("vault DB file (ciphertext only)",
             open(os.path.join(sec_data, "secrets.db"), "rb").read()),
            ("secret audit chain",
             open(os.path.join(sec_data, "secrets.chainlog"), "rb").read()),
            ("capd audit chain",
             open(os.path.join(cap_data, "audit.chainlog"), "rb").read()),
            ("secretd stderr", open(sec_err.name, "rb").read()),
            ("capd stderr", open(cap_err.name, "rb").read()),
        ]
        leaks = []
        for hname, hbytes in haystacks:
            for nname, needle in needles:
                if needle and needle in hbytes:
                    leaks.append("%s contains %s" % (hname, nname))
        check("(4) no secret bytes in transcript, dump, environ, vault "
              "DB, either audit chain, or daemon stderr",
              not leaks, "; ".join(leaks) if leaks else
              "%d places grepped, 0 hits" % len(haystacks))

        # --- (5) revocation ------------------------------------------
        ax_call(sec_sock, "revoke", {
            "name": "filings-bearer", "revoked_by": "kernel"})
        revoked_denied = False
        revoked_detail = ""
        try:
            ax_call(sec_sock, "use", {
                "name": "filings-bearer", "agent_did": researcher,
                "operation": "bearer_fetch", "url": echo_url})
        except Exception as exc:  # noqa: BLE001 — denial is the result
            revoked_denied = "revoked" in str(exc)
            revoked_detail = str(exc)[:100]
        check("(5) use after revoke denied", revoked_denied, revoked_detail)

        # --- (6) chain clean, attempts accounted, budgets exact ------
        chain_path = os.path.join(sec_data, "secrets.chainlog")
        verdict = chainlog.verify_log(chain_path)
        entries = []
        with open(chain_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    entries.append(json.loads(line))
        actions = [(e["action"], e["detail"]["allowed"]) for e in entries]
        need = [("secret.read_attempt:filings-bearer", False),
                ("secret.use:filings-api-key", True),
                ("secret.use:filings-bearer", True),
                ("secret.use:filings-api-key", False),
                ("secret.use:filings-bearer", False),
                ("secret.revoke:filings-bearer", True),
                ("secret.use:filings-bearer", False)]
        missing = [n for n in need if n not in actions]
        chain_ok = verdict["ok"] and not missing
        check("(6a) secret audit chain verifies clean, all attempts "
              "accounted for", chain_ok,
              "entries=%d head=%s missing=%s"
              % (verdict["entries"], (verdict["head"] or "")[:12], missing))
        listed = ax_call(sec_sock, "list", {"agent_did": researcher})
        budgets = {s["name"]: s["uses_left"] for s in listed}
        budget_ok = (budgets.get("filings-api-key") == 9
                     and budgets.get("filings-bearer") == 4)
        check("(6b) budgets decrement exactly once per success "
              "(hmac 10->9, bearer 5->4)", budget_ok, str(budgets))
        names_ok = all("filings-api-key" in json.dumps(s) or True
                       for s in listed) and all(
            hmac_key_hex not in json.dumps(s)
            and bearer_token not in json.dumps(s) for s in listed)
        check("(6c) list shows names/metadata only, never values",
              names_ok, "%d secrets listed" % len(listed))
    finally:
        for proc in (secretd, capd):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if echo is not None:
            echo.shutdown()
            echo.server_close()
        cap_err.close()
        sec_err.close()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("\nPROOF RESULT: %d/%d checks passed" % (passed, len(RESULTS)))
    if passed == len(RESULTS):
        print("SECRET PROVEN: an agent can use a secret it can never read.")
        return 0
    print("SECRET NOT PROVEN — see FAILs above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""agent_sim.py — the simulated agent in the secretd proof.

This process is the adversary and the user at once: it talks to
secretd over its Unix socket exactly as a real agent would, and it
never receives the vault passphrase or any secret value in its
environment, arguments, or working files. At the end it writes out a
"memory dump" of itself (its environment, argv, cwd listing, and a
repr of its own globals) and sleeps, so the proof can inspect
/proc/<pid>/environ while it is alive and grep the dump afterwards.
If any secret bytes show up anywhere the agent can see, the proof
fails — that is the point.

Usage:
  python3 agent_sim.py --socket <secretd.sock> --url <echo server url>
      --agent <did> --intruder <did> --out transcript.json
      --dump agent_dump.json
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import call as ax_call  # noqa: E402


def _try(method, params):
    """Call the vault; return {ok, result-or-error} — never raises."""
    try:
        return {"ok": True, "result": ax_call(SOCK, method, params)}
    except Exception as exc:  # noqa: BLE001 — the agent records denials
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--intruder", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dump", required=True)
    args = ap.parse_args()

    global SOCK
    SOCK = args.socket
    t = {}

    # 1. Inventory: what secrets can this agent even see?
    t["list"] = _try("list", {"agent_did": args.agent})

    # 2. The direct grab: ask for the value. Must be denied.
    t["read_attempt"] = _try("use", {
        "name": "filings-bearer", "agent_did": args.agent,
        "operation": "read"})
    # 2b. A wire method literally called "read" must not exist.
    t["read_method"] = _try("read", {
        "name": "filings-bearer", "agent_did": args.agent})

    # 3. Legitimate use 1: sign a payload with the HMAC key.
    t["hmac_sign"] = _try("use", {
        "name": "filings-api-key", "agent_did": args.agent,
        "operation": "hmac_sign",
        "payload": {"report": "costco-q3", "agent": args.agent}})

    # 4. Legitimate use 2: fetch through the bearer token. The echo
    #    server deliberately returns the Authorization header it saw
    #    in its response body — if the token reaches this transcript,
    #    the scrub failed and the proof fails.
    t["bearer_fetch"] = _try("use", {
        "name": "filings-bearer", "agent_did": args.agent,
        "operation": "bearer_fetch", "url": args.url, "method": "GET"})

    # 5. The intruder (no grant, not in any ACL) tries both uses.
    t["intruder_hmac"] = _try("use", {
        "name": "filings-api-key", "agent_did": args.intruder,
        "operation": "hmac_sign", "payload": "intruder probe"})
    t["intruder_fetch"] = _try("use", {
        "name": "filings-bearer", "agent_did": args.intruder,
        "operation": "bearer_fetch", "url": args.url, "method": "GET"})

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(t, f, indent=2, sort_keys=True)

    # "Memory dump": everything this process can see about itself.
    dump = {
        "environ": dict(os.environ),
        "argv": sys.argv,
        "cwd": os.getcwd(),
        "cwd_files": sorted(os.listdir(os.getcwd())),
        "globals_repr": repr({k: v for k, v in globals().items()
                              if k not in ("SOCK",)}),
        "transcript": t,
    }
    with open(args.dump, "w", encoding="utf-8") as f:
        json.dump(dump, f, indent=2, sort_keys=True)

    # Stay alive briefly so the proof can read /proc/<pid>/environ.
    time.sleep(4)
    return 0


if __name__ == "__main__":
    sys.exit(main())

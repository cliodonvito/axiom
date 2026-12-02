#!/usr/bin/env python3
"""ax.py — Axiom-0 client: talk to a service from the command line.

Usage:
  python3 ax.py <service> <method> [key=value ...]
  python3 ax.py idd generate name=agent-a
  python3 ax.py idd list
  python3 ax.py memd append agent_did=<did> kind=note content="hello" tags=demo
  python3 ax.py busd publish-signed topic=general sender=agent-a message="hi"
  python3 ax.py busd poll topic=general since=0

publish-signed is a client-side helper: it signs the canonical bus payload
"<topic>\\n<message>" with the sender's idd key, then publishes it. The bus
verifies that signature before accepting the message.
"""

import argparse
import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import call  # noqa: E402


def _load_config():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "axiom.yaml")
    with open(path) as f:
        return yaml.safe_load(f), os.path.dirname(path)


def _parse_kv(args):
    params = {}
    for a in args:
        if "=" not in a:
            raise SystemExit("expected key=value, got %r" % a)
        k, v = a.split("=", 1)
        if v.startswith("[") or v.startswith("{"):
            try:
                v = json.loads(v)
            except json.JSONDecodeError:
                pass
        params[k] = v
    return params


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 client")
    ap.add_argument("service")
    ap.add_argument("method")
    ap.add_argument("params", nargs="*")
    args = ap.parse_args()

    cfg, base = _load_config()
    if args.service not in cfg["services"]:
        raise SystemExit("unknown service %r (have: %s)"
                         % (args.service, ", ".join(cfg["services"])))
    sock = os.path.join(base, cfg["services"][args.service]["socket"])
    params = _parse_kv(args.params)

    if args.service == "busd" and args.method == "publish-signed":
        # client-side: sign the canonical payload via idd, then publish
        topic = params["topic"]
        sender = params["sender"]
        message = params["message"]
        idd_sock = os.path.join(base, cfg["services"]["idd"]["socket"])
        sig = call(idd_sock, "sign",
                   {"name": sender, "message": topic + "\n" + message})
        who = call(idd_sock, "get", {"name": sender})
        result = call(sock, "publish", {
            "topic": topic,
            "sender_did": who["did"],
            "message": message,
            "signature": sig["signature"],
        })
        if result.get('allowed') is False:
            print(json.dumps(result, indent=2))
            sys.exit(3)
        print(json.dumps(result, indent=2))
        return

    result = call(sock, args.method, params)
    if isinstance(result, dict) and result.get('allowed') is False:
        print(json.dumps(result, indent=2))
        sys.exit(3)
    print(json.dumps(result, indent=2))


def capd_check(agent_did, capability, resource):
    idd_sock = os.path.join(base, cfg["services"]["idd"]["socket"])
    result = call(idd_sock, "check", {
        "agent_did": agent_did,
        "capability": capability,
        "resource": resource,
    })
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

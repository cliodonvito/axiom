#!/usr/bin/env python3
"""smoke_test.py — Axiom-0 acceptance test (runs ON the server).

Assumes the stack was started via `python3 axiom.py start` (or starts it
itself if it is down). Steps:
  1. All four services answer ping.
  2. idd: create identities smoke-a and smoke-b (reused if they exist).
  2b. capd: kernel grants smoke-a mem.append; check allows it, check denies
      smoke-b; delegation narrows (cannot outlive the granter); revoke denies;
      a short-lived grant expires; audit logs the denial. A persistent
      mem.search grant to smoke-a is left in place for step 7.
  3. busd: smoke-a publishes a signed message; smoke-b polls it; the
     signature verifies via idd. A tampered signature is REJECTED.
  4. busd task board: post -> claim (smoke-b) -> done (smoke-b).
  5. memd: append 3 entries; search finds them; snapshot "smoke-1".
  6. Supervisor restart: kill memd, confirm it comes back on its own.
  7. Full stack restart (axiom.py stop + start); memory entries AND the
     task board state must survive; the capd grant from step 2b must survive too.
Prints PASS/FAIL per step and a summary. Exit 0 iff everything passes.

Usage: python3 smoke_test.py [--config axiom.yaml]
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import call, ping  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                         (" — " + detail) if detail else ""), flush=True)
    return ok


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 smoke test")
    ap.add_argument("--config", default=None)
    args = ap.parse_args()
    base = os.path.dirname(os.path.abspath(__file__))
    config = args.config or os.path.join(base, "axiom.yaml")
    with open(config) as f:
        cfg = yaml.safe_load(f)

    def sock(name):
        return os.path.join(base, cfg["services"][name]["socket"])

    def run_axiom(*argv):
        return subprocess.run(
            [sys.executable, os.path.join(base, "axiom.py"), *argv,
             "--config", config],
            capture_output=True, text=True, timeout=60,
        )

    # 0. make sure the stack is up
    if not all(ping(sock(n), timeout=2.0) for n in ("idd", "busd", "memd", "capd")):
        print("stack not up; starting it...")
        r = run_axiom("start")
        print(r.stdout)
        if r.returncode != 0:
            print(r.stderr)
            check("stack starts", False, "axiom.py start failed")
            return 1

    check("all services answer ping",
          all(ping(sock(n), timeout=5.0) for n in ("idd", "busd", "memd", "capd")))

    # 1. identities
    dids = {}
    for name in ("smoke-a", "smoke-b"):
        try:
            r = call(sock("idd"), "generate", {"name": name})
            dids[name] = r["did"]
            print("  generated %s: %s" % (name, r["did"]))
        except RuntimeError as e:
            if "already exists" in str(e):
                r = call(sock("idd"), "get", {"name": name})
                dids[name] = r["did"]
                print("  reused %s: %s" % (name, r["did"]))
            else:
                raise
    check("identities smoke-a/smoke-b exist",
          dids.get("smoke-a", "").startswith("did:axiom:ed25519:")
          and dids.get("smoke-b", "").startswith("did:axiom:ed25519:"),
          "%s / %s" % (dids.get("smoke-a"), dids.get("smoke-b")))

    # 1b. capability registry: grant -> check -> deny -> delegate -> revoke -> expire
    cap = lambda method, params: call(sock("capd"), method, params)
    g_a = cap("grant", {"agent_did": dids["smoke-a"], "capability": "mem.append",
                        "granted_by": "kernel", "note": "smoke test"})
    check("capd grant mem.append to smoke-a", "grant_id" in g_a,
          "grant_id=%s" % g_a.get("grant_id"))
    ok_a = cap("check", {"agent_did": dids["smoke-a"], "capability": "mem.append"})
    check("capd check allows the holder", ok_a.get("allowed") is True,
          str(ok_a))
    no_b = cap("check", {"agent_did": dids["smoke-b"], "capability": "mem.append"})
    check("capd check denies the non-holder", no_b.get("allowed") is False,
          no_b.get("reason", ""))
    audit = cap("audit", {"agent_did": dids["smoke-b"], "limit": 5})
    check("capd audit logs the denial",
          any(e["kind"] == "check" and e["allowed"] is False for e in audit),
          "%d audit entries for smoke-b" % len(audit))
    # delegation: smoke-a grants smoke-b mem.append for 1 hour — allowed,
    # because smoke-a holds it with no expiry.
    exp_1h = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(hours=1)).isoformat()
    g_b = cap("grant", {"agent_did": dids["smoke-b"], "capability": "mem.append",
                        "expires_at": exp_1h, "granted_by": dids["smoke-a"]})
    check("capd delegation within the granter's grant works",
          "grant_id" in g_b, "grant_id=%s" % g_b.get("grant_id"))
    ok_b = cap("check", {"agent_did": dids["smoke-b"], "capability": "mem.append"})
    check("capd check allows the delegatee", ok_b.get("allowed") is True)
    # narrowing: smoke-b may NOT grant a 2-day mem.append — its own grant
    # expires in 1 hour, and delegation can never outlive the granter.
    exp_2d = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=2)).isoformat()
    try:
        cap("grant", {"agent_did": dids["smoke-a"], "capability": "mem.append",
                      "expires_at": exp_2d, "granted_by": dids["smoke-b"]})
        check("capd delegation cannot outlive the granter", False,
              "over-long grant was accepted!")
    except RuntimeError as e:
        check("capd delegation cannot outlive the granter",
              "outlive" in str(e), str(e)[:120])
    # revoke: smoke-b loses mem.append again.
    rev = cap("revoke", {"grant_id": g_b["grant_id"], "revoked_by": "kernel"})
    check("capd revoke works", rev.get("revoked") == 1, str(rev))
    no_b2 = cap("check", {"agent_did": dids["smoke-b"], "capability": "mem.append"})
    check("capd check denies after revoke",
          no_b2.get("allowed") is False and "revoked" in no_b2.get("reason", ""),
          no_b2.get("reason", ""))
    # expiry: a 2-second grant to smoke-b, then it must stop working.
    exp_2s = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(seconds=2)).isoformat()
    cap("grant", {"agent_did": dids["smoke-b"], "capability": "mem.search",
                  "expires_at": exp_2s, "granted_by": "kernel"})
    time.sleep(3)
    no_exp = cap("check", {"agent_did": dids["smoke-b"], "capability": "mem.search"})
    check("capd check denies an expired grant",
          no_exp.get("allowed") is False and "expired" in no_exp.get("reason", ""),
          no_exp.get("reason", ""))
    # persistent grant, left in place so step 7 can prove it survives restart.
    cap("grant", {"agent_did": dids["smoke-a"], "capability": "mem.search",
                  "granted_by": "kernel", "note": "smoke persistence grant"})
    check("capd persistent grant in place",
          cap("check", {"agent_did": dids["smoke-a"],
                        "capability": "mem.search"}).get("allowed") is True)

    # 2. signed bus message A -> B
    topic, message = "general", "hello from smoke-a, seq check 1"
    sig = call(sock("idd"), "sign",
               {"name": "smoke-a", "message": topic + "\n" + message})["signature"]
    pub = call(sock("busd"), "publish", {
        "topic": topic, "sender_did": dids["smoke-a"],
        "message": message, "signature": sig,
    })
    check("signed publish accepted", "seq" in pub, "seq=%s" % pub.get("seq"))
    polled = call(sock("busd"), "poll", {"topic": topic, "since": 0})
    found = [m for m in polled if m["message"] == message]
    check("B polls the message", len(found) == 1,
          "%d message(s) on topic %r" % (len(polled), topic))
    if found:
        v = call(sock("idd"), "verify", {
            "did": found[0]["sender_did"], "message": topic + "\n" + message,
            "signature": found[0]["signature"],
        })
        check("signature verifies via idd", v.get("valid") is True)
    # negative: tampered signature must be rejected
    try:
        bad = bytearray(bytes.fromhex(sig))
        bad[5] ^= 1
        call(sock("busd"), "publish", {
            "topic": topic, "sender_did": dids["smoke-a"],
            "message": message, "signature": bytes(bad).hex(),
        })
        check("tampered signature rejected", False, "publish was accepted!")
    except RuntimeError as e:
        check("tampered signature rejected", "signature verification failed" in str(e),
              str(e)[:120])

    # 3. task board
    t = call(sock("busd"), "task_post", {
        "title": "Smoke task: dossier on Costco",
        "details": "test task for the Axiom-0 smoke test",
        "posted_by": dids["smoke-a"],
    })
    tid = t["task_id"]
    c = call(sock("busd"), "task_claim",
             {"task_id": tid, "claimed_by": dids["smoke-b"]})
    d = call(sock("busd"), "task_done", {
        "task_id": tid, "done_by": dids["smoke-b"],
        "result": "dossier delivered (smoke test)",
    })
    got = call(sock("busd"), "task_get", {"task_id": tid})
    check("task board post -> claim -> done",
          c.get("status") == "claimed" and d.get("status") == "done"
          and got["status"] == "done"
          and got["result"] == "dossier delivered (smoke test)",
          "task_id=%d status=%s" % (tid, got["status"]))

    # 4. memory: append 3, search, snapshot
    entries = []
    for kind, content in (
        ("note", "Axiom-0 smoke note one: the kernel boots."),
        ("finding", "Axiom-0 smoke finding: signed bus messages verify."),
        ("lesson", "Axiom-0 smoke lesson: memory must survive restart."),
    ):
        r = call(sock("memd"), "append", {
            "agent_did": dids["smoke-a"], "kind": kind, "content": content,
            "tags": ["smoke"],
        })
        entries.append((r["id"], content))
    check("memd append x3", len(entries) == 3,
          "ids=%s" % [e[0] for e in entries])
    found = call(sock("memd"), "search", {"query": "Axiom-0 smoke"})
    check("memd search finds all 3", len(found) == 3,
          "found %d" % len(found))
    snap_name = "smoke-1"
    try:
        snap = call(sock("memd"), "snapshot", {"name": snap_name})
    except RuntimeError as e:
        if "already exists" in str(e):
            snap_name = "smoke-1-%d" % int(time.time())
            snap = call(sock("memd"), "snapshot", {"name": snap_name})
        else:
            raise
    snaps = call(sock("memd"), "list_snapshots", {})
    check("memd snapshot + list",
          any(s["name"] == snap_name for s in snaps)
          and snap["entry_count"] >= 3,
          "snapshot %r entries=%s" % (snap_name, snap["entry_count"]))

    # 5. supervisor restart: kill memd, it must come back on its own
    with open(os.path.join(base, "run", "memd.pid")) as f:
        old_pid = int(f.read().strip())
    os.kill(old_pid, signal.SIGTERM)
    new_pid = None
    deadline = time.time() + 15
    while time.time() < deadline:
        time.sleep(1)
        try:
            with open(os.path.join(base, "run", "memd.pid")) as f:
                p = int(f.read().strip())
            if p != old_pid and ping(sock("memd"), timeout=2.0):
                new_pid = p
                break
        except (FileNotFoundError, ValueError):
            continue
    check("supervisor restarts killed memd",
          new_pid is not None,
          "old pid %d -> new pid %s" % (old_pid, new_pid))

    # 6. full stack restart: stop everything, start everything
    r = run_axiom("stop")
    time.sleep(1)
    stopped = not any(ping(sock(n), timeout=2.0) for n in ("idd", "busd", "memd", "capd"))
    check("stack stops cleanly", stopped, r.stdout.strip().splitlines()[-1]
          if r.stdout.strip() else "")
    r = run_axiom("start")
    check("stack starts again", r.returncode == 0,
          r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[:200])
    time.sleep(1)

    # 7. persistence after full restart
    after = call(sock("memd"), "list", {"limit": 50})
    after_contents = {e["content"] for e in after}
    check("memory survives full restart",
          all(c in after_contents for _, c in entries),
          "%d entries listed, all 3 smoke entries present" % len(after))
    got2 = call(sock("busd"), "task_get", {"task_id": tid})
    check("task board survives full restart",
          got2["status"] == "done"
          and got2["result"] == "dossier delivered (smoke test)",
          "task_id=%d status=%s" % (tid, got2["status"]))
    grants_after = call(sock("capd"), "list", {"agent_did": dids["smoke-a"]})
    check("capd grants survive full restart",
          any(g["capability"] == "mem.search" and g["status"] == "active"
              for g in grants_after)
          and call(sock("capd"), "check",
                   {"agent_did": dids["smoke-a"],
                    "capability": "mem.search"}).get("allowed") is True,
          "%d grant(s) for smoke-a" % len(grants_after))
    check("services answer ping after restart",
          all(ping(sock(n), timeout=5.0) for n in ("idd", "busd", "memd", "capd")))

    print()
    failed = [n for n, ok, _ in RESULTS if not ok]
    print("SMOKE TEST: %d/%d passed" % (len(RESULTS) - len(failed), len(RESULTS)))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

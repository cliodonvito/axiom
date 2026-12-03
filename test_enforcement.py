#!/usr/bin/env python3
"""test_enforcement.py - A5b enforcement test (SHRUNK reference, round 14).
Same 51 checks as the round-13 reference (27,816 bytes), same call shapes
and gates - compacted so the loop model can reproduce it in one generation.
Runs from axiom/; starts the stack itself if down. Prints [PASS]/[FAIL]
per check + ALL PASS; exit 0 only if all pass.
Shapes: generate needs granted_by='kernel' (get on 'already exists');
grant replies carry grant_id (never id); no capd delegate call -
delegation IS a grant with granted_by = granter's DID; revoke needs
revoked_by='kernel'; sign with name over topic + chr(10) + message;
publish needs topic + sender_did + message + signature; poll/list need
agent_did; denials are answer dicts {allowed: False}, never exceptions
(only malformed requests raise). Grants persist across attempts:
revoke_all runs at START and END, and every temporary grant to
smoke-b/smoke-c is revoked in its own check.
"""
import argparse, datetime as dt, json, os, shutil, signal, sqlite3
import subprocess, sys, tempfile, time
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from axclient import call, ping  # noqa: E402
import chainlog  # noqa: E402  (Axiom-1: chain format, for the scratch test)
from capd import CapService  # noqa: E402  (Axiom-1: startup-refusal test)
R = []


def check(n, ok):
    R.append((n, bool(ok)))
    print("[%s] %s" % ("PASS" if ok else "FAIL", n), flush=True)


def denied(r):
    return isinstance(r, dict) and r.get("allowed") is False


def exp(s):
    return (dt.datetime.now(dt.timezone.utc)
            + dt.timedelta(seconds=s)).isoformat()


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 enforcement test")
    ap.add_argument("--config", default=None)
    a = ap.parse_args()
    base = os.path.dirname(os.path.abspath(__file__))
    cfgp = a.config or os.path.join(base, "axiom.yaml")
    if not os.path.isabs(cfgp):
        cfgp = os.path.join(base, cfgp)
    cfg = yaml.safe_load(open(cfgp))
    S = lambda n: os.path.join(base, cfg["services"][n]["socket"])
    AX = lambda *v: subprocess.run(
        [sys.executable, os.path.join(base, "axiom.py"), *v,
         "--config", cfgp], capture_output=True, text=True, timeout=60)
    if not all(ping(S(n), timeout=2.0) for n in ("idd", "busd", "memd", "capd")):
        r = AX("start")
        print(r.stdout)
        if r.returncode != 0:
            print(r.stderr)
            check("stack starts", False)
            return 1
    check("all services answer ping", all(
        ping(S(n), timeout=5.0) for n in ("idd", "busd", "memd", "capd")))
    cap = lambda m, p: call(S("capd"), m, p)
    I = lambda m, p: call(S("idd"), m, p)
    B = lambda m, p: call(S("busd"), m, p)
    M = lambda m, p: call(S("memd"), m, p)
    dids = {}

    def grant(did, c, by="kernel", ex=None, note=""):
        p = {"agent_did": did, "capability": c, "granted_by": by}
        if ex is not None:
            p["expires_at"] = ex
        if note:
            p["note"] = note
        return cap("grant", p)

    def allowed(did, c):
        return cap("check", {"agent_did": did, "capability": c}
                   ).get("allowed") is True

    def rv(gid):
        return cap("revoke", {"grant_id": gid, "revoked_by": "kernel"})

    def revoke_all(did):
        if not did:
            return 0
        try:
            gs = cap("list", {"agent_did": did})
        except Exception:
            return 0
        n = 0
        for g in gs:
            if g.get("status") == "revoked":
                continue
            try:
                rv(g["grant_id"])
                n += 1
            except Exception:
                pass
        return n

    def sign(name, topic, msg):
        return I("sign", {"name": name,
                          "message": topic + chr(10) + msg})["signature"]

    def publish(name, did, topic, msg):
        return B("publish", {"topic": topic, "sender_did": did,
                             "message": msg,
                             "signature": sign(name, topic, msg)})

    def append(did, content, kind="finding"):
        return M("append", {"agent_did": did, "kind": kind,
                            "content": content, "tags": ["enforce"]})

    try:
        for name in ("smoke-a", "smoke-b", "smoke-c"):
            try:
                dids[name] = I("generate", {"name": name,
                                            "granted_by": "kernel"})["did"]
            except RuntimeError as e:
                if "already exists" in str(e):
                    dids[name] = I("get", {"name": name})["did"]
                else:
                    raise
        check("identities exist",
              all(dids.get(n, "").startswith("did:axiom:ed25519:")
                  for n in ("smoke-a", "smoke-b", "smoke-c")))
        for name in ("smoke-b", "smoke-c"):
            revoke_all(dids[name])  # START CLEANUP
        a_, b_, c_ = dids["smoke-a"], dids["smoke-b"], dids["smoke-c"]
        g = grant(a_, "mem.append", note="smoke test")
        check("1b grant", "grant_id" in g)
        check("1b holder allowed", allowed(a_, "mem.append"))
        check("1b non-holder denied",
              not allowed(b_, "mem.append"))
        au = cap("audit", {"agent_did": b_, "limit": 5})
        check("1b audit logs denial",
              any(e["kind"] == "check" and e["allowed"] is False for e in au))
        # -- Axiom-1 chainlog checks (8): the audit log is hash-chained.
        # (a) verify-clean: wire verify reports ok with entries equal to
        # the audit table's row count (read straight from SQLite — the
        # audit wire method caps at 500 rows, the table does not).
        # (b) tamper detection via the wire: flip one field of the last
        # chain entry, verify must fail at exactly that seq; the chain
        # is restored byte-for-byte before any further audit write.
        # (c) startup refusal: a scratch CapService over a corrupt chain
        # refuses to start. No audit write happens between the tamper
        # and the restore in (b) — appending onto a broken chain
        # refuses, so any write there would fail.
        data_dir = os.path.join(base, "data")
        chain_path = os.path.join(data_dir, "audit.chainlog")
        db_path = os.path.join(data_dir, "caps.db")

        def audit_row_count():
            con = sqlite3.connect(
                "file:%s?mode=ro" % db_path, uri=True, timeout=5)
            try:
                return con.execute(
                    "SELECT COUNT(*) FROM audit").fetchone()[0]
            finally:
                con.close()

        v = cap("verify", {})
        check("(8) chain verify clean after grant+check",
              v.get("ok") is True
              and v.get("entries") == audit_row_count())
        with open(chain_path, "rb") as f:
            chain_bytes = f.read()
        lines = chain_bytes.decode("utf-8").splitlines()
        tampered = json.loads(lines[-1])
        tampered_seq = tampered["seq"]
        tampered["detail"]["allowed"] = not tampered["detail"]["allowed"]
        lines[-1] = json.dumps(tampered, sort_keys=True,
                               separators=(",", ":"))
        with open(chain_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        try:
            v2 = cap("verify", {})
            check("(8) wire verify catches tampered entry",
                  v2.get("ok") is False
                  and v2.get("first_bad_seq") == tampered_seq)
        finally:
            with open(chain_path, "wb") as f:
                f.write(chain_bytes)
        v3 = cap("verify", {})
        check("(8) chain clean again after restore",
              v3.get("ok") is True
              and v3.get("entries") == audit_row_count())
        scratch = tempfile.mkdtemp(prefix="axiom-chain-test-")
        try:
            scratch_sock = os.path.join(scratch, "capd.sock")
            svc = CapService(scratch_sock, scratch)
            svc._grant({"agent_did": a_, "capability": "mem.append",
                        "granted_by": "kernel"})
            svc._check({"agent_did": a_, "capability": "mem.append"})
            svc._db.close()
            scratch_chain = os.path.join(scratch, "audit.chainlog")
            with open(scratch_chain, "rb") as f:
                scratch_bytes = f.read()
            scratch_lines = scratch_bytes.decode("utf-8").splitlines()
            bad = json.loads(scratch_lines[0])
            bad["detail"]["allowed"] = not bad["detail"]["allowed"]
            scratch_lines[0] = json.dumps(bad, sort_keys=True,
                                          separators=(",", ":"))
            with open(scratch_chain, "w", encoding="utf-8") as f:
                f.write("\n".join(scratch_lines) + "\n")
            try:
                CapService(scratch_sock, scratch)
                check("(8) corrupt chain refuses startup", False)
            except RuntimeError as e:
                check("(8) corrupt chain refuses startup",
                      "audit chain is broken" in str(e))
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        g_b = grant(b_, "mem.append", by=a_, ex=exp(3600))
        check("1b delegation works",
              "grant_id" in g_b)
        check("1b delegatee allowed", allowed(b_, "mem.append"))
        try:
            grant(a_, "mem.append", by=b_, ex=exp(2 * 86400))
            check("1b no outliving grant", False)
        except RuntimeError as e:
            check("1b no outliving grant",
                  "outlive" in str(e))
        rev = rv(g_b["grant_id"])
        check("1b revoke works", rev.get("revoked") == 1)
        nb = cap("check", {"agent_did": b_, "capability": "mem.append"})
        check("1b denied after revoke",
              nb.get("allowed") is False
              and "revoked" in nb.get("reason", ""))
        grant(b_, "mem.search", ex=exp(2))
        time.sleep(3)
        ne = cap("check", {"agent_did": b_, "capability": "mem.search"})
        check("1b expired denied",
              ne.get("allowed") is False
              and "expired" in ne.get("reason", ""))
        grant(a_, "mem.search", note="smoke persistence grant")
        check("1b persistent grant", allowed(a_, "mem.search"))
        topic, msg = "general", "hello from smoke-a %d" % int(time.time())
        for agent, capability in (("smoke-a", "bus.publish"),
                                  ("smoke-b", "bus.poll")):
            g = grant(dids[agent], capability, note="smoke test bus")
            check("2 grant %s to %s" % (capability, agent), "grant_id" in g)
        sig = sign("smoke-a", topic, msg)
        pub = B("publish", {"topic": topic, "sender_did": a_, "message": msg,
                            "signature": sig})
        check("2 publish accepted", "seq" in pub)
        polled = B("poll", {"topic": topic, "since": 0, "agent_did": b_})
        check("2 poll returns list", isinstance(polled, list))
        found = [m for m in polled if isinstance(m, dict) and m.get("message") == msg] if isinstance(polled, list) else []
        check("2 B polls message", len(found) == 1)
        if found:
            v = I("verify", {"did": found[0]["sender_did"],
                             "message": topic + chr(10) + msg,
                             "signature": found[0]["signature"]})
            check("2 signature verifies", v.get("valid") is True)
        try:
            bad = bytearray(bytes.fromhex(sig))
            bad[5] ^= 1
            B("publish", {"topic": topic, "sender_did": a_, "message": msg,
                          "signature": bytes(bad).hex()})
            check("2 tampered rejected", False)
        except RuntimeError as e:
            check("2 tampered rejected",
                  "signature verification failed" in str(e))
        r1 = append(a_, "check 1 %d" % int(time.time()))
        check("(1) holder append ok",
              isinstance(r1, dict) and "id" in r1)
        t1, m1 = "enforce-1", "holder publish %d" % int(time.time())
        p1 = publish("smoke-a", a_, t1, m1)
        check("(1) holder publish ok",
              isinstance(p1, dict) and "seq" in p1)
        r2 = append(c_, "check 2: smoke-c must not append")
        check("(2) non-holder append denied", denied(r2))
        p2 = publish("smoke-c", c_, topic,
                     "smoke-c must not publish %d" % int(time.time()))
        check("(2) non-holder publish denied", denied(p2))
        au2 = cap("audit", {"agent_did": c_, "limit": 10})
        for capability in ("mem.append", "bus.publish"):
            check("(2) audit logs %s denial" % capability,
                  any(e["kind"] == "check" and e["allowed"] is False
                      and e["capability"] == capability for e in au2))
        g3 = grant(b_, "mem.append", note="enforce revoke test")
        check("(3) grant to smoke-b", "grant_id" in g3)
        u3 = append(b_, "check 3: smoke-b appends once", kind="note")
        check("(3) appends with grant",
              isinstance(u3, dict) and "id" in u3)
        r3 = rv(g3["grant_id"])
        check("(3) revoke works", r3.get("revoked") == 1)
        check("(3) revoked denies",
              denied(append(b_, "check 3: after revoke", kind="note")))
        g4 = grant(b_, "mem.append", ex=exp(2), note="enforce expiry test")
        check("(4) short-lived grant", "grant_id" in g4)
        time.sleep(3)
        check("(4) expired grant denies",
              denied(append(b_, "check 4: after expiry", kind="note")))
        try:
            B("poll", {"topic": topic, "since": 0})
            check("(5) poll needs agent_did", False)
        except RuntimeError as e:
            check("(5) poll needs agent_did",
                  "agent_did is required" in str(e))
        try:
            M("list", {"limit": 5})
            check("(5) list needs agent_did", False)
        except RuntimeError as e:
            check("(5) list needs agent_did",
                  "agent_did is required" in str(e))
        g5 = grant(b_, "mem.append", note="enforce scoping setup")
        e_b = append(b_, "check 5: scoping %d" % int(time.time()), kind="note")
        check("(5) scoping append ok",
              isinstance(e_b, dict) and "id" in e_b)
        rv(g5["grant_id"])
        for name in ("smoke-a", "smoke-b"):
            grant(dids[name], "mem.read", note="enforce list test")
        b_id = e_b.get("id") if isinstance(e_b, dict) else None
        la = M("list", {"agent_did": a_, "limit": 50})
        check("(5) list-a scoped",
              isinstance(la, list) and len(la) > 0
              and all(e["agent_did"] == a_ for e in la)
              and b_id is not None and b_id not in [e["id"] for e in la])
        lb = M("list", {"agent_did": b_, "limit": 50})
        check("(5) list-b scoped",
              isinstance(lb, list) and len(lb) > 0
              and all(e["agent_did"] == b_ for e in lb)
              and b_id is not None and b_id in [e["id"] for e in lb])
        cap("revoke", {"agent_did": b_, "capability": "mem.read",
                       "revoked_by": "kernel"})
        r = AX("stop")
        time.sleep(1)
        check("(6) stops cleanly",
              not any(ping(S(n), timeout=2.0)
                      for n in ("idd", "busd", "memd", "capd")))
        r = AX("start")
        check("(6) starts again", r.returncode == 0)
        time.sleep(1)
        check("(6) ping after restart",
              all(ping(S(n), timeout=5.0)
                  for n in ("idd", "busd", "memd", "capd")))
        for capability, did in (("mem.append", a_), ("mem.search", a_),
                                ("bus.publish", a_), ("bus.poll", b_)):
            check("(6) %s survives" % capability,
                  allowed(did, capability))
        au6 = cap("audit", {"agent_did": c_, "limit": 10})
        check("(6) audit survives",
              any(e["kind"] == "check" and e["allowed"] is False
                  and e["capability"] == "mem.append" for e in au6)
              and any(e["kind"] == "check" and e["allowed"] is False
                      and e["capability"] == "bus.publish" for e in au6))
        l6 = M("list", {"agent_did": a_, "limit": 50})
        check("(6) memory survives",
              isinstance(l6, list) and len(l6) > 0
              and all(e["agent_did"] == a_ for e in l6))
        sig7 = sign("smoke-a", t1, m1)
        d7a = d7p = None
        down = False
        for _ in range(3):
            with open(os.path.join(base, "run", "capd.pid")) as f:
                pid = int(f.read().strip())
            os.kill(pid, signal.SIGTERM)
            dl = time.time() + 10
            down = False
            while time.time() < dl:
                if not ping(S("capd"), timeout=2.0):
                    down = True
                    break
                time.sleep(0.1)
            if not down:
                break
            d7a = append(a_, "check 7: capd down", kind="note")
            if ping(S("capd"), timeout=2.0):
                continue
            d7p = B("publish", {"topic": t1, "sender_did": a_,
                                "message": m1, "signature": sig7})
            if denied(d7a) and denied(d7p):
                break
        check("(7) capd down", down)
        check("(7) append fail-closed",
              d7a is not None and denied(d7a))
        check("(7) publish fail-closed",
              d7p is not None and denied(d7p))
        dl = time.time() + 30
        up = False
        while time.time() < dl:
            if ping(S("capd"), timeout=2.0):
                up = True
                break
            time.sleep(1)
        check("(7) capd restarts", up)
        ok7 = append(a_, "check 7: after restart %d" % int(time.time()),
                     kind="note")
        check("(7) allowed again",
              isinstance(ok7, dict) and "id" in ok7)
    except Exception as exc:
        check("no unexpected exception", False)
        print("  %s: %s" % (type(exc).__name__, exc))
    finally:  # END CLEANUP
        for name in ("smoke-b", "smoke-c"):
            revoke_all(dids.get(name))
    print()
    failed = [n for n, ok in R if not ok]
    print("ENFORCEMENT TEST: %d/%d passed" % (len(R) - len(failed), len(R)))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

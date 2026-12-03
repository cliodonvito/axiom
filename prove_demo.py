#!/usr/bin/env python3
"""prove_demo.py — end-to-end proof for the Stage-1 paid-job demo.

Runs the whole demo in staging and prints plain PASS/FAIL per check:
  A. Honest job (job-001): researcher drafts the Costco dossier,
     verifier independently re-checks every tally, PASS, escrow
     releases (researcher 2000 + verifier 500 test cents).
  B. Tampered job (job-002): researcher posts a WRONG total (178),
     verifier catches it, FAIL, full refund to the buyer.
  C. Denials fail closed: researcher cannot release escrow, cannot
     read the verifier's private memory entry, cannot fetch after its
     tool.fetch grant is revoked — all three denials in capd's audit.
  D. Persistence: full stack stop + start; both agents' memories,
     the ledger, and both chains survive; capd's chain verifies clean
     with entries == audit rows, wallet's chain verifies clean with
     entries == ledger movements.
  E. Conservation: every test cent is accounted for (balances +
     outstanding escrow == minted total).

Everything runs in a fresh temp stack dir; the live Axiom services
are never touched. No real money: the ledger is test cents only, the
fixture stands in for the paid filings API. Exit 0 only if all checks
pass; the stack is stopped in all cases.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# The repo root is the directory this proof file lives in; override with
# AXIOM_REPO when running from elsewhere (e.g. staging, where the stack
# sources live in a clone, not in the staging dir). Previously this was a
# hardcoded temp path (/tmp/axiom-verify2) that exists nowhere else.
REPO = os.environ.get("AXIOM_REPO") or HERE
STACK_FILES = ["axclient.py", "ax.py", "busd.py", "capd.py", "chainlog.py",
               "ed25519.py", "idd.py", "memd.py", "supervisor.py", "axiom.py"]
DEMO_FILES = ["walletd.py", "axiom-demo.yaml", "agent_common.py",
              "researcher.py", "verifier.py", "edgar_fixture.json"]
TOPIC = "swarm.dossier"
R = []


def check(name, ok, extra=""):
    R.append((name, bool(ok)))
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                         (" — " + extra) if extra else ""), flush=True)


def denied(r):
    return isinstance(r, dict) and r.get("allowed") is False


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          timeout=120)


def main():
    stack = tempfile.mkdtemp(prefix="axiom-demo-")
    print("stack dir: %s" % stack)
    try:
        for name in STACK_FILES:
            shutil.copy(os.path.join(REPO, name), os.path.join(stack, name))
        for name in DEMO_FILES:
            shutil.copy(os.path.join(HERE, name), os.path.join(stack, name))
        cfg = os.path.join(stack, "axiom-demo.yaml")
        fixture = os.path.join(stack, "edgar_fixture.json")
        sys.path.insert(0, stack)  # axclient + chainlog live in the stack dir
        from axclient import call  # noqa: E402
        import chainlog  # noqa: E402

        # -- start the stack ------------------------------------------
        r = run([sys.executable, os.path.join(stack, "axiom.py"), "start",
                 "--config", cfg])
        print(r.stdout)
        if r.returncode != 0:
            print(r.stderr)
            check("stack starts", False)
            return 1
        check("stack starts", True)
        run_dir = os.path.join(stack, "run")
        S = lambda n: os.path.join(run_dir, n + ".sock")
        cap = lambda m, p: call(S("capd"), m, p)
        idd = lambda m, p: call(S("idd"), m, p)
        bus = lambda m, p: call(S("busd"), m, p)
        mem = lambda m, p: call(S("memd"), m, p)
        wal = lambda m, p: call(S("walletd"), m, p)
        # seed.json is written by the supervisor AFTER the services are
        # up (axiom.py start returns once the supervisor is forked, not
        # once seeding finishes) — wait for it instead of racing it.
        # (Without this wait the proof flakes: it read the file before
        # the supervisor wrote it on 1 of 2 runs, Dec 2 22:19.)
        seed_path = os.path.join(run_dir, "seed.json")
        deadline = time.time() + 20.0
        while not os.path.exists(seed_path):
            if time.time() > deadline:
                raise RuntimeError("seed.json never appeared")
            time.sleep(0.5)
        with open(seed_path) as f:
            seeds = json.load(f)
        researcher, verifier = seeds["researcher"], seeds["verifier"]

        # -- buyer identity + test funds -------------------------------
        buyer = idd("generate", {"name": "buyer",
                                 "granted_by": "kernel"})["did"]
        for capability in ("wallet.fund", "bus.task_post", "bus.poll",
                           "mem.read"):
            g = cap("grant", {"agent_did": buyer, "capability": capability,
                              "granted_by": "kernel"})
            assert "grant_id" in g, capability
        minted = wal("mint", {"did": buyer, "amount": 10000,
                              "reason": "demo test funds"})
        check("buyer minted 10000 test cents", minted.get("balance") == 10000)

        def post_and_fund(job_id):
            details = json.dumps({
                "job_id": job_id, "price_cents": 2500,
                "researcher_share": 2000, "verifier_share": 500,
                "title": "Dossier on Costco's 2025-2026 SEC filings"})
            task = bus("task_post", {"title": "Dossier on Costco's "
                                              "2025-2026 SEC filings",
                                     "details": details, "posted_by": buyer})
            assert "task_id" in task, task
            funded = wal("fund", {
                "job_id": job_id, "amount": 2500, "from_did": buyer,
                "researcher_did": researcher, "verifier_did": verifier,
                "researcher_share": 2000, "verifier_share": 500})
            assert funded.get("status") == "funded", funded
            return task["task_id"]

        def run_agent(script, job_id, extra=None):
            cmd = [sys.executable, os.path.join(stack, script),
                   "--stack", stack, "--job", job_id,
                   "--fixture", fixture] + (extra or [])
            r = run(cmd)
            print("--- %s %s ---" % (script, job_id))
            print(r.stdout)
            if r.stderr:
                print("stderr: %s" % r.stderr)
            return r

        # -- scenario A: honest job ------------------------------------
        post_and_fund("job-001")
        r = run_agent("researcher.py", "job-001")
        check("A researcher completes job-001", r.returncode == 0
              and "DOSSIER_MEM_ENTRY=" in r.stdout)
        dossier_entry = int([l.split("=")[1] for l in r.stdout.splitlines()
                             if l.startswith("DOSSIER_MEM_ENTRY=")][0])
        draft = json.loads(mem("get", {"id": dossier_entry,
                                       "agent_did": verifier})["content"])
        check("A dossier tallies match the fixture",
              draft["total_filings"] == 179
              and sum(draft["forms"].values()) == 179
              and draft["months_2025_subtotal"] == 96
              and draft["months_2026_subtotal"] == 83
              and draft["eight_k_item_instances"] == 40)
        r = run_agent("verifier.py", "job-001")
        check("A verifier completes job-001", r.returncode == 0)
        check("A verifier verdict is PASS", "VERDICT=PASS" in r.stdout)
        check("A verdict proof lines present",
              "form tallies sum to period total" in r.stdout
              and "8-K item 9.01 recount" in r.stdout)
        verdict_entry = int([l.split("=")[1] for l in r.stdout.splitlines()
                             if l.startswith("VERDICT_MEM_ENTRY=")][0])
        job1 = wal("job", {"job_id": "job-001"})
        check("A escrow released on PASS",
              job1["status"] == "released" and job1["verdict"] == "PASS"
              and job1["escrow"] == 0)
        check("A researcher paid 2000, verifier fee 500",
              wal("balance", {"did": researcher})["balance"] == 2000
              and wal("balance", {"did": verifier})["balance"] == 500)

        # -- scenario B: tampered job ----------------------------------
        post_and_fund("job-002")
        r = run_agent("researcher.py", "job-002", ["--tamper"])
        check("B tampered researcher completes job-002",
              r.returncode == 0)
        r = run_agent("verifier.py", "job-002")
        check("B verifier completes job-002", r.returncode == 0)
        check("B verifier verdict is FAIL", "VERDICT=FAIL" in r.stdout)
        check("B verdict names the discrepancy",
              "178" in r.stdout and "179" in r.stdout)
        job2 = wal("job", {"job_id": "job-002"})
        check("B escrow refunded on FAIL",
              job2["status"] == "refunded" and job2["verdict"] == "FAIL"
              and job2["escrow"] == 0)
        check("B buyer refunded in full",
              wal("balance", {"did": buyer})["balance"] == 7500)

        # -- scenario C: denials fail closed ---------------------------
        post_and_fund("job-003")
        rel = wal("release", {"job_id": "job-003", "agent_did": researcher})
        check("C researcher cannot release escrow", denied(rel),
              str(rel.get("reason")))
        got = mem("get", {"id": verdict_entry, "agent_did": researcher})
        check("C researcher cannot read verifier's memory", denied(got),
              str(got.get("reason")))
        cap("revoke", {"agent_did": researcher, "capability": "tool.fetch",
                       "revoked_by": "kernel"})
        r = run_agent("researcher.py", "job-003", ["--fetch-only"])
        check("C fetch refuses after grant revoked",
              r.returncode != 0 and "tool.fetch denied" in r.stderr)
        au = cap("audit", {"agent_did": researcher, "limit": 50})
        denials = {(e["kind"], e["capability"]) for e in au
                   if e["allowed"] is False}
        check("C all three denials in capd audit",
              ("check", "wallet.release") in denials
              and ("check", "mem.read") in denials
              and ("check", "tool.fetch") in denials,
              str(sorted(denials)))

        # -- scenario D: full restart, everything persists -------------
        r = run([sys.executable, os.path.join(stack, "axiom.py"), "stop",
                 "--config", cfg])
        check("D stack stops cleanly", r.returncode == 0)
        r = run([sys.executable, os.path.join(stack, "axiom.py"), "start",
                 "--config", cfg])
        check("D stack starts again", r.returncode == 0)
        found = mem("search", {"query": "Costco", "agent_did": verifier})
        kinds = {e["kind"] for e in found} if isinstance(found, list) else set()
        check("D both agents' memories persist across restart",
              "dossier" in kinds and "verdict" in kinds, str(kinds))
        job1b = wal("job", {"job_id": "job-001"})
        check("D ledger persists across restart",
              job1b["status"] == "released")
        v = cap("verify", {})
        con = sqlite3.connect(
            "file:%s?mode=ro" % os.path.join(stack, "data", "caps.db"),
            uri=True, timeout=5)
        rows = con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        con.close()
        check("D capd chain verifies clean after restart",
              v.get("ok") is True and v.get("entries") == rows,
              "entries=%s rows=%s" % (v.get("entries"), rows))
        wchain = os.path.join(stack, "data", "wallet.chainlog")
        wv = chainlog.verify_log(wchain)
        wcon = sqlite3.connect(
            "file:%s?mode=ro" % os.path.join(stack, "data", "wallet.db"),
            uri=True, timeout=5)
        moves = wcon.execute("SELECT COUNT(*) FROM movements").fetchone()[0]
        wcon.close()
        check("D wallet chain verifies clean, entries == movements",
              wv.get("ok") is True and wv.get("entries") == moves == 9,
              "entries=%s moves=%s" % (wv.get("entries"), moves))

        # -- scenario E: conservation ----------------------------------
        b_buyer = wal("balance", {"did": buyer})["balance"]
        b_res = wal("balance", {"did": researcher})["balance"]
        b_ver = wal("balance", {"did": verifier})["balance"]
        job3 = wal("job", {"job_id": "job-003"})
        check("E every test cent accounted for",
              b_buyer + b_res + b_ver + job3["escrow"] == 10000,
              "buyer=%d researcher=%d verifier=%d escrow=%d"
              % (b_buyer, b_res, b_ver, job3["escrow"]))
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check("no unexpected exception", False, "%s: %s" % (type(exc).__name__, exc))
    finally:
        try:
            run([sys.executable, os.path.join(stack, "axiom.py"), "stop",
                 "--config", os.path.join(stack, "axiom-demo.yaml")])
        except Exception:
            pass
        shutil.rmtree(stack, ignore_errors=True)
    print()
    failed = [n for n, ok in R if not ok]
    print("DEMO PROOF: %d/%d passed" % (len(R) - len(failed), len(R)))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    print("ALL PASS — a real job done, verified, and paid through Axiom")
    return 0


if __name__ == "__main__":
    sys.exit(main())

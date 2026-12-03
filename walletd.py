#!/usr/bin/env python3
"""walletd.py — Axiom escrow ledger service (wallet.*).

The money half of the Stage-1 paid-job demo. One idea, stated plainly:

  Money moves only on a recorded verdict. The buyer funds an escrow;
  the verifier records PASS or FAIL; the ledger releases on PASS and
  refunds on FAIL. No verdict, no movement — ever.

TEST LEDGER — no real money anywhere. Amounts are integer TEST CENTS
(2500 = $25.00) in a SQLite ledger. Nothing here calls a wallet, an
x402 facilitator, or any payment API. The live version replaces mint()
with real x402 settlement and fund() with a real escrow deposit; the
verdict-gated release/refund logic is the part this demo proves, and
it does not change when the money becomes real.

Wire methods (JSON over the Unix socket, see axclient.py):
  mint {did, amount, reason}                  -> {did, balance}  [TEST MODE ONLY]
  balance {did}                               -> {did, balance}
  fund {job_id, amount, from_did, researcher_did, verifier_did,
        researcher_share, verifier_share}     -> {job_id, status}
  verdict {job_id, outcome, proof, agent_did} -> {job_id, outcome}
  release {job_id, agent_did}                 -> {job_id, status, researcher_paid, verifier_paid}
  refund {job_id, agent_did}                  -> {job_id, status, refunded}
  job {job_id}                                -> {job...}
  jobs {}                                     -> [{job...}]
  ping {}                                     -> {alive, service, version}

Capability discipline: every money method checks a capd capability
(wallet.fund / wallet.verdict / wallet.release / wallet.refund) on the
job_id as the resource, exactly like busd and memd check theirs.
A caller without the grant gets {"allowed": False, ...} — a denial
answer, never an exception — and the denial is written to capd's audit
log (and chain) by the check itself. Malformed requests and illegal
state transitions (release without a PASS verdict, double settlement,
funding an already-funded job, insufficient test balance) raise
ValueError, which the wire turns into an error response.

Every successful movement is appended to this service's own hash
chain (data/wallet.chainlog, chainlog-compatible shape) under the same
lock as the SQLite write: either both records exist or neither does.
The chain carries actor / action / detail only — never a secret, and
the amounts here are test cents, not real money.
"""

import argparse
import datetime
import json
import os
import sqlite3
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chainlog  # noqa: E402
from axclient import Service, call  # noqa: E402


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class WalletService(Service):
    name = "walletd"

    def __init__(self, sock_path, data_dir, capd_sock, test_ledger=False):
        super().__init__(sock_path)
        self.data_dir = data_dir
        self.capd_sock = capd_sock
        self.test_ledger = test_ledger
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "wallet.db")
        self.chain_path = os.path.join(data_dir, "wallet.chainlog")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS accounts ("
            "did TEXT PRIMARY KEY, balance INTEGER NOT NULL DEFAULT 0)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS jobs ("
            "job_id TEXT PRIMARY KEY, funder TEXT NOT NULL, "
            "researcher TEXT NOT NULL, verifier TEXT NOT NULL, "
            "amount INTEGER NOT NULL, researcher_share INTEGER NOT NULL, "
            "verifier_share INTEGER NOT NULL, escrow INTEGER NOT NULL, "
            "status TEXT NOT NULL DEFAULT 'funded', "
            "verdict TEXT, verdict_proof TEXT, verdict_by TEXT, "
            "created_at TEXT NOT NULL, settled_at TEXT)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS movements ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
            "job_id TEXT NOT NULL, kind TEXT NOT NULL, "
            "from_did TEXT NOT NULL, to_did TEXT NOT NULL, "
            "amount INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '')"
        )
        self._db.commit()

    # -- helpers -------------------------------------------------------
    def _require_cap(self, agent_did, capability, resource):
        if not agent_did:
            raise ValueError("agent_did is required")
        if not self.capd_sock or not os.path.exists(self.capd_sock):
            return {"allowed": False, "reason": "capd unreachable"}
        try:
            resp = call(
                self.capd_sock, "check",
                {"agent_did": agent_did, "capability": capability,
                 "resource": resource},
                timeout=10.0,
            )
        except Exception as exc:
            return {"allowed": False, "reason": "capd check failed: %s" % exc}
        if not isinstance(resp, dict) or not resp.get("allowed"):
            reason = resp.get("reason", "capability check denied") \
                if isinstance(resp, dict) else "denied"
            return {"allowed": False, "reason": reason}
        return {"allowed": True}

    def _balance(self, did):
        row = self._db.execute(
            "SELECT balance FROM accounts WHERE did = ?", (did,)).fetchone()
        return row[0] if row else 0

    def _set_balance(self, did, balance):
        self._db.execute(
            "INSERT INTO accounts (did, balance) VALUES (?, ?) "
            "ON CONFLICT(did) DO UPDATE SET balance = excluded.balance",
            (did, balance))

    def _move(self, job_id, kind, from_did, to_did, amount, note=""):
        """Record one movement in SQLite AND the hash chain, atomically.

        Caller must hold self._lock. The chain append runs before the
        SQLite commit; if it raises, the caller rolls back.
        """
        self._db.execute(
            "INSERT INTO movements (ts, job_id, kind, from_did, to_did, "
            "amount, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now(), job_id, kind, from_did, to_did, amount, note))
        chainlog.append_entry(
            self.chain_path, from_did, "wallet.%s" % kind,
            {"job_id": job_id, "kind": kind, "from": from_did,
             "to": to_did, "amount": amount, "note": note})

    def _job_row(self, row):
        return {
            "job_id": row[0], "funder": row[1], "researcher": row[2],
            "verifier": row[3], "amount": row[4],
            "researcher_share": row[5], "verifier_share": row[6],
            "escrow": row[7], "status": row[8], "verdict": row[9],
            "verdict_proof": row[10], "verdict_by": row[11],
            "created_at": row[12], "settled_at": row[13],
        }

    def _get_job(self, job_id):
        row = self._db.execute(
            "SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            raise ValueError("no such job: %r" % (job_id,))
        return self._job_row(row)

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "mint":
            return self._mint(params)
        if method == "balance":
            return self._balance_of(params)
        if method == "fund":
            return self._fund(params)
        if method == "verdict":
            return self._verdict(params)
        if method == "release":
            return self._release(params)
        if method == "refund":
            return self._refund(params)
        if method == "job":
            return self._job(params)
        if method == "jobs":
            return self._jobs(params)
        return super().handle(method, params)

    def _mint(self, params):
        """TEST MODE ONLY: create test cents for a demo account.

        Refused unless the daemon was started with test_ledger on.
        The live version has no mint: test balances come from real
        x402 settlement, never from this method.
        """
        if not self.test_ledger:
            raise ValueError(
                "mint is a test-ledger method only; this daemon was not "
                "started in test-ledger mode")
        did = params.get("did")
        amount = params.get("amount")
        reason = params.get("reason") or ""
        if not did or not isinstance(did, str):
            raise ValueError("did is required")
        if not isinstance(amount, int) or amount <= 0:
            raise ValueError("amount must be a positive integer (test cents)")
        with self._lock:
            try:
                new_balance = self._balance(did) + amount
                self._set_balance(did, new_balance)
                self._move("—", "mint", "test-ledger", did, amount, reason)
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"did": did, "balance": new_balance}

    def _balance_of(self, params):
        did = params.get("did")
        if not did or not isinstance(did, str):
            raise ValueError("did is required")
        with self._lock:
            return {"did": did, "balance": self._balance(did)}

    def _fund(self, params):
        job_id = params.get("job_id")
        amount = params.get("amount")
        from_did = params.get("from_did")
        researcher = params.get("researcher_did")
        verifier = params.get("verifier_did")
        r_share = params.get("researcher_share")
        v_share = params.get("verifier_share")
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id is required")
        if not isinstance(amount, int) or amount <= 0:
            raise ValueError("amount must be a positive integer (test cents)")
        for field, value in (("from_did", from_did),
                             ("researcher_did", researcher),
                             ("verifier_did", verifier)):
            if not value or not isinstance(value, str):
                raise ValueError("%s is required" % field)
        if not isinstance(r_share, int) or not isinstance(v_share, int) \
                or r_share < 0 or v_share < 0 or r_share + v_share != amount:
            raise ValueError(
                "researcher_share + verifier_share must equal amount")
        cap = self._require_cap(from_did, "wallet.fund", job_id)
        if not cap.get("allowed"):
            return cap
        with self._lock:
            try:
                if self._db.execute(
                        "SELECT 1 FROM jobs WHERE job_id = ?",
                        (job_id,)).fetchone():
                    raise ValueError("job already funded: %r" % (job_id,))
                if self._balance(from_did) < amount:
                    raise ValueError(
                        "insufficient test balance for %s" % (from_did,))
                self._set_balance(from_did, self._balance(from_did) - amount)
                self._db.execute(
                    "INSERT INTO jobs (job_id, funder, researcher, verifier, "
                    "amount, researcher_share, verifier_share, escrow, "
                    "status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, "
                    "'funded', ?)",
                    (job_id, from_did, researcher, verifier, amount,
                     r_share, v_share, amount, _now()))
                self._move(job_id, "fund", from_did, "escrow:" + job_id,
                           amount, "escrow funded")
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"job_id": job_id, "status": "funded", "escrow": amount}

    def _verdict(self, params):
        job_id = params.get("job_id")
        outcome = params.get("outcome")
        proof = params.get("proof") or ""
        agent_did = params.get("agent_did")
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id is required")
        if outcome not in ("PASS", "FAIL"):
            raise ValueError("outcome must be PASS or FAIL")
        if not isinstance(proof, str) or not proof:
            raise ValueError("proof is required (proof lines, not a bare word)")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        cap = self._require_cap(agent_did, "wallet.verdict", job_id)
        if not cap.get("allowed"):
            return cap
        with self._lock:
            try:
                job = self._get_job(job_id)
                if job["verdict"] is not None:
                    raise ValueError(
                        "job %s already has a verdict (%s)"
                        % (job_id, job["verdict"]))
                if job["status"] != "funded":
                    raise ValueError(
                        "job %s is %s, not funded" % (job_id, job["status"]))
                self._db.execute(
                    "UPDATE jobs SET verdict = ?, verdict_proof = ?, "
                    "verdict_by = ? WHERE job_id = ?",
                    (outcome, proof, agent_did, job_id))
                self._move(job_id, "verdict", agent_did, "escrow:" + job_id,
                           0, "verdict %s: %s" % (outcome, proof[:200]))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"job_id": job_id, "outcome": outcome}

    def _release(self, params):
        job_id = params.get("job_id")
        agent_did = params.get("agent_did")
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id is required")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        cap = self._require_cap(agent_did, "wallet.release", job_id)
        if not cap.get("allowed"):
            return cap
        with self._lock:
            try:
                job = self._get_job(job_id)
                if job["status"] != "funded":
                    raise ValueError(
                        "job %s is %s, already settled" % (job_id, job["status"]))
                if job["verdict"] != "PASS":
                    raise ValueError(
                        "job %s has no PASS verdict (verdict: %s) — "
                        "release refused" % (job_id, job["verdict"]))
                self._set_balance(
                    job["researcher"],
                    self._balance(job["researcher"]) + job["researcher_share"])
                self._set_balance(
                    job["verifier"],
                    self._balance(job["verifier"]) + job["verifier_share"])
                self._move(job_id, "release", "escrow:" + job_id,
                           job["researcher"], job["researcher_share"],
                           "researcher payment")
                self._move(job_id, "release", "escrow:" + job_id,
                           job["verifier"], job["verifier_share"],
                           "verifier fee")
                self._db.execute(
                    "UPDATE jobs SET status = 'released', escrow = 0, "
                    "settled_at = ? WHERE job_id = ?", (_now(), job_id))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"job_id": job_id, "status": "released",
                "researcher_paid": job["researcher_share"],
                "verifier_paid": job["verifier_share"]}

    def _refund(self, params):
        job_id = params.get("job_id")
        agent_did = params.get("agent_did")
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id is required")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        cap = self._require_cap(agent_did, "wallet.refund", job_id)
        if not cap.get("allowed"):
            return cap
        with self._lock:
            try:
                job = self._get_job(job_id)
                if job["status"] != "funded":
                    raise ValueError(
                        "job %s is %s, already settled" % (job_id, job["status"]))
                if job["verdict"] != "FAIL":
                    raise ValueError(
                        "job %s has no FAIL verdict (verdict: %s) — "
                        "refund refused" % (job_id, job["verdict"]))
                self._set_balance(
                    job["funder"], self._balance(job["funder"]) + job["amount"])
                self._move(job_id, "refund", "escrow:" + job_id,
                           job["funder"], job["amount"], "full refund")
                self._db.execute(
                    "UPDATE jobs SET status = 'refunded', escrow = 0, "
                    "settled_at = ? WHERE job_id = ?", (_now(), job_id))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"job_id": job_id, "status": "refunded",
                "refunded": job["amount"]}

    def _job(self, params):
        job_id = params.get("job_id")
        if not job_id or not isinstance(job_id, str):
            raise ValueError("job_id is required")
        with self._lock:
            return self._get_job(job_id)

    def _jobs(self, params):
        with self._lock:
            cur = self._db.execute("SELECT * FROM jobs ORDER BY created_at")
            return [self._job_row(r) for r in cur.fetchall()]


def main():
    ap = argparse.ArgumentParser(description="Axiom escrow ledger service")
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--socket", default=None)
    ap.add_argument("--capd-socket", default=None)
    args = ap.parse_args()

    import yaml

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(base, "data")
    sock = args.socket or os.path.join(base, cfg["services"]["walletd"]["socket"])
    capd_sock = args.capd_socket or os.path.join(
        base, cfg["services"]["capd"]["socket"])
    # Test ledger is config-gated and explicit: only the demo config
    # sets walletd.test_ledger: true. A production config omits it and
    # mint() refuses every call.
    test_ledger = bool(cfg.get("walletd", {}).get("test_ledger", False))
    WalletService(sock, data_dir, capd_sock,
                  test_ledger=test_ledger).serve_forever()


if __name__ == "__main__":
    main()

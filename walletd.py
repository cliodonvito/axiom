#!/usr/bin/env python3
"""walletd.py — Axiom escrow ledger service (wallet.*).

The money half of Axiom. One idea, stated plainly:

  Money moves only on a recorded verdict. The buyer funds an escrow;
  the verifier records PASS or FAIL; the ledger releases on PASS and
  refunds on FAIL. No verdict, no movement — ever.

Two modes, one service:

  * TEST LEDGER (test_ledger: true, demo only): amounts are integer
    TEST CENTS (2500 = $25.00) in a SQLite ledger. mint() creates
    them; fund/release/refund move them. Nothing here calls a wallet,
    an x402 facilitator, or any payment API.
  * x402 (x402.facilitator_url set, test_ledger false): amounts are
    atomic USDC (6 decimals; 25_000_000 = $25.00) and the same
    fund/verdict/release/refund calls now settle real USDC on Base
    through the x402 facilitator. The verdict-gated logic does not
    change when the money becomes real — only the settlement layer
    does. mint() refuses in this mode.

And one more call, x402 only:

  * pay {agent_did, to, amount}: one call pays USDC directly — agent
    to agent, human to agent, or agent to a bare EVM address — with
    no job at all. Behind it, walletd builds the x402 payment, asks
    secretd to sign it, submits it to the facilitator, and records
    the settlement in its ledger and chain. That is the whole flow;
    there is no multi-step ceremony for the caller.

Keys: walletd never holds a key. Each agent's payment key lives in
secretd under a secret name, registered once by the kernel
(register_key {agent_did: "kernel", owner_did, secret_name}); the
escrow key is registered the same way (register_escrow {agent_did:
"kernel", secret_name, owner_did}), owned by a kernel DID the
operator generated with idd. walletd learns the payer's address from
the vault, never from the caller, so a caller cannot redirect a
payment by naming an address. A tampered payment — wrong amount,
wrong recipient, replayed nonce — is refused by the payer before
anything is signed or submitted, and a FAIL verdict still pays
nothing.

Wire methods (JSON over the Unix socket, see axclient.py):
  mint {did, amount, reason}                  -> {did, balance}  [TEST MODE ONLY]
  balance {did}                               -> {did, balance}
  fund {job_id, amount, from_did, researcher_did, verifier_did,
        researcher_share, verifier_share}     -> {job_id, status}
  verdict {job_id, outcome, proof, agent_did} -> {job_id, outcome}
  release {job_id, agent_did}                 -> {job_id, status, researcher_paid, verifier_paid}
  refund {job_id, agent_did}                  -> {job_id, status, refunded}
  pay {agent_did, to, amount}                 -> {status, tx_hash, from, to, amount}  [x402 ONLY]
  register_key {agent_did, owner_did, secret_name}    [kernel only]
  register_escrow {agent_did, secret_name, owner_did} [kernel only]
  job {job_id}                                -> {job...}
  jobs {}                                     -> [{job...}]
  ping {}                                     -> {alive, service, version}

Capability discipline: every money method checks a capd capability
(wallet.fund / wallet.verdict / wallet.release / wallet.refund /
wallet.pay) on the job_id (or the payer's DID, for pay) as the
resource, exactly like busd and memd check theirs.
A caller without the grant gets {"allowed": False, ...} — a denial
answer, never an exception — and the denial is written to capd's audit
log (and chain) by the check itself. Malformed requests and illegal
state transitions (release without a PASS verdict, double settlement,
funding an already-funded job, insufficient test balance) raise
ValueError, which the wire turns into an error response.

Every successful movement is appended to this service's own hash
chain (data/wallet.chainlog, chainlog-compatible shape) under the same
lock as the SQLite write: either both records exist or neither does.
The chain carries the settlement receipt — who, whom, how much, tx
hash, nonce — and NEVER the signature: a logged signature plus its
authorization could be replayed by anyone who reads the chain.

Honest limit: the on-chain settlement and the local record are not
one atomic write. walletd settles first, then records; a crash
between the two leaves the money moved and the local record missing.
The settlement is the source of truth — the facilitator's settled
list, keyed by nonce, recovers the tx hash — and the proof verifies
settlement first, local records second.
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
from walletd_x402 import VaultSigner, X402Payer  # noqa: E402
import ethx402  # noqa: E402


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class WalletService(Service):
    name = "walletd"

    def __init__(self, sock_path, data_dir, capd_sock, test_ledger=False,
                 x402=None, secretd_sock=None):
        super().__init__(sock_path)
        self.data_dir = data_dir
        self.capd_sock = capd_sock
        self.test_ledger = test_ledger
        # x402: {} (off) or {"facilitator_url": "http://..."}.
        self.x402_cfg = x402 or {}
        self.facilitator_url = self.x402_cfg.get("facilitator_url")
        self.secretd_sock = secretd_sock
        self._payer = None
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
        # x402: which secretd secret holds each agent's payment key,
        # and which secret is the escrow key. Written once by the
        # kernel (register_key / register_escrow); never by agents.
        # The keys themselves live in secretd, never here.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS payment_keys ("
            "did TEXT PRIMARY KEY, secret_name TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS escrow_key ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), "
            "secret_name TEXT NOT NULL, owner_did TEXT NOT NULL)"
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

    def _move(self, job_id, kind, from_did, to_did, amount, note="",
              extra=None):
        """Record one movement in SQLite AND the hash chain, atomically.

        Caller must hold self._lock. The chain append runs before the
        SQLite commit; if it raises, the caller rolls back.
        extra: extra fields for the chain detail only (tx hash, EVM
        addresses) — never a signature, never a key.
        """
        self._db.execute(
            "INSERT INTO movements (ts, job_id, kind, from_did, to_did, "
            "amount, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now(), job_id, kind, from_did, to_did, amount, note))
        detail = {"job_id": job_id, "kind": kind, "from": from_did,
                  "to": to_did, "amount": amount, "note": note}
        if extra:
            detail.update(extra)
        chainlog.append_entry(
            self.chain_path, from_did, "wallet.%s" % kind, detail)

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

    # -- x402 ----------------------------------------------------------
    def _x402_payer(self):
        """The x402 payer, built lazily. Refuses when x402 is off.

        x402 is on only when the config names a facilitator URL and
        the stack wires secretd. Without both, there is no real-money
        path at all — fund/release/refund fall back to the test
        ledger, and pay refuses outright.
        """
        if self._payer is not None:
            return self._payer
        if not self.facilitator_url:
            raise ValueError(
                "x402 is not enabled on this stack (no facilitator_url "
                "in the walletd config) — real settlement is off")
        if not self.secretd_sock or not os.path.exists(self.secretd_sock):
            raise ValueError(
                "x402 is not enabled on this stack (secretd is not "
                "wired) — the vault must sign every payment")
        self._payer = X402Payer(self.facilitator_url,
                                VaultSigner(self.secretd_sock))
        return self._payer

    def _key_name(self, did):
        row = self._db.execute(
            "SELECT secret_name FROM payment_keys WHERE did = ?",
            (did,)).fetchone()
        return row[0] if row else None

    def _escrow_key(self):
        row = self._db.execute(
            "SELECT secret_name, owner_did FROM escrow_key WHERE id = 1"
        ).fetchone()
        if not row:
            raise ValueError(
                "no escrow key registered — the kernel registers one "
                "with register_escrow at setup")
        return row[0], row[1]

    def _resolve_address(self, to):
        """Resolve a payment recipient to an EVM address.

        to is a DID (did:axiom:ed25519:...) or a bare 0x address.
        A DID resolves through the vault: the address of that agent's
        registered payment key, learned from secretd — never from
        the caller, so a caller cannot redirect a payment by naming
        an address of their own. A bare 0x address is checksummed
        and used as given (the caller owns that choice, and the
        chain records it).
        Returns (address, did_or_None).
        """
        if isinstance(to, str) and to.startswith("did:axiom:"):
            secret = self._key_name(to)
            if not secret:
                raise ValueError(
                    "no payment key registered for %s — the kernel "
                    "registers one with register_key at setup" % to)
            addr = self._x402_payer().signer.address(secret, to)
            return ethx402.to_checksum_address(addr["address"]), to
        return ethx402.to_checksum_address(to), None

    def _x402_pay(self, from_did, to, amount, job_id, kind,
                  from_secret=None, from_label=None, to_label=None):
        """One x402 payment + its local record. Caller holds the lock.

        from_did: the payer's DID (the vault authorizes on it).
        from_secret: override the secret name (the escrow key is not
            in payment_keys; releases/refunds pass it explicitly).
        from_label / to_label: override the movement's from/to
            (releases record from "escrow:<job>", funds record to
            "escrow:<job>", as the demo always has).
        Settles through the facilitator first, then records the
        movement + chain entry. If the settle fails, nothing is
        recorded and the caller rolls back. If the record fails
        after a successful settle, the money has moved and the local
        record is missing — the settlement (facilitator, keyed by
        nonce) is the source of truth; see the module docstring.
        Returns the settlement receipt.
        """
        payer = self._x402_payer()
        secret = from_secret or self._key_name(from_did)
        if not secret:
            raise ValueError(
                "no payment key registered for %s — the kernel registers "
                "one with register_key at setup" % from_did)
        to_addr, to_did = self._resolve_address(to)
        receipt = payer.pay_one(secret, from_did, to_addr, amount,
                                job_id=job_id, kind=kind)
        record_id = job_id if job_id else "pay-" + receipt["nonce"][:12]
        self._move(record_id, kind,
                   from_label if from_label is not None else from_did,
                   to_label if to_label is not None else
                   (to_did if to_did is not None else to_addr),
                   amount, "x402 tx %s" % receipt["tx_hash"],
                   extra={"tx_hash": receipt["tx_hash"],
                          "from_addr": receipt["from"],
                          "to_addr": receipt["to"],
                          "nonce": receipt["nonce"],
                          "network": receipt["network"]})
        return receipt

    def _already_settled(self, job_id, kind, to_did):
        """Idempotency: has this exact payment already been recorded?

        Release pays twice (researcher, verifier); if the second
        payment fails after the first settled, a retry must not pay
        the first one again. The recorded movement is the guard.
        Returns the recorded tx hash, or None.
        """
        row = self._db.execute(
            "SELECT note FROM movements WHERE job_id = ? AND kind = ? "
            "AND to_did = ? ORDER BY id DESC LIMIT 1",
            (job_id, kind, to_did)).fetchone()
        if not row or not row[0].startswith("x402 tx "):
            return None
        return row[0][len("x402 tx "):]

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
        if method == "pay":
            return self._pay(params)
        if method == "register_key":
            return self._register_key(params)
        if method == "register_escrow":
            return self._register_escrow(params)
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
            result = {"did": did, "balance": self._balance(did)}
            if self.facilitator_url:
                # The test-ledger balance is 0 in x402 mode; the real
                # balance lives on-chain, not in walletd. Say so, so
                # nobody reads 0 as broke.
                result["x402"] = True
                result["note"] = ("on-chain USDC balance lives with the "
                                  "facilitator/chain, not in walletd")
            return result

    def _pay(self, params):
        """One call pays USDC directly — agent to agent, human to
        agent, or agent to a bare EVM address — with no job at all.

        x402 only: refused when the stack has no facilitator. The
        kernel does the signing, the settling, and the logging
        behind this one call. The caller names the recipient (a DID
        or a 0x address) and the amount in atomic USDC.
        """
        agent_did = params.get("agent_did")
        to = params.get("to")
        amount = params.get("amount")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        if not to or not isinstance(to, str):
            raise ValueError("to is required (a DID or an EVM address)")
        if not isinstance(amount, int) or isinstance(amount, bool) \
                or amount <= 0:
            raise ValueError("amount must be a positive integer "
                             "(atomic USDC; $2 = 2000000)")
        cap = self._require_cap(agent_did, "wallet.pay", agent_did)
        if not cap.get("allowed"):
            return cap
        with self._lock:
            try:
                receipt = self._x402_pay(agent_did, to, amount, "", "pay")
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return {"status": "paid", "tx_hash": receipt["tx_hash"],
                "from": receipt["from"], "to": receipt["to"],
                "amount": receipt["amount"], "network": receipt["network"]}

    def _register_key(self, params):
        """Kernel only, once per agent at setup: bind an agent's DID
        to the secretd secret name holding their payment key.

        The key itself is stored in secretd by the kernel (secretd
        store, granted_by "kernel"); this only records the name, so
        walletd knows which secret to ask the vault to sign with.
        Same convention as secretd's store: the caller must present
        agent_did "kernel".
        """
        agent_did = params.get("agent_did")
        owner_did = params.get("owner_did")
        secret_name = params.get("secret_name")
        if agent_did != "kernel":
            raise ValueError("register_key is kernel-only")
        if not owner_did or not isinstance(owner_did, str):
            raise ValueError("owner_did is required")
        if not secret_name or not isinstance(secret_name, str):
            raise ValueError("secret_name is required")
        with self._lock:
            self._db.execute(
                "INSERT INTO payment_keys (did, secret_name) VALUES (?, ?) "
                "ON CONFLICT(did) DO UPDATE SET "
                "secret_name = excluded.secret_name",
                (owner_did, secret_name))
            self._db.commit()
        return {"owner_did": owner_did, "secret_name": secret_name,
                "status": "registered"}

    def _register_escrow(self, params):
        """Kernel only, once per stack at setup: name the escrow key.

        The escrow key lives in secretd, owned by a kernel DID the
        operator generated with idd. walletd presents that DID to
        the vault when it signs releases and refunds, so the escrow
        pays out only what a recorded verdict says to pay.
        """
        agent_did = params.get("agent_did")
        secret_name = params.get("secret_name")
        owner_did = params.get("owner_did")
        if agent_did != "kernel":
            raise ValueError("register_escrow is kernel-only")
        if not secret_name or not isinstance(secret_name, str):
            raise ValueError("secret_name is required")
        if not owner_did or not isinstance(owner_did, str):
            raise ValueError("owner_did is required")
        with self._lock:
            self._db.execute(
                "INSERT INTO escrow_key (id, secret_name, owner_did) "
                "VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "secret_name = excluded.secret_name, "
                "owner_did = excluded.owner_did",
                (secret_name, owner_did))
            self._db.commit()
        return {"secret_name": secret_name, "owner_did": owner_did,
                "status": "registered"}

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
            unit = "atomic USDC" if self.facilitator_url else "test cents"
            raise ValueError(
                "amount must be a positive integer (%s)" % unit)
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
                tx_hash = None
                if self.facilitator_url:
                    # x402: the funder pays real USDC to the escrow
                    # address in one payment. No test balance moves;
                    # the job row records the escrow in atomic USDC.
                    escrow_secret, escrow_owner = self._escrow_key()
                    escrow_addr = self._x402_payer().signer.address(
                        escrow_secret, escrow_owner)["address"]
                    receipt = self._x402_pay(
                        from_did, escrow_addr, amount, job_id, "fund",
                        to_label="escrow:" + job_id)
                    tx_hash = receipt["tx_hash"]
                else:
                    if self._balance(from_did) < amount:
                        raise ValueError(
                            "insufficient test balance for %s" % (from_did,))
                    self._set_balance(from_did,
                                      self._balance(from_did) - amount)
                    self._move(job_id, "fund", from_did, "escrow:" + job_id,
                               amount, "escrow funded")
                self._db.execute(
                    "INSERT INTO jobs (job_id, funder, researcher, verifier, "
                    "amount, researcher_share, verifier_share, escrow, "
                    "status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, "
                    "'funded', ?)",
                    (job_id, from_did, researcher, verifier, amount,
                     r_share, v_share, amount, _now()))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        result = {"job_id": job_id, "status": "funded", "escrow": amount}
        if tx_hash:
            result["tx_hash"] = tx_hash
        return result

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
                tx_hashes = None
                if self.facilitator_url:
                    # x402: the escrow key pays the researcher and the
                    # verifier real USDC — two payments, one call.
                    # Each payment's record is committed before the
                    # next one runs, so a failure halfway leaves the
                    # first payment recorded and a retry does not pay
                    # it twice (see _already_settled).
                    escrow_secret, escrow_owner = self._escrow_key()
                    tx_hashes = []
                    for did, share in (
                            (job["researcher"], job["researcher_share"]),
                            (job["verifier"], job["verifier_share"])):
                        if share == 0:
                            continue
                        already = self._already_settled(
                            job_id, "release", did)
                        if already:
                            tx_hashes.append(already)
                            continue
                        receipt = self._x402_pay(
                            escrow_owner, did, share, job_id, "release",
                            from_secret=escrow_secret,
                            from_label="escrow:" + job_id)
                        tx_hashes.append(receipt["tx_hash"])
                        self._db.commit()
                else:
                    self._set_balance(
                        job["researcher"],
                        self._balance(job["researcher"])
                        + job["researcher_share"])
                    self._set_balance(
                        job["verifier"],
                        self._balance(job["verifier"])
                        + job["verifier_share"])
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
        result = {"job_id": job_id, "status": "released",
                  "researcher_paid": job["researcher_share"],
                  "verifier_paid": job["verifier_share"]}
        if tx_hashes is not None:
            result["tx_hashes"] = tx_hashes
        return result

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
                tx_hash = None
                if self.facilitator_url:
                    # x402: the escrow key returns the full amount to
                    # the funder in one payment. Idempotent: a retry
                    # after a recorded refund does not pay twice.
                    already = self._already_settled(
                        job_id, "refund", job["funder"])
                    if already:
                        tx_hash = already
                    else:
                        escrow_secret, escrow_owner = self._escrow_key()
                        receipt = self._x402_pay(
                            escrow_owner, job["funder"], job["amount"],
                            job_id, "refund", from_secret=escrow_secret,
                            from_label="escrow:" + job_id)
                        tx_hash = receipt["tx_hash"]
                        self._db.commit()
                else:
                    self._set_balance(
                        job["funder"],
                        self._balance(job["funder"]) + job["amount"])
                    self._move(job_id, "refund", "escrow:" + job_id,
                               job["funder"], job["amount"], "full refund")
                self._db.execute(
                    "UPDATE jobs SET status = 'refunded', escrow = 0, "
                    "settled_at = ? WHERE job_id = ?", (_now(), job_id))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        result = {"job_id": job_id, "status": "refunded",
                  "refunded": job["amount"]}
        if tx_hash:
            result["tx_hash"] = tx_hash
        return result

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
    ap.add_argument("--secretd-socket", default=None)
    args = ap.parse_args()

    import yaml

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(base, "data")
    sock = args.socket or os.path.join(base, cfg["services"]["walletd"]["socket"])
    capd_sock = args.capd_socket or os.path.join(
        base, cfg["services"]["capd"]["socket"])
    secretd_cfg = cfg.get("services", {}).get("secretd")
    secretd_sock = args.secretd_socket or (
        os.path.join(base, secretd_cfg["socket"]) if secretd_cfg else None)
    # Test ledger is config-gated and explicit: only the demo config
    # sets walletd.test_ledger: true. A production config omits it and
    # mint() refuses every call.
    test_ledger = bool(cfg.get("walletd", {}).get("test_ledger", False))
    # x402 is config-gated the same way: only a config with
    # walletd.x402.facilitator_url settles real USDC. Without it,
    # fund/release/refund use the test ledger and pay refuses.
    x402_cfg = cfg.get("walletd", {}).get("x402") or {}
    if test_ledger and x402_cfg.get("facilitator_url"):
        raise ValueError(
            "walletd config is contradictory: test_ledger and "
            "x402.facilitator_url are both set — a daemon settles "
            "test cents OR real USDC, never both")
    WalletService(sock, data_dir, capd_sock, test_ledger=test_ledger,
                  x402=x402_cfg, secretd_sock=secretd_sock).serve_forever()


if __name__ == "__main__":
    main()

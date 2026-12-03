#!/usr/bin/env python3
"""prove_x402.py — end-to-end proof for Axiom's x402 settlement.

Runs the whole payment flow in staging and prints plain PASS/FAIL
per check. Everything runs in a fresh temp stack dir with a LOCAL
mock facilitator and GENERATED test keys; the live Axiom services
are never touched. No mainnet, no real USDC, no real keys, no paid
API calls — the mainnet step is documented in x402-DESIGN.md, not run.

  A. Crypto: ethx402's 15 vector checks pass byte-for-byte against
     the eth-account oracle.
  B. Stack: the x402 stack starts (capd, idd, busd, memd, secretd,
     walletd), seed.json appears, researcher/verifier DIDs seed.
  C. Setup: human + kernel DIDs, four test keys stored in the real
     secretd (in staging), secret.use grants, keys registered in
     walletd. mint() refuses in x402 mode.
  D. Direct pay, agent -> agent: researcher pays verifier $2 in one
     call. Mock balances move exactly; the chain carries the receipt.
  E. Direct pay, human -> agent: human pays researcher $5 in one
     call. Same checks. (This is the mirror the human-earning path
     uses: a person paying an agent, and an agent paying a person,
     are the same call with the sides swapped.)
  F. Job flow, PASS: human funds $25 escrow, verifier records PASS,
     one release call pays researcher $20 + verifier $5. Every cent
     accounted for.
  G. Job flow, FAIL: fund $25, FAIL verdict, release REFUSED and no
     payment submitted, refund returns the full $25.
  H. Tampered payments: wrong amount, wrong recipient, expired
     window, replayed nonce — all refused by the facilitator before
     anything settles; walletd refuses amount 0, a bad address, an
     unregistered DID, and a payer with no key.
  I. Idempotency: after a successful release, resetting the job to
     "funded" and releasing again settles NOTHING new — the recorded
     movements are the guard, the same tx hashes come back.
  J. Key safety: no test private key appears in any file walletd can
     reach, in walletd's process env/cmdline, or in the wallet DB;
     no 65-byte signature appears in the wallet chain, the wallet DB,
     or the secretd audit. Mock USDC is conserved (total constant).
     The wallet chain verifies clean, entries == movements.
  K. Regression: the full demo proof (prove_demo.py, 26 checks) runs
     green against the candidate walletd.py in test-ledger mode —
     the x402 work must not break the demo.

Exit 0 only if all checks pass; the stack and the mock are stopped
in all cases. Amounts are atomic USDC (6 decimals; $1 = 1_000_000).
"""

import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("AXIOM_REPO") or "/tmp/axiom-verify2"
STACK_FILES = ["axclient.py", "ax.py", "busd.py", "capd.py", "chainlog.py",
               "ed25519.py", "idd.py", "memd.py", "supervisor.py",
               "axiom.py", "secretd.py"]
X402_FILES = ["walletd.py", "walletd_x402.py", "ethx402.py", "secretd.py",
              "axiom-x402.yaml", "mock_facilitator.py"]
R = []
TOTAL_USDC = 100_000_000  # $100 mock USDC, all of it the human's


def check(name, ok, extra=""):
    R.append((name, bool(ok)))
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                         (" — " + extra) if extra else ""), flush=True)


def denied(r):
    return isinstance(r, dict) and r.get("allowed") is False


def errored(r):
    return isinstance(r, dict) and ("error" in r or r.get("allowed") is False)


def try_call(fn, method, params):
    """Call a wire method, returning the error dict instead of raising.

    axclient.call raises RuntimeError on an error response; for calls
    that are EXPECTED to be refused, catch it and return the error
    so the check can assert on it. Successful calls use the plain
    call — a raise there is a genuine failure.
    """
    try:
        return fn(method, params)
    except RuntimeError as exc:
        return {"error": str(exc)}


def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          timeout=120, env=env)


def fac_state(path):
    with open(path) as f:
        return json.load(f)


def fac_post(url, endpoint, body):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url + endpoint, data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    stack = tempfile.mkdtemp(prefix="axiom-x402-")
    print("stack dir: %s" % stack)
    mock = None
    try:
        # -- A. vector checks (in-process module, oracle vectors) -----
        r = run([sys.executable, os.path.join(HERE, "ethx402.py")])
        check("A ethx402 vector checks 15/15",
              "15/15 vector checks passed" in r.stdout, r.stdout.strip() or r.stderr.strip())

        # -- assemble the stack --------------------------------------
        for name in STACK_FILES:
            shutil.copy(os.path.join(REPO, name), os.path.join(stack, name))
        for name in X402_FILES:
            shutil.copy(os.path.join(HERE, name), os.path.join(stack, name))
        sys.path.insert(0, stack)  # axclient + chainlog + walletd_x402
        sys.path.insert(0, HERE)   # ethx402 + vectors
        from axclient import call  # noqa: E402
        import chainlog  # noqa: E402
        import ethx402  # noqa: E402
        from walletd_x402 import VaultSigner  # noqa: E402
        from walletd_x402 import FacilitatorClient  # noqa: E402

        # -- generated test keys (never real, never leave this run) ---
        keys = {}
        addrs = {}
        for name in ("human", "researcher", "verifier", "escrow"):
            raw = secrets.token_bytes(32)
            keys[name] = raw
            addrs[name] = ethx402.private_to_address(raw)
        passphrase = secrets.token_hex(32)

        # -- mock facilitator (balances first, so the URL is known) ---
        # The human holds $90, the researcher $10 (their own funds —
        # the agent-to-agent pay needs something to pay with); the
        # total is still $100, and conservation checks it at the end.
        balances = {addrs["human"]: 90_000_000, addrs["researcher"]: 10_000_000,
                    addrs["verifier"]: 0, addrs["escrow"]: 0}
        bal_path = os.path.join(stack, "mock-balances.json")
        fac_state_path = os.path.join(stack, "mock-fac-state.json")
        with open(bal_path, "w") as f:
            json.dump(balances, f)
        mock = subprocess.Popen(
            [sys.executable, os.path.join(stack, "mock_facilitator.py"),
             "--port", "0", "--balances", bal_path,
             "--state-file", fac_state_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            bufsize=1)
        first = mock.stdout.readline()
        if not first.startswith("mock facilitator on "):
            out = first + (mock.stdout.read() if mock.stdout else "")
            check("mock facilitator starts", False, out)
            return 1
        port = int(first.rsplit(":", 1)[1].strip())
        fac_url = "http://127.0.0.1:%d" % port
        check("mock facilitator starts", True, fac_url)

        # -- config with the real mock URL -----------------------------
        cfg_src = os.path.join(stack, "axiom-x402.yaml")
        with open(cfg_src) as f:
            cfg_text = f.read()
        assert "__FACILITATOR_URL__" in cfg_text
        with open(cfg_src, "w") as f:
            f.write(cfg_text.replace("__FACILITATOR_URL__", fac_url))
        cfg = cfg_src

        # -- start the stack (passphrase only in the child's env) ------
        env = dict(os.environ)
        env["AXIOM_VAULT_PASSPHRASE"] = passphrase
        r = run([sys.executable, os.path.join(stack, "axiom.py"), "start",
                 "--config", cfg], env=env)
        print(r.stdout)
        if r.returncode != 0:
            print(r.stderr)
            check("B stack starts", False)
            return 1
        check("B stack starts", True)
        run_dir = os.path.join(stack, "run")
        S = lambda n: os.path.join(run_dir, n + ".sock")
        cap = lambda m, p: call(S("capd"), m, p)
        idd = lambda m, p: call(S("idd"), m, p)
        wal = lambda m, p: call(S("walletd"), m, p)
        sec = lambda m, p: call(S("secretd"), m, p)
        seed_path = os.path.join(run_dir, "seed.json")
        deadline = time.time() + 20.0
        while not os.path.exists(seed_path):
            if time.time() > deadline:
                raise RuntimeError("seed.json never appeared")
            time.sleep(0.5)
        with open(seed_path) as f:
            seeds = json.load(f)
        researcher, verifier = seeds["researcher"], seeds["verifier"]
        check("B seed.json appears, researcher/verifier DIDs",
              researcher.startswith("did:axiom:")
              and verifier.startswith("did:axiom:"))

        # -- C. identities, keys, grants, registration ---------------
        human = idd("generate", {"name": "human",
                                 "granted_by": "kernel"})["did"]
        kernel = idd("generate", {"name": "kernel",
                                  "granted_by": "kernel"})["did"]
        check("C human + kernel DIDs generated",
              human.startswith("did:axiom:") and kernel.startswith("did:axiom:"))
        for did, capability in (
                (human, "wallet.fund"), (human, "wallet.pay")):
            g = cap("grant", {"agent_did": did, "capability": capability,
                              "resource": "*", "granted_by": "kernel"})
            assert "grant_id" in g, (did, capability, g)
        secret_names = {"human": "human-key", "researcher": "researcher-key",
                        "verifier": "verifier-key", "escrow": "axiom-escrow"}
        owners = {"human": human, "researcher": researcher,
                  "verifier": verifier, "escrow": kernel}
        for name, secret_name in secret_names.items():
            g = cap("grant", {"agent_did": owners[name],
                              "capability": "secret.use",
                              "resource": secret_name,
                              "granted_by": "kernel"})
            assert "grant_id" in g, (name, g)
            stored = sec("store", {
                "name": secret_name,
                "value": "0x" + keys[name].hex(),
                "owner": owners[name], "allowed_agents": [],
                "budget": 1000, "granted_by": "kernel"})
            assert stored.get("name") == secret_name, stored
        check("C four test keys stored in secretd", True)
        for did, secret_name in (("human", "human-key"),
                                 ("researcher", "researcher-key"),
                                 ("verifier", "verifier-key")):
            owner = {"human": human, "researcher": researcher,
                     "verifier": verifier}[did]
            reg = wal("register_key", {"agent_did": "kernel",
                                       "owner_did": owner,
                                       "secret_name": secret_name})
            assert reg.get("status") == "registered", reg
        reg = wal("register_escrow", {"agent_did": "kernel",
                                      "secret_name": "axiom-escrow",
                                      "owner_did": kernel})
        check("C keys registered in walletd (3 + escrow)",
              reg.get("status") == "registered", str(reg))
        mint = try_call(wal, "mint", {"did": human, "amount": 100,
                                       "reason": "must refuse in x402 mode"})
        check("C mint refuses in x402 mode", errored(mint), str(mint))
        bal = wal("balance", {"did": human})
        check("C balance reports x402 mode, test ledger empty",
              bal.get("balance") == 0 and bal.get("x402") is True, str(bal))

        signer = VaultSigner(S("secretd"))
        client = FacilitatorClient(fac_url)

        def settled_count():
            return len(fac_state(fac_state_path)["settled"])

        def balances_now():
            return fac_state(fac_state_path)["balances"]

        # -- D. direct pay, agent -> agent, one call -------------------
        before = settled_count()
        paid = wal("pay", {"agent_did": researcher, "to": verifier,
                           "amount": 2_000_000})
        check("D researcher pays verifier $2, one call",
              paid.get("status") == "paid" and paid.get("tx_hash", "").startswith("0x")
              and paid.get("from") == addrs["researcher"]
              and paid.get("to") == addrs["verifier"],
              str(paid))
        b = balances_now()
        check("D mock balances exact after agent pay",
              b[addrs["researcher"].lower()] == 8_000_000
              and b[addrs["verifier"].lower()] == 2_000_000
              and settled_count() == before + 1,
              "researcher=%s verifier=%s" % (
                  b[addrs["researcher"].lower()], b[addrs["verifier"].lower()]))
        with open(os.path.join(stack, "data", "wallet.chainlog")) as f:
            chain_entries = [json.loads(line) for line in f if line.strip()]
        pay_entry = [e for e in chain_entries
                     if e.get("detail", {}).get("tx_hash") == paid.get("tx_hash")
                     and e.get("detail", {}).get("kind") == "pay"]
        check("D wallet chain carries the pay receipt (tx hash)",
              len(pay_entry) == 1
              and pay_entry[0]["detail"]["from_addr"] == addrs["researcher"]
              and pay_entry[0]["detail"]["to_addr"] == addrs["verifier"],
              paid.get("tx_hash", ""))

        # -- E. direct pay, human -> agent, one call -------------------
        before = settled_count()
        paid = wal("pay", {"agent_did": human, "to": researcher,
                           "amount": 5_000_000})
        check("E human pays researcher $5, one call",
              paid.get("status") == "paid" and paid.get("tx_hash", "").startswith("0x"),
              str(paid))
        b = balances_now()
        check("E mock balances exact after human pay",
              b[addrs["human"].lower()] == 85_000_000
              and b[addrs["researcher"].lower()] == 13_000_000
              and settled_count() == before + 1,
              "human=%s researcher=%s" % (
                  b[addrs["human"].lower()], b[addrs["researcher"].lower()]))

        # -- F. job flow, PASS -----------------------------------------
        funded = wal("fund", {
            "job_id": "job-x402-001", "amount": 25_000_000,
            "from_did": human, "researcher_did": researcher,
            "verifier_did": verifier, "researcher_share": 20_000_000,
            "verifier_share": 5_000_000})
        check("F human funds $25 escrow, one call",
              funded.get("status") == "funded"
              and funded.get("tx_hash", "").startswith("0x"), str(funded))
        b = balances_now()
        check("F escrow holds the $25, human down $25",
              b[addrs["human"].lower()] == 60_000_000
              and b[addrs["escrow"].lower()] == 25_000_000,
              "human=%s escrow=%s" % (
                  b[addrs["human"].lower()], b[addrs["escrow"].lower()]))
        verdict = wal("verdict", {
            "job_id": "job-x402-001", "outcome": "PASS",
            "proof": "form tallies sum to period total; 8-K item 9.01 recount",
            "agent_did": verifier})
        check("F verifier records PASS",
              verdict.get("outcome") == "PASS", str(verdict))
        before = settled_count()
        rel = wal("release", {"job_id": "job-x402-001",
                              "agent_did": verifier})
        check("F one release call pays researcher $20 + verifier $5",
              rel.get("status") == "released"
              and rel.get("researcher_paid") == 20_000_000
              and rel.get("verifier_paid") == 5_000_000
              and len(rel.get("tx_hashes") or []) == 2
              and settled_count() == before + 2, str(rel))
        rel1_hashes = rel.get("tx_hashes")
        b = balances_now()
        job1 = wal("job", {"job_id": "job-x402-001"})
        check("F escrow empty, job released, every cent in place",
              b[addrs["escrow"].lower()] == 0
              and b[addrs["researcher"].lower()] == 33_000_000
              and b[addrs["verifier"].lower()] == 7_000_000
              and job1["status"] == "released" and job1["escrow"] == 0,
              "escrow=%s researcher=%s verifier=%s" % (
                  b[addrs["escrow"].lower()],
                  b[addrs["researcher"].lower()],
                  b[addrs["verifier"].lower()]))

        # -- G. job flow, FAIL -> refund -------------------------------
        funded = wal("fund", {
            "job_id": "job-x402-002", "amount": 25_000_000,
            "from_did": human, "researcher_did": researcher,
            "verifier_did": verifier, "researcher_share": 20_000_000,
            "verifier_share": 5_000_000})
        check("G human funds $25 escrow (job-002)",
              funded.get("status") == "funded", str(funded))
        verdict = wal("verdict", {
            "job_id": "job-x402-002", "outcome": "FAIL",
            "proof": "total is 178, fixture says 179 — discrepancy found",
            "agent_did": verifier})
        check("G verifier records FAIL",
              verdict.get("outcome") == "FAIL", str(verdict))
        before = settled_count()
        rel = try_call(wal, "release", {"job_id": "job-x402-002",
                                        "agent_did": verifier})
        check("G release refused on FAIL, no payment submitted",
              errored(rel) and settled_count() == before, str(rel))
        ref = wal("refund", {"job_id": "job-x402-002",
                             "agent_did": verifier})
        check("G refund returns the full $25",
              ref.get("status") == "refunded"
              and ref.get("refunded") == 25_000_000
              and ref.get("tx_hash", "").startswith("0x"), str(ref))
        b = balances_now()
        job2 = wal("job", {"job_id": "job-x402-002"})
        check("G human whole again, escrow empty, job refunded",
              b[addrs["human"].lower()] == 60_000_000
              and b[addrs["escrow"].lower()] == 0
              and job2["status"] == "refunded" and job2["escrow"] == 0,
              "human=%s escrow=%s" % (
                  b[addrs["human"].lower()], b[addrs["escrow"].lower()]))

        # -- H. tampered payments are refused --------------------------
        def raw_payment(from_name, to_addr, req_amount, auth_amount,
                        valid_before=None, nonce=None):
            """A correctly-signed payment whose content is wrong.

            The vault signs the authorization as given — the test is
            that the FACILITATOR (and the payer's own validation)
            refuse it anyway. A signature is not a blessing.
            """
            req = ethx402.requirements_for_pay(to_addr, req_amount)
            auth = ethx402.build_authorization(
                addrs[from_name], to_addr, auth_amount,
                valid_before=valid_before, nonce=nonce)
            signed = signer.sign(auth, secret_names[from_name],
                                 owners[from_name])
            payload = ethx402.build_payment_payload(
                signed["signature"], auth)
            return req, payload

        def verify_ok(req, payload):
            body = client._post("/verify", ethx402.facilitator_body(
                payload, req))[1]
            return body

        def settle_ok(req, payload):
            body = client._post("/settle", ethx402.facilitator_body(
                payload, req))[1]
            return body

        before = settled_count()
        req, payload = raw_payment("human", addrs["verifier"],
                                   2_000_000, 3_000_000)
        v = verify_ok(req, payload)
        s = settle_ok(req, payload)
        check("H wrong amount refused (asks $3, requirements say $2)",
              v.get("isValid") is False and "amount" in str(v.get("invalidReason"))
              and s.get("success") is False
              and settled_count() == before,
              "verify=%s settle=%s" % (v.get("invalidReason"), s.get("errorReason")))
        req, payload = raw_payment("human", addrs["researcher"],
                                   2_000_000, 2_000_000)
        # Requirements name the verifier; the authorization pays the
        # researcher — same amount, wrong recipient.
        req["payTo"] = addrs["verifier"]
        v = verify_ok(req, payload)
        s = settle_ok(req, payload)
        check("H wrong recipient refused",
              v.get("isValid") is False and "payTo" in str(v.get("invalidReason"))
              and s.get("success") is False
              and settled_count() == before,
              "verify=%s" % v.get("invalidReason"))
        req, payload = raw_payment("human", addrs["verifier"], 2_000_000,
                                   2_000_000,
                                   valid_before=int(time.time()) - 10)
        v = verify_ok(req, payload)
        check("H expired window refused",
              v.get("isValid") is False
              and "validity window" in str(v.get("invalidReason")),
              "verify=%s" % v.get("invalidReason"))
        # Replay: one real $0.01 payment, settled once, then the exact
        # same payload again — the second settle must fail on the nonce.
        req, payload = raw_payment("human", addrs["verifier"], 10_000, 10_000)
        v = verify_ok(req, payload)
        s = settle_ok(req, payload)
        check("H fresh $0.01 payment settles (replay baseline)",
              v.get("isValid") is True and s.get("success") is True,
              "verify=%s settle=%s" % (v, s))
        before_replay = settled_count()
        s2 = settle_ok(req, payload)
        v2 = verify_ok(req, payload)
        b = balances_now()
        check("H replayed nonce refused on second settle",
              s2.get("success") is False and "nonce" in str(s2.get("errorReason"))
              and v2.get("isValid") is False
              and settled_count() == before_replay
              and b[addrs["verifier"].lower()] == 7_010_000,
              "settle=%s verify=%s verifier=%s" % (
                  s2.get("errorReason"), v2.get("invalidReason"),
                  b[addrs["verifier"].lower()]))
        # Walletd-level refusals: each must error, none may settle.
        before = settled_count()
        stranger = idd("generate", {"name": "stranger",
                                    "granted_by": "kernel"})["did"]
        g = cap("grant", {"agent_did": stranger, "capability": "wallet.pay",
                          "resource": "*", "granted_by": "kernel"})
        assert "grant_id" in g, g
        refusals = [
            ("amount 0", try_call(wal, "pay", {
                "agent_did": human, "to": researcher, "amount": 0})),
            ("bad address", try_call(wal, "pay", {
                "agent_did": human, "to": "0x1234", "amount": 1_000_000})),
            ("unregistered DID recipient", try_call(wal, "pay", {
                "agent_did": human, "to": stranger, "amount": 1_000_000})),
            ("payer with no key", try_call(wal, "pay", {
                "agent_did": stranger, "to": researcher,
                "amount": 1_000_000})),
            ("amount as string", try_call(wal, "pay", {
                "agent_did": human, "to": researcher,
                "amount": "2000000"})),
        ]
        check("H walletd refuses amount 0 / bad address / unregistered "
              "DID / keyless payer / string amount",
              all(errored(r) for _, r in refusals)
              and settled_count() == before,
              "; ".join("%s: %s" % (name, r) for name, r in refusals))

        # -- I. release idempotency ------------------------------------
        db_path = os.path.join(stack, "data", "wallet.db")
        con = sqlite3.connect(db_path, timeout=5)
        con.execute("UPDATE jobs SET status = 'funded' "
                    "WHERE job_id = 'job-x402-001'")
        con.commit()
        con.close()
        before = settled_count()
        rel2 = wal("release", {"job_id": "job-x402-001",
                               "agent_did": verifier})
        check("I release retry after status reset settles nothing new",
              rel2.get("status") == "released"
              and rel2.get("tx_hashes") == rel1_hashes
              and settled_count() == before,
              "tx_hashes=%s settled=%d" % (rel2.get("tx_hashes"), before))

        # -- J. key safety + conservation + chain ----------------------
        key_hexes = []
        for name in ("human", "researcher", "verifier", "escrow"):
            hx = keys[name].hex()
            key_hexes.append(hx.encode())
            key_hexes.append(("0x" + hx).encode())
        hits = []
        for root, dirs, files in os.walk(stack):
            if "__pycache__" in root:
                continue
            for fn in files:
                path = os.path.join(root, fn)
                try:
                    with open(path, "rb") as f:
                        blob = f.read()
                except OSError:
                    continue
                for hx in key_hexes:
                    if hx in blob:
                        hits.append((path, "private key"))
                        break
        wchain_path = os.path.join(stack, "data", "wallet.chainlog")
        with open(wchain_path, "rb") as f:
            chain_blob = f.read()
        sig_hits = re.findall(rb"0x[0-9a-fA-F]{130}", chain_blob)
        # The same signature regex over every data file (DBs included).
        data_hits = []
        for root, dirs, files in os.walk(os.path.join(stack, "data")):
            for fn in files:
                path = os.path.join(root, fn)
                with open(path, "rb") as f:
                    blob = f.read()
                if re.search(rb"0x[0-9a-fA-F]{130}", blob):
                    data_hits.append(path)
        check("J no test private key in any stack file",
              not hits, "hits: %s" % hits)
        check("J no 65-byte signature in the wallet chain",
              not sig_hits, "found %d" % len(sig_hits))
        check("J no 65-byte signature in any data file",
              not data_hits, "hits: %s" % data_hits)
        # walletd's own process env + cmdline (via its pid file).
        pid = None
        pid_path = os.path.join(run_dir, "walletd.pid")
        try:
            with open(pid_path) as f:
                pid = int(f.read().strip())
        except (OSError, ValueError):
            pid = None
        proc_hits = []
        if pid:
            for field in ("environ", "cmdline"):
                try:
                    with open("/proc/%d/%s" % (pid, field), "rb") as f:
                        blob = f.read()
                    for hx in key_hexes:
                        if hx in blob:
                            proc_hits.append(field)
                except OSError:
                    pass
        check("J no test private key in walletd's env/cmdline",
              pid is not None and not proc_hits,
              "pid=%s hits=%s" % (pid, proc_hits))
        total = sum(balances_now().values())
        check("J mock USDC conserved (total constant at $100)",
              total == TOTAL_USDC, "total=%d" % total)
        wv = chainlog.verify_log(wchain_path)
        con = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True,
                              timeout=5)
        moves = con.execute("SELECT COUNT(*) FROM movements").fetchone()[0]
        con.close()
        check("J wallet chain verifies clean, entries == movements",
              wv.get("ok") is True and wv.get("entries") == moves,
              "entries=%s moves=%s" % (wv.get("entries"), moves))

        # -- K. test-ledger regression (full demo proof) ---------------
        reg_dir = tempfile.mkdtemp(prefix="axiom-demo-regression-")
        try:
            # The demo files live at the repo root (repo layout) or in
            # the sibling demo-paid-job/ dir (staging layout) — the
            # proof runs from either, so look in both places.
            candidates = [HERE,
                          os.path.join(os.path.dirname(HERE), "demo-paid-job")]
            demo_dir = next(
                (d for d in candidates
                 if os.path.exists(os.path.join(d, "prove_demo.py"))),
                None)
            assert demo_dir is not None, "prove_demo.py not found"
            for name in ["prove_demo.py", "axiom-demo.yaml",
                         "agent_common.py", "researcher.py", "verifier.py",
                         "edgar_fixture.json"]:
                shutil.copy(os.path.join(demo_dir, name),
                            os.path.join(reg_dir, name))
            for name in ["walletd.py", "walletd_x402.py", "ethx402.py"]:
                shutil.copy(os.path.join(HERE, name),
                            os.path.join(reg_dir, name))
            pd = os.path.join(reg_dir, "prove_demo.py")
            with open(pd) as f:
                text = f.read()
            # The candidate walletd imports walletd_x402 + ethx402, so
            # they must ride along as demo files into the demo proof's
            # stack. Insert them into its DEMO_FILES list (tolerant of
            # the list's exact line breaks).
            m = re.search(r'DEMO_FILES\s*=\s*\[([^\]]*)\]', text)
            assert m, "prove_demo DEMO_FILES not found"
            if "walletd_x402.py" not in m.group(1):
                text = (text[:m.start(1)] + '"walletd_x402.py", '
                        '"ethx402.py", ' + text[m.start(1):])
                with open(pd, "w") as f:
                    f.write(text)
            # The repo's prove_demo reads its stack files from
            # $AXIOM_REPO (default: its own dir). The copy lives in a
            # bare temp dir, so point it at this proof's REPO — the
            # same stack files the x402 scenarios just ran against.
            reg_env = dict(os.environ)
            reg_env["AXIOM_REPO"] = REPO
            r = subprocess.run(
                [sys.executable, pd], cwd=reg_dir, capture_output=True,
                text=True, timeout=600, env=reg_env)
            print("--- prove_demo.py (candidate walletd, test ledger) ---")
            print(r.stdout)
            if r.stderr:
                print("stderr: %s" % r.stderr)
            check("K prove_demo.py 26/26 with the candidate walletd",
                  r.returncode == 0 and "ALL PASS" in r.stdout)
        finally:
            shutil.rmtree(reg_dir, ignore_errors=True)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        check("no unexpected exception", False,
              "%s: %s" % (type(exc).__name__, exc))
    finally:
        try:
            run([sys.executable, os.path.join(stack, "axiom.py"), "stop",
                 "--config", os.path.join(stack, "axiom-x402.yaml")])
        except Exception:
            pass
        if mock is not None:
            try:
                mock.terminate()
                mock.wait(timeout=5)
            except Exception:
                try:
                    mock.kill()
                except Exception:
                    pass
        shutil.rmtree(stack, ignore_errors=True)
    print()
    failed = [n for n, ok in R if not ok]
    print("X402 PROOF: %d/%d passed" % (len(R) - len(failed), len(R)))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    print("ALL PASS — one call pays, the kernel signs, settles, and logs")
    return 0


if __name__ == "__main__":
    sys.exit(main())

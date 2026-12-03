# x402 settlement for Axiom's walletd — design note

**One line:** `walletd.pay {agent_did, to, amount}` pays USDC on Base in a
single call — no bank, no card, no account in the middle. The kernel
does the signing, the settling, and the logging behind it. The same
one call serves every direction: agent → agent, human → agent, and
agent → human.

## The "less mess" test (Nick, Dec 2 22:26)

The agent's side is exactly one call. Everything else is the kernel's
job, in order, and it refuses loudly at the first thing wrong:

1. **Build** the payment requirements from the call: exact USDC on
   Base, amount in atomic units, payTo.
2. **Build** the EIP-3009 authorization (fresh nonce, validAfter 0,
   validBefore now + 300s).
3. **Validate locally** — wrong amount, wrong recipient, bad window,
   bad nonce: refused here, before anything is signed or submitted.
4. **Ask secretd to sign.** secretd holds the key; walletd never
   sees it, never stores it, never logs it. Only the signature comes
   back. The payer's address comes from the vault too, never from the
   caller, so a caller cannot redirect a payment by naming an address.
5. **Validate the signature** recovers to the payer, locally.
6. **Facilitator /verify, then /settle.** A failed verify means no
   settle — nothing moves.
7. **Record the settlement** in walletd's ledger and in the chain:
   who, whom, how much, tx hash, nonce. **Never the signature** — a
   logged signature plus its authorization could be replayed by
   anyone who reads the chain.

The job flow is the same shape with one more word: `fund` (buyer pays
the escrow address, one x402 payment), `verdict` (PASS/FAIL, as the
demo already had), `release` (one call, two x402 payments — researcher
+ verifier — from the escrow key), `refund` (one call, full amount
back). Money still moves only on a recorded verdict. A FAIL verdict
still pays nothing, and a refused release submits no payment at all.

**Steps the operator still does by hand (justified, once per stack,
never per payment):** the kernel stores each agent's payment key in
secretd (`register_key`) and names the escrow key (`register_escrow`,
owned by a kernel DID made with `idd generate`). Keys are created once
at setup; payments never need a human again. The facilitator URL is
one line in the walletd config. That is the whole ceremony.

## The human-earning path (Nick, Dec 2 22:26 — both sides)

A person earns through Axiom with the same one-call flow, nothing
extra to set up:

- **A person posts work:** they fund the escrow with one `fund` call
  (their key is in the vault like any agent's; they hold no crypto
  themselves — the kernel signs for them). The escrow holds it.
- **An agent does the work, a verifier passes it:** one `release`
  call pays the agent. The person never touches a payment again.
- **A person does work for an agent:** the agent posts the job and
  funds the escrow; on a PASS verdict the escrow pays the *person* —
  `release` pays whatever DID the job names, human or agent, the same
  way. The person is paid in USDC to the address their key controls.
- **A person pays an agent directly:** `pay {agent_did: <the person>,
  to: <agent DID>, amount}` — one call, same as agent-to-agent.

No separate human flow, no separate onboarding, no extra service.
The DID is the identity; the vault is the wallet; the call is the same.

## Signing scheme (pinned, not guessed)

- **x402 v2, scheme `exact`, network `eip155:8453` (Base), asset Base
  USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`** (verified against
  Circle's own docs; the DeepSearch file's address was right).
- **EIP-3009 `transferWithAuthorization(from, to, value, validAfter,
  validBefore, nonce)`**, EIP-712-signed. Domain: name `USD Coin`,
  version `2`, chainId 8453, verifyingContract = the USDC address.
  `validAfter = 0`, `validBefore = now + 300`, nonce = fresh 32 random
  bytes per payment. Amounts are atomic units as strings
  (`amount: "20000"` = $0.02) — the v2 field, matching DeepSearch Pro's
  receiving code and Chet's checker shape.
- **Crypto is pure stdlib** (`ethx402.py`: Keccak-256, secp256k1 ECDSA
  with RFC 6979 deterministic k and low-s, ecrecover, EIP-712). No new
  dependencies. The signatures are **byte-for-byte identical to
  eth-account 0.14.0** on the pinned vectors (`x402_vectors.json`,
  15/15 checks) — the scheme is proven, not assumed.
- **Facilitator wire shape** mirrors the real PayAI facilitator that
  DeepSearch Pro uses: `POST /verify` then `POST /settle` with
  `{x402Version: 2, paymentPayload, paymentRequirements}`.

## The secretd patch (two additions, same authorization layers)

- **`eip712_sign` operation:** the vault computes the EIP-712 digest
  and signs with the stored key (value = the 32-byte key as 0x-hex)
  and returns `{signature, address, receipt, uses_left}`. It goes
  through secretd's existing three layers — capd `secret.use`, owner/
  allowed_agents, budget — and the key never leaves the vault.
- **`address {name, agent_did}` method:** the EVM address of a stored
  key. Metadata, not the value — same authorization, no budget
  consumed, audit-logged. walletd uses it to learn a payer's address.

## What the proof proves (`prove_x402.py`, 38/38, twice)

Fresh temp stack (real supervisor, capd, idd, busd, memd, secretd,
walletd) + local mock facilitator + generated test keys. Direct pay
agent→agent ($2) and human→agent ($5), one call each, mock balances
exact; job PASS ($25 fund → $20 + $5 release, every cent accounted
for); job FAIL (release refused, no payment submitted, full $25
refund); tampered payments refused (wrong amount, wrong recipient,
expired window, replayed nonce — the facilitator rejects each, and
walletd refuses amount 0, a bad address, an unregistered DID, a
keyless payer, a string amount); release idempotency (a retry after a
status reset settles nothing new, same tx hashes); key safety (no test
key in any stack file, in walletd's env/cmdline, or in the DB; no
65-byte signature anywhere in the wallet chain, the wallet DB, or the
secretd audit; mock USDC conserved at $100); wallet chain clean,
entries == movements. **Regression: the full demo proof runs 26/26
against the candidate walletd in test-ledger mode** — the x402 work
does not break the demo. The same 38/38 passes from the patched tree
(the exact merged state).

## Honest limits — what is NOT proven

- **Mock facilitator, not the real PayAI facilitator.** The mock
  genuinely verifies (ecrecover == from, nonce unused, validity
  window, value == requirements amount exactly, mock balance covers
  it) and genuinely settles (nonce marked used, mock balances move,
  fake tx hash). What differs, exactly: no chain reads, no gas, no
  real USDC, balances are a local dict, tx hashes are random hex, and
  the mock trusts the requirements the payer sends (the real
  facilitator builds them from the resource server's 402). The payer
  depends only on the wire shape (`/verify`, `/settle`, response
  fields), which mirrors the real one — but a live PayAI settle has
  not been run.
- **Mainnet is DOCUMENTED, not run.** The wallet is $0, so the
  mainnet step is: fund the operator's USDC on Base, point
  `walletd.x402.facilitator_url` at the PayAI facilitator, store the
  keys, run `prove_x402.py`'s scenarios against the real facilitator
  with a $0.01 payment first. Nothing in this build touches mainnet,
  real USDC, real keys, or a paid API call.
- **Settlement and the local record are not one atomic write.**
  walletd settles first, then records; a crash between the two leaves
  the money moved and the local record missing. The settlement is the
  source of truth — the facilitator's settled list, keyed by nonce,
  recovers the tx hash. Release commits each payment's record before
  the next one runs, so a half-finished release cannot double-pay on
  retry (proven by the idempotency check).
- **DID assertion is socket-level, as in all of Axiom-0.** walletd
  presents DIDs to secretd; any local process could assert one. The
  chain makes misuse visible after the fact (every signing is logged
  with the actor DID + job + amounts); true isolation needs the
  Stage-1 sandboxing, not this build. Related: the vault passphrase
  reaches every service's environment (the supervisor passes its env
  to all children) — a known Axiom-0 property, not introduced here.
- **The escrow key is one key for the whole stack** (owned by the
  kernel DID), not one per job. Per-job escrow keys are a later
  refinement; the verdict gate is what protects the money now.

## Proposed repo diff (against HEAD, commit cf5135b; flat layout)

Modified (full unified diff in `x402-diff.patch`, applies cleanly,
patched files compile):

- `walletd.py` — x402 mode (`walletd.x402.facilitator_url`), `pay`,
  `register_key`, `register_escrow`, x402 branches in
  `fund`/`release`/`refund`, idempotent release/refund, chain
  receipts carry tx hash + nonce (never a signature). Test-ledger
  behaviour unchanged when x402 is off. A config with both
  `test_ledger` and a facilitator URL refuses to start.
- `secretd.py` — `eip712_sign` operation + `address` method (above).

New files (all at the repo root, next to `walletd.py` so its imports
resolve exactly as `chainlog`/`axclient` already do):

- `ethx402.py` — the payer crypto (stdlib only) + vector self-check.
- `walletd_x402.py` — `X402Payer` (build/validate/sign/verify/settle)
  + `VaultSigner` (the secretd wire adapter) + `FacilitatorClient`.
- `mock_facilitator.py` — the test facilitator (verify + settle, real
  checks, mock balances, 127.0.0.1 only).
- `prove_x402.py` — the 38-check proof (see above).
- `axiom-x402.yaml` — the proof stack config (secretd in, x402 on,
  test ledger off).
- `x402_vectors.json` — the pinned eth-account oracle vectors.
- `x402-DESIGN.md` — this note.

Live install (after merge, parent's call): add `secretd` + `walletd`
with `x402.facilitator_url` to the live config, set
`AXIOM_VAULT_PASSPHRASE` in the supervisor's environment (it must
persist across restarts), store the keys, register them, then run the
Axiom-3 demo live against the fixture — and a $0.01 real-facilitator
payment before any real job money moves.

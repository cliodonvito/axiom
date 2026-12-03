# Axiom-0 — first prototype of the Axiom AI-native OS (Stage 0 skeleton)

**Status:** skeleton — supervisor + idd + busd + memd + capd, running on the home server. Capability enforcement live since 2026-12-01 (51/51 enforcement checks pass); D1 demo passed 2026-11-29. **Axiom-1 (2026-12-02): hash-chained tamper-evident audit log — every audit entry chained to the one before it, so history cannot be silently rewritten (see below); enforcement suite now 55 checks (51 original + 4 chain checks).** **Axiom-2 (2026-12-02): secretd — a vault where an agent can use a key it can never read (see below); `prove_secretd.py` passes 11/11.**
**Design:** `~/workspace/clio-learning/ai-os-design.md` (the full design doc).
**Location on server:** `/home/cliodonvito/clio-work/axiom/`
**Local mirror:** `~/workspace/clio-learning/axiom/` (same files; server is the live copy).

## What it is

Axiom is an OS built for AI agents, not humans. Axiom-0 is the smallest
proof of the shape: a supervisor that runs three services, all speaking
newline-delimited JSON over Unix sockets (see `axclient.py` for the protocol).

| Component | What it does |
|---|---|
| `supervisor.py` | Starts the services, watches them, restarts any that crash (max 5 restarts / 60 s, then gives up loudly). One config file: `axiom.yaml`. |
| `idd.py` | Identity: Ed25519 keypairs + DIDs (`did:axiom:ed25519:<pubkey-hex>`). Generate, list, get, sign, verify. Private seeds in `data/identities/*.json` (mode 600). The Ed25519 math is pure-Python stdlib (`ed25519.py`, RFC 8032) and is verified against OpenSSL in both directions (see below). |
| `busd.py` | Signed pub/sub message bus (SQLite-backed) + task board. Every published message carries an Ed25519 signature over `"<topic>\n<message>"`, verified against idd before acceptance — a bad signature is rejected. Task board: post → claim → done, with the claimer the only one who can mark it done. |
| `memd.py` | Append-only memory log (SQLite) + snapshots. Append, search (substring over content/kind/tags), list, get, snapshot (full SQLite backup), list snapshots. Memory is never overwritten or deleted by this service. |
| `capd.py` | Capability registry (cap.*): grant / revoke / check / list / audit over SQLite. A grant names an agent DID, a syscall capability (e.g. `mem.append`), and a resource (`*` or exact). Delegation narrows only — a granter must hold the capability and the new grant cannot outlive or out-cover the granter's. Every grant, check, and revocation is audit-logged for the Guardian. Grants survive a full stack restart. Since Axiom-1 every audit row is also appended to the hash-chained log (`chainlog.py`, `cap.verify`) — either both records exist or neither does — and capd refuses to start on a broken chain. |
| `chainlog.py` | Hash-chained tamper-evident audit log (Axiom-1): append-only JSON Lines next to capd's SQLite DB (`data/audit.chainlog`). Each entry carries `seq`, `timestamp`, `actor`, `action`, `detail` (the full audit row, with the SQLite id as `detail.audit_id`), `prev_hash`, and `hash = sha256(canonical entry)`. Stdlib only. CLI: `append` / `verify` / `import` (backfill from a capd audit export). |
| `secretd.py` | Secrets vault (Axiom-2): agents use secrets they can never read — the kernel holds the key, decrypts inside the vault, performs the operation, and returns only the result plus a redacted receipt. There is no read method, by design. See below. |
| `axiom.py` | Stack control: `start` / `stop` / `status` / `restart`. |
| `ax.py` | Command-line client: `ax.py <service> <method> key=value ...`. `busd publish-signed` signs via idd first, then publishes. |

Out of scope for this skeleton (later stages, per the design): toold,
sched, guard, humand, sandboxes, training pipeline, distributed operation,
human UI, formal verification. **Capability enforcement is live since
2026-12-01:** busd and memd consult capd before acting and fail closed
when capd is unreachable; a call without a grant is denied and
audit-logged (51/51 enforcement checks pass).

## Layout (on the server)

```
axiom/
  axiom.yaml        # the one config file
  axiom.py          # start/stop/status/restart
  supervisor.py     # the daemon
  idd.py busd.py memd.py capd.py secretd.py  # the five services
  chainlog.py                 # hash-chained audit log (Axiom-1)
  prove_secretd.py agent_sim.py  # the vault's proof (11/11) + agent simulator
  ed25519.py axclient.py  # shared code (crypto + socket protocol)
  ax.py             # CLI client
  smoke_test.py     # acceptance test
  data/             # bus.db, memory.db, identities/, snapshots/,
                    # secretd/ (vault DB + secret audit chain)
  run/              # *.sock, *.pid
  logs/             # supervisor.log, <service>.log
```

## Use

```bash
cd /home/cliodonvito/clio-work/axiom
export AXIOM_VAULT_PASSPHRASE="$(cat /path/to/operator/passphrase)"
python3 axiom.py start     # daemonize supervisor, wait for all services
python3 axiom.py status    # supervisor + per-service state
python3 axiom.py stop      # graceful shutdown of the whole stack

python3 ax.py idd generate name=agent-a
python3 ax.py idd list
python3 ax.py busd publish-signed topic=general sender=agent-a message="hello"
python3 ax.py busd poll topic=general since=0
python3 ax.py busd task_post title="Dossier on Costco" posted_by=<did>
python3 ax.py memd append agent_did=<did> kind=note content="first memory" tags='["smoke"]'
python3 ax.py memd search query=first
python3 ax.py memd snapshot name=smoke-1
python3 smoke_test.py      # full acceptance test (see below)
python3 prove_secretd.py   # vault proof (11/11, generated test secrets only)
```

## Smoke test (acceptance criteria)

`smoke_test.py` checks, in order: all services answer ping → two identities
exist → **capd: grant/check allow the holder and deny the non-holder, the
denial is audit-logged, delegation cannot outlive the granter, revoke denies,
a short-lived grant expires, and a persistent grant is left in place** →
a signed bus message goes from A to B and verifies → a tampered
signature is rejected → task board post/claim/done → 3 memory entries
appended, searchable, snapshotted → killing memd gets it restarted by the
supervisor → full stack stop/start → all 3 memory entries AND the task board
state survive the restart, **and the capd grant survives too**. Exit 0 iff everything passes.

## Ed25519 verification (done before first use)

`ed25519.py` is pure Python (hashlib only — no third-party code). It was
verified against OpenSSL 3.5.5 in both directions before the services were
trusted with it:
- public key derived from an OpenSSL-generated seed matches OpenSSL's exactly;
- a signature made by OpenSSL verifies under this code;
- a signature made by this code verifies under OpenSSL (`openssl pkeyutl -verify`);
- tampered message / tampered signature are both rejected;
- 5 random keys × 3 messages round-trip cleanly.
Caveat: the implementation is NOT constant-time and NOT audited — fine for
the Stage 0 skeleton on a private server; a production Axiom would use a
vetted library (e.g. `cryptography`).

## Security notes

- Everything is local to the home server (Unix sockets, no TCP listeners).
  Nothing is exposed publicly; the server sits behind Tailscale.
- Private keys never leave `data/identities/`; services only ever return
  public keys, DIDs, and signatures.
- busd refuses unsigned or badly-signed messages. capd holds the
  capability registry (grant/revoke/check/audit, delegation narrows only),
  and busd and memd consult it before acting: a call without a grant is
  denied and audit-logged, and capd being down fails closed. The earlier
  gap — services not consulting the registry — is closed for capd-covered
  calls (enforcement live 2026-12-01, 55/55 checks pass — 51 original +
  4 chain checks, Axiom-1).
- secretd: the vault passphrase comes from the operator's environment
  (`AXIOM_VAULT_PASSPHRASE`) at stack start, never from the repo and
  never from an agent. Without it secretd refuses to start and the
  stack start fails (fail closed). The kernel holds the master key in
  memory while it runs — staging-grade crypto, see the limits below.

## Hash-chained audit log (Axiom-1)

The audit log is now tamper-evident. Every audit entry is chained to the
one before it: each line in `data/audit.chainlog` carries a `seq` number,
the entry itself, the `prev_hash` of the entry before it, and a SHA-256
`hash` over the whole entry. Change, delete, or reorder any entry and
verification fails at exactly that entry. The format is append-only JSON
Lines, one entry per line, next to capd's SQLite database — about 480
bytes per entry. The chain keeps its own `seq` so it stands alone, and
the SQLite audit-row id rides along as `detail.audit_id`, so every chain
entry stays linked to its database row.

- `cap.verify` (wire method, no params) returns the verdict:
  `{ok, entries, head, first_bad_seq, first_bad_line, reason}` — the
  Guardian and operators call this. `python3 chainlog.py verify --log
  data/audit.chainlog` does the same from the command line and prints
  the head hash.
- Every audit write is dual-written under the same lock: the SQLite row
  and the chain entry are committed together, or neither is (a failed
  chain append rolls the SQLite insert back). Appending onto a broken
  chain refuses rather than chaining onto a lie.
- On startup capd verifies the chain and **refuses to start** if it is
  broken, or if its entry count differs from the audit table's row
  count (a database restored without its chain is a divergence alarm).
  A missing chain file means pre-chain state — the chain starts with
  the first audit write.
- **Head-anchor rule:** deleting entries off the *end* of the chain
  leaves a still-valid prefix, so verification alone cannot catch tail
  truncation. Until the Guardian exists to hold the last-seen head
  hash, the operator anchors the head by hand: record the head hash
  `cap.verify` prints, and treat any restart where the chain's head is
  *behind* the anchored head as a truncation alarm.

What it does NOT prove, in plain words:
1. It does not prove the entries are true. A compromised writer can
   still append false entries going forward — the chain only proves
   nothing was changed *after* it was written.
2. It does not catch tail truncation on its own (see the head-anchor
   rule above).
3. It cannot retroactively prove the old log. Entries written before
   the chain existed were backfilled into it; that freezes the record
   as it stands, but it is not proof the past was clean.
4. It is not a signature. There is no key bound to an entry. Someone
   with write access to the file could rewrite the whole chain from
   genesis and it would verify — the chain catches sneaky edits, not
   a full rewrite. That is what the head anchor, the Guardian, and
   file permissions are for.

## secretd — the secrets vault (Axiom-2)

An agent that needs an API key ends up holding the key, and a held key
is a leaked key waiting for a prompt injection. secretd removes the
wall instead of patching it: **the agent never holds the secret at
all.** The kernel holds it, decrypts it inside the vault, performs the
operation on the agent's behalf, and returns only the result plus a
redacted receipt. There is no read method. There never will be: a read
method is the hole every other agent vault eventually grows, so this
one is built without it.

- **The two operations.** `hmac_sign` — the kernel HMAC-SHA256-signs
  a payload the agent supplies and returns the signature.
  `bearer_fetch` — the kernel performs an outbound HTTP request to
  an allowlisted host, attaching `Authorization: Bearer <secret>`
  inside the kernel, and returns status + body with any occurrence
  of the secret scrubbed to `[REDACTED]` (headers too; the agent may
  not set its own Authorization header). The fetch runs outside the
  vault lock; afterwards revocation/expiry are re-validated before
  the result is handed back, so a revoke mid-fetch voids the result.
- **Three authorization layers, all must pass.** (1) capd: the agent
  must hold capability `secret.use` on resource `<secret name>` —
  capd unreachable means denied (fail closed); without a cap socket
  the vault runs standalone and this layer is skipped. (2) The
  secret's own ACL: the agent must be the owner or in
  `allowed_agents`; the secret must not be revoked or expired.
  (3) Budget: each successful use decrements `uses_left`; an
  exhausted budget denies. Denied attempts never consume budget.
- **Auditing.** Every attempt — store, use (allowed and denied),
  read attempt, revoke — is appended to the secret audit chain
  (`data/secretd/secrets.chainlog`) via `chainlog.py`. The detail
  never carries the value, and neither does any error message,
  receipt, or log line. The receipt handed to the agent is the first
  12 hex chars of the audit entry's hash.
- **Encryption at rest (staging-grade, named honestly).** Vault
  passphrase from the operator's environment at boot; master key =
  scrypt(passphrase, vault_salt, n=2**14, r=8, p=1); per-secret keys
  are HMAC-SHA256(master, purpose || name || salt) with a fresh
  random salt per secret; encryption is an HMAC-SHA256 counter-mode
  stream cipher, Encrypt-then-MAC, verified with `compare_digest`
  before decrypting. Vault dir 0700, vault file 0600. Stdlib only.
- **Proof.** `prove_secretd.py` runs live with generated test
  secrets only: a real capd daemon, the real secretd daemon, a real
  agent subprocess with a clean environment, and a local echo server
  that deliberately returns the Authorization header it received —
  so the scrub is genuinely tested, not assumed. 11/11, exit 0
  (`agent_sim.py` is the simulated agent it drives). What it proved:
  direct reads denied and logged; legitimate signing and fetching
  work with the token scrubbed from the receipt; no secret bytes in
  the transcript, memory dump, agent environ, vault DB, either audit
  chain, or daemon stderr (8 places grepped, 0 hits); revocation
  works; the secret chain verifies clean and budgets decrement
  exactly once per success.

What it does NOT prove, in plain words:
1. The kernel itself holds the keys. A compromised kernel could
   still leak a secret — secretd moves the trust point from "every
   agent" to "the kernel alone", it does not remove it. What the
   chain buys is visibility after the fact: every use is chained, so
   a compromised kernel cannot use a secret *silently*.
2. Staging-grade cryptography. Sound construction, but no HSM, no
   key rotation, no sealed storage. A stored secret can be revoked
   but not rotated in place (store a new version under a new name,
   revoke the old one). Production needs a KMS or HSM.
3. The vault bounds which secret and how often — not what the agent
   asks it to do. An agent holding `secret.use` on a signing key can
   ask the kernel to sign any payload, and on a bearer token can ask
   it to fetch any allowlisted URL. Misuse of the *capability* is a
   policy question (budgets, expiry, ACLs, Guardian behavior rules),
   not a vault question. The vault guarantees the secret never
   leaks; it does not guarantee the agent's intentions.
4. The response scrub is best-effort against a chatty server. It
   redacts the literal secret bytes from headers and body. A server
   that encodes the token (base64, split across fields) or
   exfiltrates it through timing would not be caught by a byte
   scrub — the real defense is the host allowlist plus the audit
   chain recording every fetch.
5. No sandboxing yet. The agent in the proof is a plain subprocess;
   the vault's guarantee is about what the agent is *given*, not
   about what a hostile agent process could do on the machine.
   Sandboxing (Bubblewrap/Firecracker) is the Stage 1 piece that
   closes that side.

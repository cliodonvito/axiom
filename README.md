# Axiom-0 — first prototype of the Axiom AI-native OS (Stage 0 skeleton)

**Status:** skeleton — supervisor + idd + busd + memd + capd, running on the home server. Capability enforcement live since 2026-12-01 (51/51 enforcement checks pass); D1 demo passed 2026-11-29.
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
| `capd.py` | Capability registry (cap.*): grant / revoke / check / list / audit over SQLite. A grant names an agent DID, a syscall capability (e.g. `mem.append`), and a resource (`*` or exact). Delegation narrows only — a granter must hold the capability and the new grant cannot outlive or out-cover the granter's. Every grant, check, and revocation is audit-logged for the Guardian. Grants survive a full stack restart. |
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
  idd.py busd.py memd.py capd.py   # the four services
  ed25519.py axclient.py  # shared code (crypto + socket protocol)
  ax.py             # CLI client
  smoke_test.py     # acceptance test
  data/             # bus.db, memory.db, identities/, snapshots/
  run/              # *.sock, *.pid
  logs/             # supervisor.log, <service>.log
```

## Use

```bash
cd /home/cliodonvito/clio-work/axiom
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
  calls (enforcement live 2026-12-01, 51/51 checks pass).

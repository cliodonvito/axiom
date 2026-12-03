#!/usr/bin/env python3
"""capd.py — Axiom-0 capability registry (cap.*).

The source of truth for who may do what, per the Axiom design (ai-os-design.md
§2.2 cap.* and §3): a capability is an unforgeable token naming a resource and
the operations allowed on it. No ambient authority — an agent can do nothing
except what it has been explicitly granted.

A grant names one agent (by DID), one capability (a syscall name such as
``mem.append`` or ``bus.publish``), and a resource (``*`` for any resource, or
an exact resource such as a bus topic or a memory kind). Grants may expire and
may be revoked. Delegation can only narrow, never widen: an agent granting to
another must itself hold the capability, and the new grant's expiry must be no
later than the granter's, and its resource no broader than the granter's.
The kernel (``granted_by="kernel"``) is the root granter and is exempt from
the narrowing check — it is the one trusted component, per the design.

Wire methods (JSON over the Unix socket, see axclient.py):
  grant {agent_did, capability, resource="*", expires_at?, granted_by, note?}
      -> {grant_id, agent_did, capability, resource, expires_at, granted_by}
  revoke {grant_id?, agent_did?, capability?, revoked_by}
      -> {revoked: <n>}  (grant_id revokes one; agent_did+capability revokes all matching)
  check {agent_did, capability, resource?}
      -> {allowed: bool, reason: str, grant_id?}  (denial is an answer, not an error)
  list {agent_did?} -> [{grant...}]  (each with status: active|expired|revoked)
  audit {limit=50, agent_did?} -> [{audit entry...}] (newest first)
  verify {} -> {ok, entries, head, first_bad_seq, first_bad_line, reason}
      (verdict on the hash-chained audit log, see chainlog.py)
  ping {} -> {alive, service, version}

Every grant, check, and revocation is written to the audit log, which is
what the Guardian reads. secretd.py consults this registry before any
vault operation: capability ``secret.use``, resource = the secret name
(see secretd.py). A use without that grant is denied and audit-logged
like any other denial. The grant store survives a full stack restart
(SQLite file, same pattern as memd). Since Axiom-1 the audit log is
dual-written: every audit row is also appended to the hash-chained log
``data/audit.chainlog`` (chainlog.py) under the same lock, atomically —
either both records exist or neither does. On startup capd verifies the
chain and refuses to start if it is broken or if its entry count differs
from the audit table (fail closed).

Honest scope note: capd is the registry — it answers cap.check. The other
Axiom-0 services (busd, memd, idd) do NOT yet consult it before acting, so
capability enforcement is not yet wired in. That wiring is the next step
after this service lands; until then the registry is the precondition, not
the enforcement itself.
"""

import argparse
import datetime
import json
import os
import re
import sqlite3
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import Service  # noqa: E402
import chainlog  # noqa: E402

_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
_DID_RE = re.compile(r"^did:axiom:ed25519:[0-9a-f]{64}$")
KERNEL = "kernel"


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _now_iso():
    return _now().isoformat()


def _parse_ts(value):
    """Parse an ISO-8601 timestamp; naive values are read as UTC."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expires_at must be an ISO-8601 string")
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("expires_at is not a valid ISO-8601 timestamp: %r" % value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _valid_did(did):
    return isinstance(did, str) and bool(_DID_RE.match(did))


def _valid_cap(cap):
    return isinstance(cap, str) and bool(_CAP_RE.match(cap))


class CapService(Service):
    name = "capd"

    def __init__(self, sock_path, data_dir):
        super().__init__(sock_path)
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "caps.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS grants ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, agent_did TEXT NOT NULL, "
            "capability TEXT NOT NULL, resource TEXT NOT NULL DEFAULT '*', "
            "expires_at TEXT, granted_by TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', "
            "granted_at TEXT NOT NULL, revoked_at TEXT, revoked_by TEXT)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS audit ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
            "kind TEXT NOT NULL, agent_did TEXT NOT NULL, capability TEXT NOT NULL, "
            "resource TEXT NOT NULL DEFAULT '*', allowed INTEGER, "
            "reason TEXT NOT NULL, granted_by TEXT)"
        )
        self._db.commit()
        # Hash-chained audit log (Axiom-1, chainlog.py). Fail closed on
        # startup: if a chain exists, it must verify clean and its entry
        # count must match the audit table — a broken chain, or a database
        # restored without its chain, refuses to start. A missing or
        # empty chain file means pre-chain state; entries are appended
        # from the first audit write on (the backfill step creates the
        # chain before a restart with old rows — see chainlog-DESIGN.md).
        self.chain_path = os.path.join(data_dir, "audit.chainlog")
        if (os.path.exists(self.chain_path)
                and os.path.getsize(self.chain_path) > 0):
            verdict = chainlog.verify_log(self.chain_path)
            if not verdict["ok"]:
                raise RuntimeError(
                    "refusing to start: audit chain is broken at seq %s: %s"
                    % (verdict["first_bad_seq"], verdict["reason"]))
            row_count = self._db.execute(
                "SELECT COUNT(*) FROM audit").fetchone()[0]
            if verdict["entries"] != row_count:
                raise RuntimeError(
                    "refusing to start: audit chain has %d entries but the "
                    "audit table has %d rows (database and chain disagree)"
                    % (verdict["entries"], row_count))

    # -- helpers -------------------------------------------------------
    def _audit(self, kind, agent_did, capability, resource, allowed, reason,
               granted_by=None):
        # Runs inside self._lock in _grant/_revoke/_check. Dual-write:
        # the SQLite row and the matching chain entry are written under
        # the same lock, and the SQLite transaction commits only after
        # the chain append succeeds. If the chain append raises, the
        # SQLite insert is rolled back and the error re-raised — either
        # both records exist or neither does.
        ts = _now_iso()
        cur = self._db.execute(
            "INSERT INTO audit (ts, kind, agent_did, capability, resource, "
            "allowed, reason, granted_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, kind, agent_did, capability, resource,
             None if allowed is None else (1 if allowed else 0),
             reason, granted_by),
        )
        row = {
            "id": cur.lastrowid, "ts": ts, "kind": kind,
            "agent_did": agent_did, "capability": capability,
            "resource": resource,
            "allowed": allowed, "reason": reason, "granted_by": granted_by,
        }
        try:
            fields = chainlog.audit_row_to_entry_fields(row)
            chainlog.append_entry(self.chain_path, fields["actor"],
                                  fields["action"], fields["detail"],
                                  timestamp=fields["timestamp"])
        except Exception:
            self._db.rollback()
            raise
        self._db.commit()

    def _grant_row(self, row):
        return {
            "grant_id": row[0],
            "agent_did": row[1],
            "capability": row[2],
            "resource": row[3],
            "expires_at": row[4],
            "granted_by": row[5],
            "note": row[6],
            "granted_at": row[7],
            "revoked_at": row[8],
            "revoked_by": row[9],
        }

    def _status(self, grant, now):
        if grant["revoked_at"]:
            return "revoked"
        if grant["expires_at"]:
            if _parse_ts(grant["expires_at"]) <= now:
                return "expired"
        return "active"

    def _holds(self, agent_did, capability, resource, now):
        """Best active grant the agent holds for this capability/resource.

        Returns the grant row dict, or None. Resource match: a grant for '*'
        covers any resource; otherwise the resource must match exactly.
        """
        cur = self._db.execute(
            "SELECT * FROM grants WHERE agent_did = ? AND capability = ? "
            "AND revoked_at IS NULL ORDER BY id",
            (agent_did, capability),
        )
        for row in cur.fetchall():
            grant = self._grant_row(row)
            if grant["resource"] != "*" and grant["resource"] != resource:
                continue
            if grant["expires_at"] and _parse_ts(grant["expires_at"]) <= now:
                continue
            return grant
        return None

    def _require(self, params, field):
        value = params.get(field)
        if not value or not isinstance(value, str):
            raise ValueError("%s is required" % field)
        return value

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "grant":
            return self._grant(params)
        if method == "revoke":
            return self._revoke(params)
        if method == "check":
            return self._check(params)
        if method == "list":
            return self._list(params)
        if method == "audit":
            return self._audit_list(params)
        if method == "verify":
            return self._verify(params)
        return super().handle(method, params)

    def _grant(self, params):
        agent_did = self._require(params, "agent_did")
        capability = self._require(params, "capability")
        granted_by = self._require(params, "granted_by")
        resource = params.get("resource") or "*"
        note = params.get("note") or ""
        expires_at = params.get("expires_at")
        if not _valid_did(agent_did):
            raise ValueError("agent_did must be a did:axiom:ed25519: DID")
        if not _valid_cap(capability):
            raise ValueError(
                "capability must look like 'mem.append' (lowercase dotted name)")
        if not isinstance(resource, str) or not resource:
            raise ValueError("resource must be a non-empty string")
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        exp = _parse_ts(expires_at) if expires_at else None
        if exp is not None and exp <= _now():
            raise ValueError("expires_at is already in the past")
        if granted_by != KERNEL and not _valid_did(granted_by):
            raise ValueError("granted_by must be 'kernel' or a did:axiom:ed25519: DID")

        with self._lock:
            now = _now()
            # Delegation narrows, never widens (design §2.2 cap.*).
            if granted_by != KERNEL:
                held = self._holds(granted_by, capability, resource, now)
                if held is None:
                    raise ValueError(
                        "granter %s does not hold %s on %s — delegation denied"
                        % (granted_by, capability, resource))
                if held["expires_at"] and exp is not None:
                    if exp > _parse_ts(held["expires_at"]):
                        raise ValueError(
                            "delegated grant cannot outlive the granter's grant "
                            "(granter expires %s)" % held["expires_at"])
                if held["expires_at"] and exp is None:
                    raise ValueError(
                        "delegated grant cannot outlive the granter's grant "
                        "(granter expires %s)" % held["expires_at"])
                if held["resource"] != "*" and held["resource"] != resource:
                    raise ValueError(
                        "delegated grant cannot cover a broader resource than "
                        "the granter holds (%s)" % held["resource"])
            cur = self._db.execute(
                "INSERT INTO grants (agent_did, capability, resource, expires_at, "
                "granted_by, note, granted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (agent_did, capability, resource,
                 exp.isoformat() if exp else None, granted_by, note, _now_iso()),
            )
            grant_id = cur.lastrowid
            self._audit("grant", agent_did, capability, resource, True,
                        "granted by %s" % granted_by, granted_by)
            self._db.commit()
        return {
            "grant_id": grant_id,
            "agent_did": agent_did,
            "capability": capability,
            "resource": resource,
            "expires_at": exp.isoformat() if exp else None,
            "granted_by": granted_by,
        }

    def _revoke(self, params):
        revoked_by = self._require(params, "revoked_by")
        grant_id = params.get("grant_id")
        agent_did = params.get("agent_did")
        capability = params.get("capability")
        if grant_id is None and not (agent_did and capability):
            raise ValueError("revoke needs grant_id, or agent_did + capability")
        with self._lock:
            if grant_id is not None:
                cur = self._db.execute(
                    "SELECT * FROM grants WHERE id = ? AND revoked_at IS NULL",
                    (int(grant_id),))
                rows = cur.fetchall()
                if not rows:
                    raise ValueError("no active grant with id %r" % (grant_id,))
            else:
                cur = self._db.execute(
                    "SELECT * FROM grants WHERE agent_did = ? AND capability = ? "
                    "AND revoked_at IS NULL", (agent_did, capability))
                rows = cur.fetchall()
                if not rows:
                    raise ValueError("no active grant for %s %s"
                                     % (agent_did, capability))
            now_iso = _now_iso()
            for row in rows:
                grant = self._grant_row(row)
                self._db.execute(
                    "UPDATE grants SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                    (now_iso, revoked_by, grant["grant_id"]))
                self._audit("revoke", grant["agent_did"], grant["capability"],
                            grant["resource"], None,
                            "revoked by %s" % revoked_by, revoked_by)
            self._db.commit()
        return {"revoked": len(rows)}

    def _check(self, params):
        agent_did = self._require(params, "agent_did")
        capability = self._require(params, "capability")
        resource = params.get("resource") or "*"
        if not _valid_did(agent_did):
            raise ValueError("agent_did must be a did:axiom:ed25519: DID")
        if not _valid_cap(capability):
            raise ValueError(
                "capability must look like 'mem.append' (lowercase dotted name)")
        with self._lock:
            now = _now()
            grant = self._holds(agent_did, capability, resource, now)
            if grant is not None:
                self._audit("check", agent_did, capability, resource, True,
                            "held via grant %d" % grant["grant_id"])
                self._db.commit()
                return {"allowed": True, "reason": "held via grant %d"
                        % grant["grant_id"], "grant_id": grant["grant_id"]}
            # Distinguish expired/revoked from never-held, for the audit trail.
            cur = self._db.execute(
                "SELECT * FROM grants WHERE agent_did = ? AND capability = ? "
                "ORDER BY id DESC LIMIT 1", (agent_did, capability))
            row = cur.fetchone()
            if row is not None:
                prior = self._grant_row(row)
                if prior["revoked_at"]:
                    reason = "grant %d was revoked" % prior["grant_id"]
                elif prior["expires_at"] and _parse_ts(prior["expires_at"]) <= now:
                    reason = "grant %d expired %s" % (prior["grant_id"],
                                                       prior["expires_at"])
                elif prior["resource"] != "*" and prior["resource"] != resource:
                    reason = ("grant %d covers resource %r, not %r"
                              % (prior["grant_id"], prior["resource"], resource))
                else:
                    reason = "no active grant"
            else:
                reason = "no grant held for %s" % capability
            self._audit("check", agent_did, capability, resource, False, reason)
            self._db.commit()
        return {"allowed": False, "reason": reason}

    def _list(self, params):
        agent_did = params.get("agent_did")
        with self._lock:
            now = _now()
            if agent_did:
                cur = self._db.execute(
                    "SELECT * FROM grants WHERE agent_did = ? ORDER BY id",
                    (agent_did,))
            else:
                cur = self._db.execute("SELECT * FROM grants ORDER BY id")
            out = []
            for row in cur.fetchall():
                grant = self._grant_row(row)
                grant["status"] = self._status(grant, now)
                out.append(grant)
        return out

    def _verify(self, params):
        """Verdict on the hash-chained audit log, for the Guardian and
        for operators: {ok, entries, head, first_bad_seq, first_bad_line,
        reason}. A missing chain (fresh install, no audits yet) reports
        ok False with the reason — there is no chain to verify."""
        return chainlog.verify_log(self.chain_path)

    def _audit_list(self, params):
        limit = int(params.get("limit") or 50)
        limit = max(1, min(limit, 500))
        agent_did = params.get("agent_did")
        with self._lock:
            if agent_did:
                cur = self._db.execute(
                    "SELECT id, ts, kind, agent_did, capability, resource, "
                    "allowed, reason, granted_by FROM audit WHERE agent_did = ? "
                    "ORDER BY id DESC LIMIT ?", (agent_did, limit))
            else:
                cur = self._db.execute(
                    "SELECT id, ts, kind, agent_did, capability, resource, "
                    "allowed, reason, granted_by FROM audit "
                    "ORDER BY id DESC LIMIT ?", (limit,))
            return [
                {
                    "id": r[0], "ts": r[1], "kind": r[2], "agent_did": r[3],
                    "capability": r[4], "resource": r[5],
                    "allowed": None if r[6] is None else bool(r[6]),
                    "reason": r[7], "granted_by": r[8],
                }
                for r in cur.fetchall()
            ]


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 capability registry")
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--socket", default=None)
    args = ap.parse_args()

    import yaml

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(base, "data")
    sock = args.socket or os.path.join(base, cfg["services"]["capd"]["socket"])
    CapService(sock, data_dir).serve_forever()


if __name__ == "__main__":
    main()

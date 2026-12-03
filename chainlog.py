#!/usr/bin/env python3
"""chainlog.py — Axiom hash-chained tamper-evident audit log.

The first security addition after Axiom-0. One idea, stated plainly:

  Every audit entry is chained to the one before it. Change, delete, or
  reorder any entry and verification fails at exactly that entry.

An entry is one JSON object on one line (JSON Lines, append-only):

  {
    "seq": 1,                       # 1-based, strictly increasing
    "timestamp": "2026-12-02T13:28:06.333512+00:00",   # ISO-8601 UTC
    "actor": "did:axiom:ed25519:...",# who acted (capd: the agent DID)
    "action": "check:mem.append",   # what happened (capd: kind:capability)
    "detail": {...},                # the full record (capd: the audit row)
    "prev_hash": "0000...0000",     # hash of the previous entry (genesis: 64 zeros)
    "hash": "ab12..."               # sha256 over the canonical entry + prev_hash
  }

Hash rule (the whole design in one line):
  hash = sha256(canonical_json(entry_without_hash)).hexdigest()
where canonical_json is json.dumps(..., sort_keys=True,
separators=(",", ":"), ensure_ascii=False). Because prev_hash is inside
the hashed payload, each hash transitively covers the entire chain
before it. There is no key, no signature, no new dependency — only
hashlib.sha256 from the standard library.

What this proves: that the log, as it stands, has not been altered
since it was written. What it does NOT prove: that the entries are
true (a compromised writer can still append false entries going
forward), or that the tail was not truncated (a chain with its last
entries deleted is still a valid prefix — see verify_log's head
anchor note and chainlog-DESIGN.md). Both limits are stated honestly
there; this module does not pretend otherwise.

Caller contract: the caller serializes appends. capd already holds
self._lock around every audit write, so the chain append rides inside
that same lock. This module does no locking of its own.

Usage:
  python3 chainlog.py append --log audit.chainlog --actor DID \\
      --action check:mem.append --detail '{"allowed": false, ...}'
  python3 chainlog.py verify --log audit.chainlog
  python3 chainlog.py import --src live-audit-export.jsonl --dst audit.chainlog
"""

import argparse
import datetime
import hashlib
import json
import os
import sys

GENESIS_PREV = "0" * 64

# Fields that make up an entry. "hash" is computed, never supplied.
ENTRY_FIELDS = ("seq", "timestamp", "actor", "action", "detail", "prev_hash")


def _canonical(entry_without_hash):
    """Canonical bytes of an entry (without its hash field).

    sort_keys + tight separators make the encoding deterministic:
    the same entry always hashes the same way, on any machine.
    """
    return json.dumps(
        entry_without_hash, sort_keys=True,
        separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def compute_hash(entry_without_hash):
    """sha256 hex of the canonical entry. prev_hash is inside the
    payload, so this hash covers the whole chain before it."""
    return hashlib.sha256(_canonical(entry_without_hash)).hexdigest()


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _read_entries(path):
    """Yield (line_no, entry_dict) for each non-blank line.

    Raises ValueError on the first unparseable line, naming it.
    """
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(
                    "line %d is not valid JSON: %s" % (line_no, e))
            if not isinstance(entry, dict):
                raise ValueError("line %d is not a JSON object" % line_no)
            yield line_no, entry


def verify_log(path):
    """Replay the chain from genesis. Return a verdict dict.

    Clean: {"ok": True, "entries": N, "head": <last hash>,
            "first_bad_seq": None, "first_bad_line": None, "reason": None}
    Broken: {"ok": False, "entries": <checked before the break>,
             "head": <last good hash or None>,
             "first_bad_seq": <seq where it breaks>,
             "first_bad_line": <file line where it breaks>,
             "reason": "<why, in plain words>"}

    Checks, in order, per entry: required fields present; seq is the
    expected next integer (a gap means an entry was deleted, or two
    entries were swapped); prev_hash equals the previous entry's hash
    (same causes, seen from the other side); recomputed hash equals
    the stored hash (the entry's content was changed).
    """
    if not os.path.exists(path):
        return {"ok": False, "entries": 0, "head": None,
                "first_bad_seq": None, "first_bad_line": None,
                "reason": "log file does not exist: %s" % path}
    try:
        entries = list(_read_entries(path))
    except ValueError as e:
        return {"ok": False, "entries": 0, "head": None,
                "first_bad_seq": None, "first_bad_line": None,
                "reason": str(e)}
    if not entries:
        return {"ok": False, "entries": 0, "head": None,
                "first_bad_seq": None, "first_bad_line": None,
                "reason": "empty log — no genesis entry"}
    prev_hash = GENESIS_PREV
    expected_seq = 1
    for line_no, entry in entries:
        seq = entry.get("seq")
        for field in ENTRY_FIELDS + ("hash",):
            if field not in entry:
                return {"ok": False, "entries": expected_seq - 1,
                        "head": prev_hash if expected_seq > 1 else None,
                        "first_bad_seq": expected_seq,
                        "first_bad_line": line_no,
                        "reason": "entry at position %d is missing field %r"
                                  % (expected_seq, field)}
        if not isinstance(seq, int) or seq != expected_seq:
            return {"ok": False, "entries": expected_seq - 1,
                    "head": prev_hash if expected_seq > 1 else None,
                    "first_bad_seq": expected_seq,
                    "first_bad_line": line_no,
                    "reason": "seq gap at position %d: expected seq %d, "
                              "found %r (an entry was deleted, or two "
                              "entries were swapped)"
                              % (expected_seq, expected_seq, seq)}
        if entry["prev_hash"] != prev_hash:
            return {"ok": False, "entries": expected_seq - 1,
                    "head": prev_hash if expected_seq > 1 else None,
                    "first_bad_seq": seq, "first_bad_line": line_no,
                    "reason": "prev_hash mismatch at seq %d: entry points "
                              "at %s, previous entry hashes to %s "
                              "(an entry was deleted or reordered)"
                              % (seq, entry["prev_hash"][:12],
                                 prev_hash[:12])}
        stored = entry["hash"]
        recomputed = compute_hash(
            {k: entry[k] for k in ENTRY_FIELDS})
        if stored != recomputed:
            return {"ok": False, "entries": expected_seq - 1,
                    "head": prev_hash if expected_seq > 1 else None,
                    "first_bad_seq": seq, "first_bad_line": line_no,
                    "reason": "hash mismatch at seq %d: stored hash %s, "
                              "recomputed %s (this entry's content was "
                              "changed after it was written)"
                              % (seq, stored[:12], recomputed[:12])}
        prev_hash = stored
        expected_seq += 1
    return {"ok": True, "entries": len(entries), "head": prev_hash,
            "first_bad_seq": None, "first_bad_line": None, "reason": None}


def append_entry(path, actor, action, detail, timestamp=None):
    """Append one entry to the chain. Returns the entry dict.

    Reads the current head (verifying the chain as it goes — an
    append to a broken chain refuses, rather than chaining onto a
    lie). The write is a single line + flush + fsync.
    """
    if os.path.exists(path) and os.path.getsize(path) > 0:
        verdict = verify_log(path)
        if not verdict["ok"]:
            raise ValueError(
                "refusing to append to a broken chain (%s): %s"
                % (path, verdict["reason"]))
        seq = verdict["entries"] + 1
        prev_hash = verdict["head"]
    else:
        seq = 1
        prev_hash = GENESIS_PREV
    entry = {
        "seq": seq,
        "timestamp": timestamp or _now_iso(),
        "actor": actor,
        "action": action,
        "detail": detail,
        "prev_hash": prev_hash,
    }
    entry["hash"] = compute_hash(entry)
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False) + "\n"
    with open(path, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
    return entry


def audit_row_to_entry_fields(row):
    """Map one capd audit row (SQLite audit table) to chain fields.

    The chain keeps its own seq (position in the chain, not the
    SQLite id) so the chain is self-contained; the SQLite id is
    carried in detail["audit_id"] so every chain entry stays linked
    to its database row. The audit row's own timestamp is carried
    verbatim — the chain does not re-timestamp history.
    """
    return {
        "timestamp": row["ts"],
        "actor": row["agent_did"],
        "action": "%s:%s" % (row["kind"], row["capability"]),
        "detail": {
            "audit_id": row["id"],
            "kind": row["kind"],
            "capability": row["capability"],
            "resource": row["resource"],
            "allowed": row["allowed"],
            "reason": row["reason"],
            "granted_by": row["granted_by"],
        },
    }


def import_audit_jsonl(src_path, dst_path):
    """Build a chain from exported capd audit rows (one JSON object
    per line, in id order — see live-audit-export.jsonl).

    The destination must not already exist: import is a one-time
    backfill, and rebuilding over an existing chain would fork it.
    Returns (entries_written, head_hash).
    """
    if os.path.exists(dst_path):
        raise ValueError(
            "destination already exists (refusing to fork a chain): %s"
            % dst_path)
    count = 0
    head = GENESIS_PREV
    with open(src_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            fields = audit_row_to_entry_fields(row)
            entry = append_entry(dst_path, fields["actor"], fields["action"],
                                 fields["detail"],
                                 timestamp=fields["timestamp"])
            head = entry["hash"]
            count += 1
    return count, head


def main(argv=None):
    ap = argparse.ArgumentParser(description="Axiom hash-chained audit log")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("append", help="append one entry")
    p.add_argument("--log", required=True)
    p.add_argument("--actor", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--detail", default="{}",
                   help="JSON object carried in the entry")
    p.add_argument("--timestamp", default=None)

    p = sub.add_parser("verify", help="verify a chain")
    p.add_argument("--log", required=True)

    p = sub.add_parser("import", help="backfill a chain from capd audit rows")
    p.add_argument("--src", required=True, help="audit JSONL export, id order")
    p.add_argument("--dst", required=True, help="chain file to create")

    args = ap.parse_args(argv)
    if args.cmd == "append":
        try:
            detail = json.loads(args.detail)
        except json.JSONDecodeError as e:
            print("bad --detail JSON: %s" % e, file=sys.stderr)
            return 2
        if not isinstance(detail, dict):
            print("--detail must be a JSON object", file=sys.stderr)
            return 2
        try:
            entry = append_entry(args.log, args.actor, args.action,
                                 detail, timestamp=args.timestamp)
        except ValueError as e:
            print("append refused: %s" % e, file=sys.stderr)
            return 1
        print("appended seq %d hash %s" % (entry["seq"], entry["hash"][:16]))
        return 0
    if args.cmd == "verify":
        verdict = verify_log(args.log)
        if verdict["ok"]:
            print("VERIFY CLEAN: %d entries, head %s"
                  % (verdict["entries"], verdict["head"]))
            return 0
        print("VERIFY FAILED at seq %s (line %s): %s"
              % (verdict["first_bad_seq"], verdict["first_bad_line"],
                 verdict["reason"]))
        return 1
    if args.cmd == "import":
        try:
            count, head = import_audit_jsonl(args.src, args.dst)
        except ValueError as e:
            print("import refused: %s" % e, file=sys.stderr)
            return 1
        print("imported %d entries, head %s" % (count, head))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())

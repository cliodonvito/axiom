"""memd.py — Axiom-0 memory service (mem.*).

Append-only memory log in SQLite, plus snapshots. Memory is the OS's job:
entries are never overwritten or deleted by this service, and the store
survives a full stack restart (verified in the smoke test).

Wire methods (JSON over the Unix socket, see axclient.py):
  append {agent_did, kind, content, tags?} -> {id}
  search {query, agent_did, limit=20}      -> [{entry...}] (newest first)
  list {agent_did, limit=20}               -> [{entry...}] (newest first)
  get {id, agent_did?}                     -> {entry}
  snapshot {name, agent_did}               -> {name, entry_count, path}
  list_snapshots {agent_did}               -> [{name, created_at, entry_count, path}]
  ping {}                                  -> {alive, service, version}

A snapshot is a full SQLite backup of the live store at that moment, recorded
in the snapshots table. Snapshots are never overwritten: names must be unique.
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

from axclient import Service, call  # noqa: E402

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_CONTENT = 1 << 20  # 1 MB per entry


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class MemService(Service):
    name = "memd"

    def __init__(self, sock_path, data_dir, capd_sock):
        super().__init__(sock_path)
        self.data_dir = data_dir
        self.capd_sock = capd_sock
        self.snap_dir = os.path.join(data_dir, "snapshots")
        os.makedirs(self.snap_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "memory.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS entries ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
            "agent_did TEXT NOT NULL, kind TEXT NOT NULL, "
            "content TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '[]')"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS snapshots ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, "
            "created_at TEXT NOT NULL, entry_count INTEGER NOT NULL, path TEXT NOT NULL)"
        )
        self._db.commit()

    # -- helpers -------------------------------------------------------
    @staticmethod
    def _entry_row(row):
        return {
            "id": row[0],
            "ts": row[1],
            "agent_did": row[2],
            "kind": row[3],
            "content": row[4],
            "tags": json.loads(row[5]),
        }

    def _require_cap(self, agent_did, capability, resource):
        if not agent_did:
            raise ValueError("agent_did is required")
        if not self.capd_sock or not os.path.exists(self.capd_sock):
            return {"allowed": False, "reason": "capd unreachable", "grant_id": None}
        try:
            resp = call(
                self.capd_sock,
                "check",
                {"agent_did": agent_did, "capability": capability, "resource": resource},
                timeout=10.0,
            )
            if not isinstance(resp, dict) or not resp.get("allowed"):
                reason = resp.get("reason", "capability check denied") if isinstance(resp, dict) else "denied"
                return {"allowed": False, "reason": reason, "grant_id": None}
            return resp
        except Exception as e:
            return {"allowed": False, "reason": f"capd check failed: {e}", "grant_id": None}

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "append":
            return self._append(params)
        if method == "search":
            return self._search(params)
        if method == "list":
            return self._list(params)
        if method == "get":
            return self._get(params)
        if method == "snapshot":
            return self._snapshot(params)
        if method == "list_snapshots":
            return self._list_snapshots(params)
        return super().handle(method, params)

    def _append(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        kind = params.get("kind") or "note"
        content = params.get("content")
        tags = params.get("tags") or []
        if not isinstance(content, str) or not content or len(content) > MAX_CONTENT:
            raise ValueError("content must be a non-empty string (max 1 MB)")
        if isinstance(tags, str):
            tags = [tags]
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise ValueError("tags must be a list of strings")

        cap = self._require_cap(agent_did, "mem.append", kind)
        if not cap.get("allowed"):
            return cap

        with self._lock:
            cur = self._db.execute(
                "INSERT INTO entries (ts, agent_did, kind, content, tags) "
                "VALUES (?, ?, ?, ?, ?)",
                (_now(), agent_did, kind, content, json.dumps(tags)),
            )
            self._db.commit()
            return {"id": cur.lastrowid}

    def _search(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        query = params.get("query")
        limit = min(int(params.get("limit") or 20), 200)
        if not query or not isinstance(query, str):
            raise ValueError("query is required")

        cap = self._require_cap(agent_did, "mem.read", "*")
        if not cap.get("allowed"):
            return cap

        like = "%" + query.replace("%", "\\%").replace("_", "\\_") + "%"
        with self._lock:
            cur = self._db.execute(
                "SELECT * FROM entries WHERE content LIKE ? ESCAPE '\\' "
                "OR kind LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\' "
                "ORDER BY id DESC LIMIT ?",
                (like, like, like, limit),
            )
            return [self._entry_row(r) for r in cur.fetchall()]

    def _list(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        limit = min(int(params.get("limit") or 20), 200)

        cap = self._require_cap(agent_did, "mem.read", "*")
        if not cap.get("allowed"):
            return cap

        with self._lock:
            cur = self._db.execute(
                "SELECT * FROM entries WHERE agent_did = ? ORDER BY id DESC LIMIT ?",
                (agent_did, limit),
            )
            return [self._entry_row(r) for r in cur.fetchall()]

    def _get(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        if "id" not in params:
            raise ValueError("id is required")

        with self._lock:
            cur = self._db.execute(
                "SELECT * FROM entries WHERE id = ?", (int(params["id"]),)
            )
            row = cur.fetchone()
        if not row:
            raise ValueError("no such entry: %r" % (params.get("id"),))

        cap = self._require_cap(agent_did, "mem.read", row[3])
        if not cap.get("allowed"):
            return cap

        return self._entry_row(row)

    def _snapshot(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        name = params.get("name")
        if not name or not _NAME_RE.match(name):
            raise ValueError(
                "bad snapshot name %r (lowercase letters, digits, _-, max 64)" % name
            )

        cap = self._require_cap(agent_did, "mem.snapshot", "*")
        if not cap.get("allowed"):
            return cap

        path = os.path.join(self.snap_dir, name + ".db")
        if os.path.exists(path):
            raise ValueError("snapshot already exists: %r" % name)
        with self._lock:
            cur = self._db.execute("SELECT COUNT(*) FROM entries")
            count = cur.fetchone()[0]
            dst = sqlite3.connect(path)
            try:
                self._db.backup(dst)
            finally:
                dst.close()
            self._db.execute(
                "INSERT INTO snapshots (name, created_at, entry_count, path) "
                "VALUES (?, ?, ?, ?)",
                (name, _now(), count, path),
            )
            self._db.commit()
        return {"name": name, "entry_count": count, "path": path}

    def _list_snapshots(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")

        cap = self._require_cap(agent_did, "mem.snapshot", "*")
        if not cap.get("allowed"):
            return cap

        with self._lock:
            cur = self._db.execute(
                "SELECT name, created_at, entry_count, path FROM snapshots ORDER BY id"
            )
            return [
                {
                    "name": r[0],
                    "created_at": r[1],
                    "entry_count": r[2],
                    "path": r[3],
                }
                for r in cur.fetchall()
            ]


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 memory service")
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
    sock = args.socket or os.path.join(base, cfg["services"]["memd"]["socket"])
    capd_sock = args.capd_socket or os.path.join(base, cfg["services"]["capd"]["socket"])
    MemService(sock, data_dir, capd_sock).serve_forever()


if __name__ == "__main__":
    main()

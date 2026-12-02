"""busd.py — Axiom-0 message bus + task board (swarm.*).

Signed pub/sub over Unix sockets, backed by SQLite, plus a simple task board.
Every published message must carry an Ed25519 signature by its sender over
the canonical payload "<topic>\n<message>"; busd verifies it against the
idd service before accepting the message. A bad signature is rejected.

Wire methods (JSON over the Unix socket, see axclient.py):
  publish {topic, sender_did, message, signature} -> {seq}
  poll {topic, since=0, limit=100}                -> [{seq, topic, sender_did, message, signature, ts}]
  topics {}                                       -> [{topic, count}]
  task_post {title, details, posted_by}           -> {task_id}
  task_list {status?}                             -> [{task...}]
  task_get {task_id}                              -> {task...}
  task_claim {task_id, claimed_by}                -> {task_id, status}
  task_done {task_id, done_by, result}            -> {task_id, status}
  ping {}                                         -> {alive, service, version}
"""

import argparse
import datetime
import json
import os
import sqlite3
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import Service, call  # noqa: E402

MAX_MESSAGE = 65536
MAX_TITLE = 200


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class BusService(Service):
    name = "busd"

    def __init__(self, sock_path, data_dir, idd_sock, capd_sock):
        super().__init__(sock_path)
        self.idd_sock = idd_sock
        self.capd_sock = capd_sock
        self.db_path = os.path.join(data_dir, "bus.db")
        os.makedirs(data_dir, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS messages ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, "
            "sender_did TEXT NOT NULL, message TEXT NOT NULL, "
            "signature TEXT NOT NULL, ts TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tasks ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, "
            "details TEXT NOT NULL DEFAULT '', posted_by TEXT NOT NULL, "
            "status TEXT NOT NULL DEFAULT 'open', claimed_by TEXT DEFAULT '', "
            "result TEXT DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        self._db.commit()

    # -- helpers -------------------------------------------------------
    @staticmethod
    def canonical(topic: str, message: str) -> str:
        return topic + "\n" + message

    def _verify_signature(self, sender_did, topic, message, signature):
        try:
            r = call(
                self.idd_sock,
                "verify",
                {
                    "did": sender_did,
                    "message": self.canonical(topic, message),
                    "signature": signature,
                },
                timeout=10.0,
            )
        except Exception as exc:
            raise ValueError("identity service unavailable: %s" % exc)
        if not r.get("valid"):
            raise ValueError("signature verification failed for %s" % sender_did)

    def _require_cap(self, agent_did, capability, resource):
        try:
            r = call(
                self.capd_sock,
                "check",
                {
                    "agent_did": agent_did,
                    "capability": capability,
                    "resource": resource,
                },
                timeout=10.0,
            )
        except Exception as exc:
            print("capd check failed: %s" % exc, file=sys.stderr)
            return {"allowed": False, "reason": "capd unreachable", "grant_id": None}
        if not r.get("allowed"):
            return {"allowed": False, "reason": r.get("reason"), "grant_id": None}
        return {"allowed": True}

    @staticmethod
    def _task_row(row):
        return {
            "task_id": row[0],
            "title": row[1],
            "details": row[2],
            "posted_by": row[3],
            "status": row[4],
            "claimed_by": row[5],
            "result": row[6],
            "created_at": row[7],
            "updated_at": row[8],
        }

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "publish":
            return self._publish(params)
        if method == "poll":
            return self._poll(params)
        if method == "topics":
            return self._topics(params)
        if method == "task_post":
            return self._task_post(params)
        if method == "task_list":
            return self._task_list(params)
        if method == "task_get":
            return self._task_get(params)
        if method == "task_claim":
            return self._task_claim(params)
        if method == "task_done":
            return self._task_done(params)
        return super().handle(method, params)

    def _publish(self, params):
        topic = params.get("topic")
        sender = params.get("sender_did")
        message = params.get("message")
        signature = params.get("signature")
        if not topic or not isinstance(topic, str) or len(topic) > 128:
            raise ValueError("topic must be a non-empty string (max 128 chars)")
        if not sender or not isinstance(sender, str):
            raise ValueError("sender_did is required")
        if not isinstance(message, str) or not message or len(message) > MAX_MESSAGE:
            raise ValueError("message must be a non-empty string (max 64 KB)")
        if not isinstance(signature, str):
            raise ValueError("signature is required")
        self._verify_signature(sender, topic, message, signature)
        cap_res = self._require_cap(sender, "bus.publish", topic)
        if not cap_res.get("allowed"):
            return {
                "allowed": False,
                "reason": cap_res.get("reason"),
                "grant_id": cap_res.get("grant_id"),
            }
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO messages (topic, sender_did, message, signature, ts) "
                "VALUES (?, ?, ?, ?, ?)",
                (topic, sender, message, signature, _now()),
            )
            self._db.commit()
            return {"seq": cur.lastrowid}

    def _poll(self, params):
        topic = params.get("topic")
        agent_did = params.get("agent_did")
        since = int(params.get("since") or 0)
        limit = min(int(params.get("limit") or 100), 1000)
        if not topic:
            raise ValueError("topic is required")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        denied = self._require_cap(agent_did, "bus.poll", topic)
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "SELECT id, topic, sender_did, message, signature, ts FROM messages "
                "WHERE topic = ? AND id > ? ORDER BY id LIMIT ?",
                (topic, since, limit),
            )
            return [
                {
                    "seq": r[0],
                    "topic": r[1],
                    "sender_did": r[2],
                    "message": r[3],
                    "signature": r[4],
                    "ts": r[5],
                }
                for r in cur.fetchall()
            ]

    def _topics(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        denied = self._require_cap(agent_did, "bus.poll", "*")
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "SELECT topic, COUNT(*) FROM messages GROUP BY topic ORDER BY topic"
            )
            return [{"topic": t, "count": c} for t, c in cur.fetchall()]

    def _task_post(self, params):
        title = params.get("title")
        details = params.get("details") or ""
        posted_by = params.get("posted_by")
        if not title or not isinstance(title, str) or len(title) > MAX_TITLE:
            raise ValueError("title must be a non-empty string (max 200 chars)")
        if not posted_by or not isinstance(posted_by, str):
            raise ValueError("posted_by is required")
        denied = self._require_cap(posted_by, "bus.task_post", "*")
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO tasks (title, details, posted_by, status, created_at, updated_at) "
                "VALUES (?, ?, ?, 'open', ?, ?)",
                (title, details, posted_by, _now(), _now()),
            )
            self._db.commit()
            return {"task_id": cur.lastrowid}

    def _task_list(self, params):
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        denied = self._require_cap(agent_did, "bus.task_read", "*")
        if not denied.get("allowed"):
            return denied
        status = params.get("status")
        with self._lock:
            if status:
                cur = self._db.execute(
                    "SELECT * FROM tasks WHERE status = ? ORDER BY id", (status,)
                )
            else:
                cur = self._db.execute("SELECT * FROM tasks ORDER BY id")
            return [self._task_row(r) for r in cur.fetchall()]

    def _task_get(self, params):
        task_id = int(params["task_id"])
        agent_did = params.get("agent_did")
        if not agent_did or not isinstance(agent_did, str):
            raise ValueError("agent_did is required")
        denied = self._require_cap(agent_did, "bus.task_read", str(task_id))
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "SELECT * FROM tasks WHERE id = ?", (task_id,)
            )
            row = cur.fetchone()
        if not row:
            raise ValueError("no such task: %r" % (params.get("task_id"),))
        return self._task_row(row)

    def _task_claim(self, params):
        task_id = int(params["task_id"])
        claimed_by = params.get("claimed_by")
        if not claimed_by:
            raise ValueError("claimed_by is required")
        denied = self._require_cap(claimed_by, "bus.task_claim", str(task_id))
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "SELECT status FROM tasks WHERE id = ?", (task_id,)
            )
            row = cur.fetchone()
            if not row:
                raise ValueError("no such task: %r" % task_id)
            if row[0] != "open":
                raise ValueError("task %d is not open (status: %s)" % (task_id, row[0]))
            self._db.execute(
                "UPDATE tasks SET status = 'claimed', claimed_by = ?, updated_at = ? "
                "WHERE id = ?",
                (claimed_by, _now(), task_id),
            )
            self._db.commit()
            return {"task_id": task_id, "status": "claimed"}

    def _task_done(self, params):
        task_id = int(params["task_id"])
        done_by = params.get("done_by")
        result = params.get("result") or ""
        if not done_by:
            raise ValueError("done_by is required")
        denied = self._require_cap(done_by, "bus.task_done", str(task_id))
        if not denied.get("allowed"):
            return denied
        with self._lock:
            cur = self._db.execute(
                "SELECT status, claimed_by FROM tasks WHERE id = ?", (task_id,)
            )
            row = cur.fetchone()
            if not row:
                raise ValueError("no such task: %r" % task_id)
            if row[0] != "claimed":
                raise ValueError("task %d is not claimed (status: %s)" % (task_id, row[0]))
            if row[1] != done_by:
                raise ValueError(
                    "task %d was claimed by %s, not %s" % (task_id, row[1], done_by)
                )
            self._db.execute(
                "UPDATE tasks SET status = 'done', result = ?, updated_at = ? "
                "WHERE id = ?",
                (result, _now(), task_id),
            )
            self._db.commit()
            return {"task_id": task_id, "status": "done"}


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 message bus + task board")
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--socket", default=None)
    args = ap.parse_args()

    import yaml

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(base, "data")
    sock = args.socket or os.path.join(base, cfg["services"]["busd"]["socket"])
    idd_sock = os.path.join(base, cfg["services"]["idd"]["socket"])
    capd_sock = os.path.join(base, cfg["services"]["capd"]["socket"])
    BusService(sock, data_dir, idd_sock, capd_sock).serve_forever()


if __name__ == "__main__":
    main()

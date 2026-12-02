"""axclient.py — shared JSON-over-Unix-socket protocol for Axiom-0 services.

Protocol: one request per connection, newline-delimited JSON.
  Request:  {"id": <int>, "method": "<name>", "params": {...}}
  Response: {"id": <int>, "ok": true,  "result": ...}
            {"id": <int>, "ok": false, "error": "<message>"}

Also provides the Service base class: a threaded Unix-socket server that
dispatches to a subclass's handle(method, params).
"""

import json
import os
import socket
import socketserver

MAX_MSG = 1 << 20  # 1 MB per message, plenty for this skeleton


def call(sock_path, method, params=None, timeout=10.0):
    """Send one request to a service socket; return result or raise."""
    req = {"id": 1, "method": method, "params": params or {}}
    data = (json.dumps(req) + "\n").encode("utf-8")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall(data)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_MSG:
                raise ValueError("response too large")
        if not buf:
            raise ConnectionError("no response from %s" % sock_path)
        resp = json.loads(buf.decode("utf-8"))
    finally:
        s.close()
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error", "unknown error"))
    return resp.get("result")


def ping(sock_path, timeout=5.0):
    """True if the service answers a ping, else False."""
    try:
        r = call(sock_path, "ping", timeout=timeout)
        return bool(r.get("alive"))
    except Exception:
        return False


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(MAX_MSG + 1)
        if not line:
            return
        try:
            req = json.loads(line.decode("utf-8"))
            result = self.server.service.handle(
                req.get("method"), req.get("params") or {}
            )
            resp = {"id": req.get("id"), "ok": True, "result": result}
        except Exception as exc:  # noqa: BLE001 — errors go back over the wire
            resp = {
                "id": None,
                "ok": False,
                "error": "%s: %s" % (type(exc).__name__, exc),
            }
        try:
            self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))
        except (BrokenPipeError, ConnectionResetError):
            pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class Service:
    """Base class for an Axiom-0 daemon."""

    name = "service"
    version = "0.1.0"

    def __init__(self, sock_path):
        self.sock_path = sock_path
        self._server = None

    def handle(self, method, params):
        if method == "ping":
            return {"alive": True, "service": self.name, "version": self.version}
        raise ValueError("unknown method: %r" % (method,))

    def serve_forever(self):
        try:
            os.unlink(self.sock_path)
        except FileNotFoundError:
            pass
        os.makedirs(os.path.dirname(self.sock_path), exist_ok=True)
        self._server = _Server(self.sock_path, _Handler)
        self._server.service = self
        try:
            self._server.serve_forever()
        finally:
            try:
                os.unlink(self.sock_path)
            except FileNotFoundError:
                pass

    def shutdown(self):
        if self._server is not None:
            self._server.shutdown()

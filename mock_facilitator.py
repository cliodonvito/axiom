#!/usr/bin/env python3
"""mock_facilitator.py — a TEST facilitator for x402 settlement.

Implements the facilitator's /verify and /settle surface well enough
to prove the payer flow, with REAL verification — not a rubber stamp:

  * /verify recovers the EIP-712 signer from the signature and checks
    it equals the authorization's `from`; checks the nonce is unused;
    checks the validity window; checks value == requirements amount
    exactly; checks the payer's mock USDC balance covers the value.
  * /settle re-verifies, marks the nonce used, moves mock balances,
    and returns a fake transaction hash. A replayed nonce is rejected.
  * Balances are test USDC in a mock ledger, funded at startup from a
    JSON file. No chain, no real money, no real keys anywhere.

This is a MOCK: it differs from the real PayAI facilitator in exactly
the ways x402-DESIGN.md names (no chain reads, no gas, no real USDC,
balances are a local dict, tx hashes are random hex). The wire shape
(request/response fields) mirrors the real facilitator, which is what
the payer depends on. Binds 127.0.0.1 only, ephemeral port by default.

Usage:
  python3 mock_facilitator.py --port 0 --balances balances.json \\
      --state-file /tmp/fac-state.json
Balances file: {"0xAddress": atomic_units, ...} (checksummed or lower).
State file: JSON the mock rewrites after every settle (verify_count,
settle_count, settled payments, current balances) so the proof can
read it without another HTTP surface.
"""

import argparse
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ethx402  # noqa: E402


class MockFacilitator:
    def __init__(self, balances):
        self._lock = threading.Lock()
        # Normalise addresses to lowercase for lookup.
        self.balances = {k.lower(): int(v) for k, v in balances.items()}
        self.used_nonces = set()  # (from_lower, nonce_lower)
        self.verify_count = 0
        self.settle_count = 0
        self.settled = []  # [{from, to, value, tx_hash, nonce}]
        self.rejected = []  # [{reason, at}]
        self.state_file = None

    def _save_state(self):
        if not self.state_file:
            return
        state = {
            "verify_count": self.verify_count,
            "settle_count": self.settle_count,
            "settled": self.settled,
            "rejected": self.rejected,
            "balances": self.balances,
        }
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, self.state_file)

    def verify(self, body):
        """POST /verify. Returns (http_status, response_dict)."""
        with self._lock:
            self.verify_count += 1
            try:
                ok, reason, payer = self._check(body)
            except Exception as exc:  # noqa: BLE001 — malformed input
                ok, reason, payer = False, "malformed payload: %s" % exc, None
            if not ok:
                self.rejected.append({"reason": reason, "at": time.time()})
                self._save_state()
                return 200, {"isValid": False, "invalidReason": reason,
                             "payer": payer}
            self._save_state()
            return 200, {"isValid": True, "invalidReason": None,
                         "payer": payer}

    def _check(self, body):
        """The real checks. Returns (ok, reason, payer_address)."""
        payload = body.get("paymentPayload") or {}
        req = body.get("paymentRequirements") or {}
        inner = payload.get("payload") or {}
        auth = inner.get("authorization") or {}
        sig = inner.get("signature")
        if payload.get("x402Version") != 2:
            return False, "x402Version is not 2", None
        if payload.get("scheme") != "exact":
            return False, "scheme is not exact", None
        if payload.get("network") != ethx402.NETWORK:
            return False, "network is not %s" % ethx402.NETWORK, None
        # The payer's own pre-submission validation, repeated here:
        # the facilitator trusts nothing the payer says.
        ok, reason = ethx402.validate_against_requirements(req, auth, sig)
        if not ok:
            return False, reason, None
        payer = ethx402.to_checksum_address(auth["from"])
        nonce = str(auth["nonce"]).lower()
        if (payer.lower(), nonce) in self.used_nonces:
            return False, "nonce already used (replay)", payer
        balance = self.balances.get(payer.lower(), 0)
        if balance < int(auth["value"]):
            return False, "insufficient mock balance: %d < %s" % (
                balance, auth["value"]), payer
        return True, "ok", payer

    def settle(self, body):
        """POST /settle. Re-verifies, then moves mock balances."""
        with self._lock:
            self.settle_count += 1
            try:
                ok, reason, payer = self._check(body)
            except Exception as exc:  # noqa: BLE001
                ok, reason, payer = False, "malformed payload: %s" % exc, None
            if not ok:
                self.rejected.append({"reason": reason, "at": time.time()})
                self._save_state()
                return 200, {"success": False, "errorReason": reason,
                             "payer": payer, "transaction": None,
                             "network": ethx402.NETWORK}
            payload = body.get("paymentPayload") or {}
            auth = payload["payload"]["authorization"]
            value = int(auth["value"])
            to = ethx402.to_checksum_address(auth["to"])
            nonce = str(auth["nonce"]).lower()
            self.used_nonces.add((payer.lower(), nonce))
            self.balances[payer.lower()] = \
                self.balances.get(payer.lower(), 0) - value
            self.balances[to.lower()] = \
                self.balances.get(to.lower(), 0) + value
            tx_hash = "0x" + secrets.token_hex(32)
            self.settled.append({
                "from": payer, "to": to, "value": value,
                "tx_hash": tx_hash, "nonce": auth["nonce"],
            })
            self._save_state()
            return 200, {"success": True, "transaction": tx_hash,
                         "network": ethx402.NETWORK, "payer": payer,
                         "errorReason": None}


def make_handler(fac):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output clean
            pass

        def _json(self, obj):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self):
            if self.path == "/supported":
                self._json({"kinds": [{
                    "x402Version": 2, "scheme": "exact",
                    "network": ethx402.NETWORK}]})
            elif self.path == "/stats":
                with fac._lock:
                    self._json({
                        "verify_count": fac.verify_count,
                        "settle_count": fac.settle_count,
                        "settled": fac.settled,
                        "rejected": fac.rejected,
                        "balances": fac.balances,
                    })
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if self.path == "/verify":
                self._json(fac.verify(self._read_json())[1])
            elif self.path == "/settle":
                self._json(fac.settle(self._read_json())[1])
            else:
                self.send_response(404)
                self.end_headers()

    return Handler


def main():
    ap = argparse.ArgumentParser(description="Mock x402 facilitator")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--balances", required=True,
                    help="JSON file: {address: atomic_units}")
    ap.add_argument("--state-file", default=None)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    with open(args.balances, encoding="utf-8") as f:
        balances = json.load(f)
    fac = MockFacilitator(balances)
    fac.state_file = args.state_file
    server = ThreadingHTTPServer((args.host, args.port),
                                 make_handler(fac))
    print("mock facilitator on %s:%d" % (args.host, server.server_port),
          flush=True)
    if args.state_file:
        fac._save_state()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

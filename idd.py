"""idd.py — Axiom-0 identity service (id.*).

Ed25519 keypairs + DIDs. One identity per agent.
DID format: did:axiom:ed25519:<public_key_hex>
Private keys (seeds) live in data/identities/<name>.json, mode 600.
Nothing leaves this service except public keys, DIDs, and signatures.

Wire methods (JSON over the Unix socket, see axclient.py):
  generate {name}                       -> {name, did, public_key}
  list {}                               -> [{name, did, public_key}]
  get {name}                            -> {name, did, public_key}
  sign {name, message}                  -> {signature}   (hex)
  verify {did|public_key, message, signature} -> {valid}
  ping {}                               -> {alive, service, version}
"""

import argparse
import json
import os
import re
import secrets
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ed25519  # noqa: E402
from axclient import Service  # noqa: E402

DID_PREFIX = "did:axiom:ed25519:"
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _did_of(public_key_hex: str) -> str:
    return DID_PREFIX + public_key_hex


def _pubkey_from_did(did: str) -> bytes:
    if did.startswith(DID_PREFIX):
        raw = did[len(DID_PREFIX):]
    else:
        raw = did  # accept a bare public-key hex too
    try:
        pk = bytes.fromhex(raw)
    except ValueError:
        raise ValueError("not a valid DID or public key: %r" % (did,))
    if len(pk) != 32:
        raise ValueError("public key must be 32 bytes")
    return pk


class IDDService(Service):
    name = "idd"

    def __init__(self, sock_path, data_dir):
        super().__init__(sock_path)
        self.ident_dir = os.path.join(data_dir, "identities")
        os.makedirs(self.ident_dir, mode=0o700, exist_ok=True)
        os.chmod(self.ident_dir, 0o700)

    # -- storage -------------------------------------------------------
    def _path(self, name: str) -> str:
        if not _NAME_RE.match(name):
            raise ValueError(
                "bad identity name %r (lowercase letters, digits, _-, max 64)" % name
            )
        return os.path.join(self.ident_dir, name + ".json")

    def _load(self, name: str) -> dict:
        path = self._path(name)
        if not os.path.exists(path):
            raise ValueError("no such identity: %r" % name)
        with open(path, "r") as f:
            return json.load(f)

    def _resolve(self, name_or_did: str) -> dict:
        """Resolve by name, or by DID (search the store)."""
        if name_or_did.startswith(DID_PREFIX):
            for fname in os.listdir(self.ident_dir):
                if not fname.endswith(".json"):
                    continue
                with open(os.path.join(self.ident_dir, fname)) as f:
                    rec = json.load(f)
                if rec["did"] == name_or_did:
                    return rec
            raise ValueError("no such identity: %r" % name_or_did)
        return self._load(name_or_did)

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "generate":
            return self._generate(params.get("name"), params.get("granted_by"))
        if method == "list":
            return self._list()
        if method == "get":
            rec = self._resolve(params.get("name") or params.get("did") or "")
            return {
                "name": rec["name"],
                "did": rec["did"],
                "public_key": rec["public_key"],
            }
        if method == "sign":
            rec = self._resolve(params.get("name") or params.get("did") or "")
            message = params.get("message")
            if not isinstance(message, str):
                raise ValueError("message must be a string")
            seed = bytes.fromhex(rec["seed"])
            pk = bytes.fromhex(rec["public_key"])
            sig = ed25519.sign(message.encode("utf-8"), seed, pk)
            return {"signature": sig.hex(), "did": rec["did"]}
        if method == "verify":
            did = params.get("did") or params.get("public_key") or ""
            message = params.get("message")
            signature = params.get("signature")
            if not isinstance(message, str) or not isinstance(signature, str):
                raise ValueError("message and signature must be strings")
            pk = _pubkey_from_did(did)
            try:
                sig = bytes.fromhex(signature)
            except ValueError:
                raise ValueError("signature is not hex")
            valid = ed25519.verify(sig, message.encode("utf-8"), pk)
            return {"valid": valid}
        return super().handle(method, params)

    def _generate(self, name, granted_by):
        if not name or not _NAME_RE.match(name):
            raise ValueError(
                "bad identity name %r (lowercase letters, digits, _-, max 64)" % name
            )
        if granted_by != "kernel":
            raise ValueError("generate requires granted_by == 'kernel'")
        path = self._path(name)
        if os.path.exists(path):
            raise ValueError("identity already exists: %r" % name)
        seed = secrets.token_bytes(32)
        pk = ed25519.publickey(seed)
        rec = {
            "name": name,
            "did": _did_of(pk.hex()),
            "public_key": pk.hex(),
            "seed": seed.hex(),
        }
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, json.dumps(rec, indent=2).encode("utf-8"))
        finally:
            os.close(fd)
        return {"name": name, "did": rec["did"], "public_key": rec["public_key"]}

    def _list(self):
        out = []
        for fname in sorted(os.listdir(self.ident_dir)):
            if not fname.endswith(".json"):
                continue
            with open(os.path.join(self.ident_dir, fname)) as f:
                rec = json.load(f)
            out.append(
                {"name": rec["name"], "did": rec["did"], "public_key": rec["public_key"]}
            )
        return out


def main():
    ap = argparse.ArgumentParser(description="Axiom-0 identity service")
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--socket", default=None)
    args = ap.parse_args()

    import yaml

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(base, "data")
    sock = args.socket or os.path.join(base, cfg["services"]["idd"]["socket"])
    IDDService(sock, data_dir).serve_forever()


if __name__ == "__main__":
    main()

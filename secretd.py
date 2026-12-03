#!/usr/bin/env python3
"""secretd.py — Axiom secrets vault (secret.*).

The idea, stated plainly: an agent can USE a secret it can NEVER read.
The kernel holds the secret, decrypts it inside the vault, performs the
operation on the agent's behalf, and returns only the result plus a
redacted receipt. There is no read method. There never will be: a read
method is the hole every other agent vault eventually grows, so this
one is built without it.

Operations (the only two ways a secret ever leaves the vault, and
neither one hands it to the agent):
  hmac_sign     — the kernel HMAC-SHA256-signs a payload the agent
                  supplies, and returns the signature. The agent never
                  sees the key.
  bearer_fetch  — the kernel performs an outbound HTTP request to an
                  allowlisted host, attaching `Authorization: Bearer
                  <secret>` inside the kernel, and returns the status
                  and the response body with any occurrence of the
                  secret scrubbed to [REDACTED]. The agent never sees
                  the token — not even if the server echoes it back.
  eip712_sign   — the kernel signs one EIP-3009 authorization with
                  a stored secp256k1 key (the secret value is the
                  32-byte private key as a 0x-hex string) and returns
                  the signature + the key's address. The key never
                  leaves the vault. This is the operation walletd
                  uses to settle x402 payments: walletd builds the
                  authorization from a recorded verdict, the vault
                  signs it, the facilitator settles it.

  address {name, agent_did} -> {name, address, owner, receipt}:
  the EVM address of a stored key. Metadata, not the value — same
  authorization as use, but consumes no budget, and audit-logged.

Encryption at rest (staging-grade, named honestly):
  - A vault passphrase, supplied by the kernel/operator at boot via
    the AXIOM_VAULT_PASSPHRASE environment variable, is never stored
    on disk and never given to any agent. The daemon refuses to start
    without it (fail closed).
  - Master key = scrypt(passphrase, vault_salt, n=2**14, r=8, p=1).
    The vault salt lives in vault.meta (mode 600); it is not a secret,
    it only stops two vaults sharing a passphrase from sharing keys.
  - Per-secret keys are HMAC-SHA256(master, purpose || name || salt)
    with a fresh random salt per secret. Encryption is an HMAC-SHA256
    counter-mode stream cipher, Encrypt-then-MAC: the tag is
    HMAC-SHA256(k_mac, nonce || ciphertext) and decryption verifies
    it with compare_digest before touching the plaintext. A tampered
    ciphertext refuses to decrypt.
  - This is a sound construction from standard-library primitives,
    but it is NOT a production KMS: there is no HSM, no key rotation,
    no sealed storage, and the kernel process holds the master key in
    memory while it runs. The honest upgrade path is a KMS/HSM or a
    sealed-enclave kernel; the chainlog is what makes a compromised
    kernel visible after the fact. See secretd-DESIGN.md.

Authorization (three layers, all must pass):
  1. capd, if wired (--cap-socket): the agent must hold capability
     `secret.use` on resource `<secret name>`. If capd is unreachable
     the use is denied (fail closed). If no cap socket is configured
     (standalone mode) this layer is skipped and layer 2 decides.
  2. The secret's own ACL: the agent must be the owner or listed in
     allowed_agents, the secret must not be revoked or expired.
  3. Budget: each successful use decrements uses_left; an exhausted
     budget denies. Denied attempts never consume budget.

Auditing: every attempt — store, use (allowed and denied), read
attempt, revoke — is appended to the secret audit chain
(data/secrets.chainlog) via chainlog.py, in chainlog-compatible entry
shape: actor = agent DID, action = secret.<kind>:<name>, detail =
{name, operation, allowed, reason, uses_left}. The detail NEVER
carries the secret value, and neither does any error message, receipt,
or log line. The receipt handed back to the agent is the first 12 hex
chars of the audit entry's hash — enough to cite the attempt, useless
for recovering anything.

Wire methods (JSON over the Unix socket, see axclient.py):
  store {name, value, owner, allowed_agents?, expires_at?, budget?,
         allowed_hosts?, granted_by="kernel"}
      -> {name, owner, expires_at, budget, uses_left}
  use {name, agent_did, operation, payload? | url?, method?, body?,
       headers?}
      -> hmac_sign: {operation, signature, receipt, uses_left}
         bearer_fetch: {operation, status, headers, body, redacted,
                        receipt, uses_left}
         eip712_sign: {operation, signature, address, receipt,
                       uses_left}
  address {name, agent_did}
      -> {name, address, owner, receipt}
      Any other operation (including "read") is denied and logged.
  revoke {name, revoked_by} -> {name, revoked: true}
  list {agent_did} -> [{name, owner, expires_at, budget, uses_left,
                        revoked}] — names and metadata only, never values.
  audit {limit=50} -> [chain entries, newest first]
  verify {} -> {ok, entries, head, first_bad_seq, reason}
  ping {} -> {alive, service, version}
"""

import argparse
import datetime
import hashlib
import hmac as hmac_mod
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import Service, call as ax_call  # noqa: E402
import chainlog  # noqa: E402

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_DID_RE = re.compile(r"^did:axiom:ed25519:[0-9a-f]{64}$")
KERNEL = "kernel"
MAX_BODY = 65536  # largest response body returned to an agent, bytes
FETCH_TIMEOUT = 10.0
PASSPHRASE_ENV = "AXIOM_VAULT_PASSPHRASE"


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _now_iso():
    return _now().isoformat()


def _parse_ts(value):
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


def _valid_name(name):
    return isinstance(name, str) and bool(_NAME_RE.match(name))


# -- staging-grade encryption: scrypt master key, per-secret HMAC
#    subkeys, HMAC counter-mode stream, Encrypt-then-MAC. -----------

def _derive_master(passphrase, salt):
    return hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt,
        n=2 ** 14, r=8, p=1, dklen=32)


def _subkey(master, purpose, name, salt):
    return hmac_mod.new(
        master, purpose + b":" + name.encode("utf-8") + b":" + salt,
        hashlib.sha256).digest()


def _keystream(key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac_mod.new(
            key, nonce + counter.to_bytes(4, "big"),
            hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def _encrypt(master, name, salt, plaintext):
    """Return (nonce, ciphertext, tag), all bytes."""
    nonce = secrets.token_bytes(16)
    k_enc = _subkey(master, b"enc", name, salt)
    k_mac = _subkey(master, b"mac", name, salt)
    ks = _keystream(k_enc, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac_mod.new(k_mac, nonce + ct, hashlib.sha256).digest()
    return nonce, ct, tag


def _decrypt(master, name, salt, nonce, ct, tag):
    """Verify the tag first; raise ValueError on any tampering."""
    k_enc = _subkey(master, b"enc", name, salt)
    k_mac = _subkey(master, b"mac", name, salt)
    expect = hmac_mod.new(k_mac, nonce + ct, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(expect, tag):
        raise ValueError("ciphertext authentication failed")
    ks = _keystream(k_enc, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks))


class SecretService(Service):
    name = "secretd"

    def __init__(self, sock_path, data_dir, passphrase, cap_sock=None):
        super().__init__(sock_path)
        if not passphrase:
            raise RuntimeError(
                "refusing to start: no vault passphrase "
                "(set %s)" % PASSPHRASE_ENV)
        self.data_dir = data_dir
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        os.chmod(data_dir, 0o700)
        self.cap_sock = cap_sock
        self._lock = threading.Lock()
        # Vault salt + master key (derived once, held in memory only).
        self.meta_path = os.path.join(data_dir, "vault.meta")
        if os.path.exists(self.meta_path):
            with open(self.meta_path, encoding="utf-8") as f:
                meta = json.load(f)
            salt = bytes.fromhex(meta["salt"])
        else:
            salt = secrets.token_bytes(16)
            fd = os.open(self.meta_path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, json.dumps({
                    "salt": salt.hex(), "created_at": _now_iso(),
                }).encode("utf-8"))
            finally:
                os.close(fd)
        self._master = _derive_master(passphrase, salt)
        # Secret store (SQLite, same pattern as capd).
        self.db_path = os.path.join(data_dir, "secrets.db")
        fresh = not os.path.exists(self.db_path)
        self._db = sqlite3.connect(self.db_path, timeout=10,
                                   check_same_thread=False)
        if fresh:
            os.chmod(self.db_path, 0o600)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS secrets ("
            "name TEXT PRIMARY KEY, owner TEXT NOT NULL, "
            "allowed_agents TEXT NOT NULL DEFAULT '[]', "
            "expires_at TEXT, budget INTEGER, uses_left INTEGER, "
            "allowed_hosts TEXT NOT NULL DEFAULT '[]', "
            "salt TEXT NOT NULL, nonce TEXT NOT NULL, "
            "ciphertext TEXT NOT NULL, tag TEXT NOT NULL, "
            "created_at TEXT NOT NULL, revoked_at TEXT, revoked_by TEXT)"
        )
        self._db.commit()
        self.chain_path = os.path.join(data_dir, "secrets.chainlog")

    # -- helpers -------------------------------------------------------
    def _audit(self, kind, agent_did, name, operation, allowed, reason,
               uses_left=None):
        """Append one chain entry. Returns the receipt (hash prefix).

        Runs inside self._lock. The detail NEVER carries a secret
        value — only the name, the operation, and the outcome.
        """
        detail = {"name": name, "operation": operation, "allowed": allowed,
                  "reason": reason, "uses_left": uses_left}
        entry = chainlog.append_entry(
            self.chain_path, agent_did, "secret.%s:%s" % (kind, name),
            detail)
        return entry["hash"][:12]

    def _row(self, name):
        cur = self._db.execute(
            "SELECT name, owner, allowed_agents, expires_at, budget, "
            "uses_left, allowed_hosts, salt, nonce, ciphertext, tag, "
            "created_at, revoked_at, revoked_by "
            "FROM secrets WHERE name = ?", (name,))
        r = cur.fetchone()
        if r is None:
            return None
        return {
            "name": r[0], "owner": r[1],
            "allowed_agents": json.loads(r[2]),
            "expires_at": r[3], "budget": r[4], "uses_left": r[5],
            "allowed_hosts": json.loads(r[6]),
            "salt": bytes.fromhex(r[7]), "nonce": bytes.fromhex(r[8]),
            "ciphertext": bytes.fromhex(r[9]), "tag": bytes.fromhex(r[10]),
            "created_at": r[11], "revoked_at": r[12], "revoked_by": r[13],
        }

    def _decrypt_row(self, row):
        return _decrypt(self._master, row["name"], row["salt"],
                        row["nonce"], row["ciphertext"], row["tag"])

    def _cap_allows(self, agent_did, name):
        """capd layer: capability secret.use on resource <name>.

        No cap socket configured -> layer skipped (standalone mode).
        capd unreachable or denying -> denied (fail closed).
        Returns (allowed, reason).
        """
        if not self.cap_sock:
            return True, "no capd wired (standalone mode)"
        try:
            res = ax_call(self.cap_sock, "check", {
                "agent_did": agent_did, "capability": "secret.use",
                "resource": name})
        except Exception as exc:  # noqa: BLE001 — capd down fails closed
            return False, "capd unreachable: %s" % exc
        if res.get("allowed"):
            return True, res.get("reason", "held via capd")
        return False, "capd: %s" % res.get("reason", "denied")

    def _require(self, params, field):
        value = params.get(field)
        if not value or not isinstance(value, str):
            raise ValueError("%s is required" % field)
        return value

    # -- methods -------------------------------------------------------
    def handle(self, method, params):
        if method == "store":
            return self._store(params)
        if method == "use":
            return self._use(params)
        if method == "address":
            return self._address(params)
        if method == "revoke":
            return self._revoke(params)
        if method == "list":
            return self._list(params)
        if method == "audit":
            return self._audit_list(params)
        if method == "verify":
            return chainlog.verify_log(self.chain_path)
        return super().handle(method, params)

    def _store(self, params):
        name = self._require(params, "name")
        value = params.get("value")
        owner = self._require(params, "owner")
        granted_by = self._require(params, "granted_by")
        allowed_agents = params.get("allowed_agents") or []
        expires_at = params.get("expires_at")
        budget = params.get("budget")
        allowed_hosts = params.get("allowed_hosts") or []
        if not _valid_name(name):
            raise ValueError(
                "bad secret name %r (lowercase letters, digits, _-, max 64)"
                % name)
        if not isinstance(value, str) or not value:
            raise ValueError("value must be a non-empty string")
        if not _valid_did(owner):
            raise ValueError("owner must be a did:axiom:ed25519: DID")
        if granted_by != KERNEL:
            raise ValueError("store requires granted_by == 'kernel'")
        if not isinstance(allowed_agents, list) or not all(
                _valid_did(d) for d in allowed_agents):
            raise ValueError("allowed_agents must be a list of DIDs")
        if not isinstance(allowed_hosts, list) or not all(
                isinstance(h, str) and h for h in allowed_hosts):
            raise ValueError("allowed_hosts must be a list of hostnames")
        exp = _parse_ts(expires_at) if expires_at else None
        if exp is not None and exp <= _now():
            raise ValueError("expires_at is already in the past")
        if budget is not None:
            if not isinstance(budget, int) or isinstance(budget, bool) \
                    or budget < 0:
                raise ValueError("budget must be a non-negative integer")
        with self._lock:
            if self._row(name) is not None:
                raise ValueError("secret already exists: %r" % name)
            salt = secrets.token_bytes(16)
            nonce, ct, tag = _encrypt(
                self._master, name, salt, value.encode("utf-8"))
            self._db.execute(
                "INSERT INTO secrets (name, owner, allowed_agents, "
                "expires_at, budget, uses_left, allowed_hosts, salt, "
                "nonce, ciphertext, tag, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, owner, json.dumps(allowed_agents),
                 exp.isoformat() if exp else None, budget, budget,
                 json.dumps([h.lower() for h in allowed_hosts]),
                 salt.hex(), nonce.hex(), ct.hex(), tag.hex(), _now_iso()))
            self._db.commit()
            receipt = self._audit("store", KERNEL, name, "store", True,
                                  "stored by kernel", budget)
        return {"name": name, "owner": owner,
                "expires_at": exp.isoformat() if exp else None,
                "budget": budget, "uses_left": budget, "receipt": receipt}

    def _use(self, params):
        """Use a secret on the agent's behalf. The value is decrypted
        inside this method and never leaves it except into the
        operation itself (the HMAC, or the outbound request)."""
        name = self._require(params, "name")
        agent_did = self._require(params, "agent_did")
        operation = self._require(params, "operation")
        if not _valid_name(name):
            raise ValueError("bad secret name %r" % name)
        if not _valid_did(agent_did):
            raise ValueError("agent_did must be a did:axiom:ed25519: DID")
        # "read" is not an operation. Neither is anything else we do
        # not explicitly support. Denied and logged, like any attempt.
        if operation not in ("hmac_sign", "bearer_fetch", "eip712_sign"):
            with self._lock:
                receipt = self._audit(
                    "read_attempt" if operation == "read" else "use",
                    agent_did, name, operation, False,
                    "no such operation: %r — secrets are never readable"
                    % operation)
            raise ValueError(
                "no such operation: %r — secrets are never readable "
                "(receipt %s)" % (operation, receipt))

        # Layer 1 + 2 + decryption, under the lock. The operation
        # itself (network fetch) runs outside the lock; afterwards we
        # re-validate revocation/expiry under the lock before the
        # result is handed back, so a revoke mid-fetch voids it.
        with self._lock:
            cap_ok, cap_reason = self._cap_allows(agent_did, name)
            if not cap_ok:
                receipt = self._audit("use", agent_did, name, operation,
                                      False, cap_reason)
                raise ValueError("use denied: %s (receipt %s)"
                                 % (cap_reason, receipt))
            row = self._row(name)
            if row is None:
                receipt = self._audit("use", agent_did, name, operation,
                                      False, "no such secret")
                raise ValueError("use denied: no such secret %r "
                                 "(receipt %s)" % (name, receipt))
            if row["revoked_at"]:
                receipt = self._audit(
                    "use", agent_did, name, operation, False,
                    "secret revoked by %s" % row["revoked_by"])
                raise ValueError("use denied: secret %r was revoked "
                                 "(receipt %s)" % (name, receipt))
            if row["expires_at"] and _parse_ts(row["expires_at"]) <= _now():
                receipt = self._audit("use", agent_did, name, operation,
                                      False, "secret expired")
                raise ValueError("use denied: secret %r expired "
                                 "(receipt %s)" % (name, receipt))
            if agent_did != row["owner"] \
                    and agent_did not in row["allowed_agents"]:
                receipt = self._audit(
                    "use", agent_did, name, operation, False,
                    "agent not in allowed_agents")
                raise ValueError("use denied: agent not in allowed_agents "
                                 "for %r (receipt %s)" % (name, receipt))
            if row["budget"] is not None and row["uses_left"] <= 0:
                receipt = self._audit("use", agent_did, name, operation,
                                      False, "budget exhausted")
                raise ValueError("use denied: budget exhausted for %r "
                                 "(receipt %s)" % (name, receipt))
            try:
                secret = self._decrypt_row(row)
            except ValueError as exc:
                receipt = self._audit("use", agent_did, name, operation,
                                      False, "ciphertext corrupt: %s" % exc)
                raise ValueError("use denied: stored secret is corrupt "
                                 "(receipt %s)" % receipt)
            # Reserve one use: decrement now, so a concurrent use
            # cannot overspend the budget.
            if row["budget"] is not None:
                self._db.execute(
                    "UPDATE secrets SET uses_left = uses_left - 1 "
                    "WHERE name = ?", (name,))
                self._db.commit()
                uses_left = row["uses_left"] - 1
            else:
                uses_left = None

        # --- operation, outside the lock; secret lives only here. ---
        if operation == "hmac_sign":
            result = self._op_hmac_sign(params, secret)
        elif operation == "eip712_sign":
            result = self._op_eip712_sign(params, secret)
        else:
            result = self._op_bearer_fetch(params, secret, row)

        # Re-validate before handing the result back.
        with self._lock:
            row2 = self._row(name)
            if row2 is None or row2["revoked_at"]:
                receipt = self._audit(
                    "use", agent_did, name, operation, False,
                    "secret revoked during use — result discarded")
                raise ValueError("use denied: secret %r was revoked "
                                 "during the operation (receipt %s)"
                                 % (name, receipt))
            receipt = self._audit("use", agent_did, name, operation, True,
                                  "ok", uses_left)
        result["receipt"] = receipt
        result["uses_left"] = uses_left
        return result

    def _op_hmac_sign(self, params, secret):
        payload = params.get("payload")
        if isinstance(payload, dict):
            blob = json.dumps(payload, sort_keys=True,
                              separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")
        elif isinstance(payload, str):
            blob = payload.encode("utf-8")
        else:
            raise ValueError("hmac_sign needs payload (string or object)")
        sig = hmac_mod.new(secret, blob, hashlib.sha256).hexdigest()
        return {"operation": "hmac_sign", "signature": sig}

    def _op_eip712_sign(self, params, secret):
        """Sign one EIP-3009 authorization with the stored key.

        The stored value is the 32-byte secp256k1 private key as a
        0x-hex string. The EIP-712 digest is computed here, inside
        the vault, and only the signature + the key's address leave
        — the key never does. The caller (walletd) builds the
        authorization from a recorded verdict or an authorized pay
        call, so the vault signs exactly what the kernel decided.
        """
        import ethx402
        payload = params.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("eip712_sign needs payload {authorization}")
        authorization = payload.get("authorization")
        if not isinstance(authorization, dict):
            raise ValueError("eip712_sign needs payload.authorization")
        key = ethx402.parse_private_key(secret.decode("utf-8"))
        signature = ethx402.sign_authorization(key, authorization)
        address = ethx402.private_to_address(key)
        return {"operation": "eip712_sign",
                "signature": "0x" + signature.hex(),
                "address": address}

    def _op_bearer_fetch(self, params, secret, row):
        url = params.get("url")
        method = (params.get("method") or "GET").upper()
        if not isinstance(url, str) or not url:
            raise ValueError("bearer_fetch needs url")
        if method not in ("GET", "POST", "PUT", "DELETE"):
            raise ValueError("bearer_fetch method must be GET/POST/PUT/DELETE")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("bearer_fetch url must be http(s) with a host")
        host = parsed.hostname.lower()
        if host not in [h.lower() for h in row["allowed_hosts"]]:
            raise ValueError(
                "bearer_fetch host %r is not allowlisted for this secret"
                % host)
        body = params.get("body")
        if body is not None and not isinstance(body, (str, dict)):
            raise ValueError("bearer_fetch body must be a string or object")
        if isinstance(body, dict):
            body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
        elif isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = None
        headers = {"Authorization": "Bearer " + secret.decode("utf-8")}
        extra = params.get("headers") or {}
        if not isinstance(extra, dict):
            raise ValueError("bearer_fetch headers must be an object")
        for k, v in extra.items():
            if k.lower() == "authorization":
                raise ValueError("bearer_fetch: agent may not set "
                                 "Authorization — the kernel supplies it")
            headers[str(k)] = str(v)
        req = urllib.request.Request(url, data=body_bytes, headers=headers,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                status = resp.status
                resp_headers = dict(resp.headers.items())
                raw = resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = dict(exc.headers.items())
            raw = exc.read(MAX_BODY + 1)
        except Exception as exc:  # noqa: BLE001 — fetch failure is a denial
            raise ValueError("bearer_fetch failed: %s: %s"
                             % (type(exc).__name__, exc))
        # Scrub: if the server echoed the token anywhere (headers or
        # body), it is redacted before the agent sees anything.
        redacted = False
        clean_headers = {}
        for k, v in resp_headers.items():
            if secret.decode("utf-8") in v:
                v = v.replace(secret.decode("utf-8"), "[REDACTED]")
                redacted = True
            clean_headers[k] = v
        if secret in raw:
            raw = raw.replace(secret, b"[REDACTED]")
            redacted = True
        body_text = raw[:MAX_BODY].decode("utf-8", errors="replace")
        return {"operation": "bearer_fetch", "status": status,
                "headers": clean_headers, "body": body_text,
                "redacted": redacted}

    def _address(self, params):
        """Return the EVM address of a stored key.

        Metadata, not the value: same authorization as use (capd
        layer, owner/allowed_agents, not revoked, not expired), but
        consumes no budget — an address is public, the key is not.
        Audit-logged like every other attempt. walletd uses this to
        learn a payer's address without ever seeing their key.
        """
        name = self._require(params, "name")
        agent_did = self._require(params, "agent_did")
        if not _valid_name(name):
            raise ValueError("bad secret name %r" % name)
        if not _valid_did(agent_did):
            raise ValueError("agent_did must be a did:axiom:ed25519: DID")
        with self._lock:
            cap_ok, cap_reason = self._cap_allows(agent_did, name)
            if not cap_ok:
                receipt = self._audit("address", agent_did, name,
                                      "address", False, cap_reason)
                raise ValueError("address denied: %s (receipt %s)"
                                 % (cap_reason, receipt))
            row = self._row(name)
            if row is None:
                receipt = self._audit("address", agent_did, name,
                                      "address", False, "no such secret")
                raise ValueError("address denied: no such secret %r "
                                 "(receipt %s)" % (name, receipt))
            if row["revoked_at"]:
                receipt = self._audit("address", agent_did, name,
                                      "address", False, "secret revoked")
                raise ValueError("address denied: secret %r was revoked "
                                 "(receipt %s)" % (name, receipt))
            if row["expires_at"] and _parse_ts(row["expires_at"]) <= _now():
                receipt = self._audit("address", agent_did, name,
                                      "address", False, "secret expired")
                raise ValueError("address denied: secret %r expired "
                                 "(receipt %s)" % (name, receipt))
            if agent_did != row["owner"] \
                    and agent_did not in row["allowed_agents"]:
                receipt = self._audit(
                    "address", agent_did, name, "address", False,
                    "agent not in allowed_agents")
                raise ValueError("address denied: agent not in "
                                 "allowed_agents for %r (receipt %s)"
                                 % (name, receipt))
            try:
                secret = self._decrypt_row(row)
            except ValueError as exc:
                receipt = self._audit("address", agent_did, name,
                                      "address", False,
                                      "ciphertext corrupt: %s" % exc)
                raise ValueError("address denied: stored secret is corrupt "
                                 "(receipt %s)" % receipt)
            import ethx402
            key = ethx402.parse_private_key(secret.decode("utf-8"))
            address = ethx402.private_to_address(key)
            receipt = self._audit("address", agent_did, name, "address",
                                  True, "ok")
        return {"name": name, "address": address, "owner": row["owner"],
                "receipt": receipt}

    def _revoke(self, params):
        name = self._require(params, "name")
        revoked_by = self._require(params, "revoked_by")
        if not _valid_name(name):
            raise ValueError("bad secret name %r" % name)
        with self._lock:
            row = self._row(name)
            if row is None:
                raise ValueError("no such secret: %r" % name)
            if row["revoked_at"]:
                raise ValueError("secret %r is already revoked" % name)
            self._db.execute(
                "UPDATE secrets SET revoked_at = ?, revoked_by = ? "
                "WHERE name = ?", (_now_iso(), revoked_by, name))
            self._db.commit()
            receipt = self._audit("revoke", revoked_by, name, "revoke",
                                  True, "revoked by %s" % revoked_by)
        return {"name": name, "revoked": True, "receipt": receipt}

    def _list(self, params):
        agent_did = params.get("agent_did")
        with self._lock:
            cur = self._db.execute(
                "SELECT name, owner, allowed_agents, expires_at, budget, "
                "uses_left, created_at, revoked_at FROM secrets ORDER BY name")
            out = []
            for r in cur.fetchall():
                allowed = json.loads(r[2])
                # An agent sees only secrets it owns or may use.
                if agent_did and agent_did != KERNEL \
                        and agent_did != r[1] and agent_did not in allowed:
                    continue
                out.append({
                    "name": r[0], "owner": r[1], "expires_at": r[3],
                    "budget": r[4], "uses_left": r[5],
                    "revoked": bool(r[7]),
                })
        return out

    def _audit_list(self, params):
        limit = int(params.get("limit") or 50)
        limit = max(1, min(limit, 500))
        if not os.path.exists(self.chain_path):
            return []
        verdict = chainlog.verify_log(self.chain_path)
        entries = []
        with open(self.chain_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    entries.append(json.loads(line))
        entries.reverse()
        return entries[:limit]


def main():
    ap = argparse.ArgumentParser(description="Axiom secrets vault")
    ap.add_argument("--config", default=None)
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--socket", default=None)
    ap.add_argument("--cap-socket", default=None)
    args = ap.parse_args()

    passphrase = os.environ.get(PASSPHRASE_ENV)
    if not passphrase:
        print("refusing to start: set %s" % PASSPHRASE_ENV, file=sys.stderr)
        return 1
    base = None
    cfg = {}
    if args.config:
        import yaml
        with open(args.config) as f:
            cfg = yaml.safe_load(f) or {}
        base = os.path.dirname(os.path.abspath(args.config))
    data_dir = args.data_dir or os.path.join(
        base or ".", "data", "secretd")
    sock = args.socket or os.path.join(
        base or ".",
        (cfg.get("services") or {}).get("secretd", {}).get(
            "socket", "secretd.sock"))
    SecretService(sock, data_dir, passphrase,
                  cap_sock=args.cap_socket).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

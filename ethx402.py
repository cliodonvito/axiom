#!/usr/bin/env python3
"""ethx402.py — pure-stdlib Ethereum signing + x402 v2 payer primitives.

No new dependencies: the Axiom repo is stdlib-only (hashlib, hmac,
json, sqlite3) and this module keeps it that way. Everything Ethereum
needs that the stdlib does not have is implemented here, in the open,
and checked byte-for-byte against pinned vectors in x402_vectors.json
(generated 2026-12-02 with eth-account 0.14.0 as a test oracle only;
eth-account is NEVER a runtime dependency):

  * Keccak-256 (the Ethereum hash — NOT NIST SHA-3; hashlib's
    sha3_256 differs by padding and would sign the wrong digest).
  * secp256k1 ECDSA: sign (RFC 6979 deterministic k, low-s) and
    ecrecover, plus private-key -> address derivation (EIP-55).
  * EIP-712: domain separator and struct hash for USDC
    TransferWithAuthorization (EIP-3009), and the final digest.
  * x402 v2 "exact" payment payloads: build, and validate against a
    set of payment requirements — before anything is submitted.

Constants (pinned from the spec and Circle's own address list,
checked 2026-12-02):
  network  eip155:8453 (Base mainnet), chainId 8453
  asset    0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 (native USDC, Base)
  domain   name "USD Coin", version "2", verifyingContract = asset
  timeout  validBefore = now + 300s (matches maxTimeoutSeconds 300)

A private key is 32 bytes. This module never stores one: signing
takes the key as an argument and the caller (secretd) is the only
place a key ever lives. Nothing in this module writes a key to disk,
a log, or a receipt.
"""

import hashlib
import hmac as hmac_mod
import json
import secrets
import time

# ---------------------------------------------------------------- x402

X402_VERSION = 2
SCHEME = "exact"
NETWORK = "eip155:8453"
CHAIN_ID = 8453
USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_NAME = "USD Coin"
USDC_VERSION = "2"
USDC_DECIMALS = 6
MAX_TIMEOUT_SECONDS = 300

TRANSFER_TYPE = (
    "TransferWithAuthorization(address from,address to,uint256 value,"
    "uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)
DOMAIN_TYPE = (
    "EIP712Domain(string name,string version,uint256 chainId,"
    "address verifyingContract)"
)

# ---------------------------------------------------------------- Keccak-256

# Keccak-f[1600] round constants and rotation offsets (FIPS 202).
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_R = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f(state):
    """Keccak-f[1600] on 25 lanes (list of 25 ints)."""
    for rc in _RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
             ^ state[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for y in range(0, 25, 5):
                state[y + x] ^= d
        # Rho and Pi: B[y, 2x+3y] = ROT(A[x, y], r[x, y]) — the
        # destination lane is column y, row (2x+3y)%5, i.e. flat
        # index y + 5*((2x+3y)%5). (Getting the two coordinates the
        # wrong way round silently hashes to the wrong digest.)
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(
                    state[x + 5 * y], _R[x][y])
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        # Iota
        state[0] ^= rc
    return state


def keccak256(data):
    """Keccak-256 (Ethereum's hash). data is bytes; returns bytes.

    Padding is the Keccak pad10*1 with domain suffix 0x01 — NOT the
    NIST SHA-3 suffix 0x06. hashlib.sha3_256 would give a different
    (wrong, for Ethereum) answer; verified against the pinned vectors.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("keccak256 takes bytes")
    rate = 136  # bytes (1088 bits) for Keccak-256
    state = [0] * 25
    buf = bytearray(data)
    # Absorb full blocks.
    while len(buf) >= rate:
        block = buf[:rate]
        del buf[:rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    # Pad the last block: 0x01 ... 0x80.
    buf.append(0x01)
    while len(buf) < rate:
        buf.append(0x00)
    buf[-1] |= 0x80
    for i in range(rate // 8):
        state[i] ^= int.from_bytes(buf[i * 8:(i + 1) * 8], "little")
    _keccak_f(state)
    out = b"".join(
        state[i].to_bytes(8, "little") for i in range(32 // 8))
    return out


# ---------------------------------------------------------------- secp256k1

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)


def _inv(a, m):
    return pow(a % m, m - 2, m)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1, _P) % _P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k, point=_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _rfc6979_k(priv, digest):
    """Deterministic nonce, RFC 6979 with HMAC-SHA256."""
    x = priv.to_bytes(32, "big")
    h1 = bytes(((digest[i] if i < len(digest) else 0)
                for i in range(32)))
    # RFC 6979 §3.2: reduce the hash mod n (bits2octets).
    h1_int = int.from_bytes(digest, "big")
    if h1_int >= _N:
        h1_int -= _N
    h1 = h1_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def parse_private_key(value):
    """Parse a stored private key: 32 raw bytes, or a 0x-hex string.

    The vault stores keys as hex strings; this is the one place that
    decoding happens. Raises ValueError on anything else.
    """
    if isinstance(value, (bytes, bytearray)):
        key = bytes(value)
    elif isinstance(value, str):
        text = value.strip()
        if text.startswith("0x"):
            text = text[2:]
        try:
            key = bytes.fromhex(text)
        except ValueError:
            raise ValueError("private key is not valid hex")
    else:
        raise ValueError("private key must be bytes or a hex string")
    if len(key) != 32:
        raise ValueError("private key is not 32 bytes")
    return key


def private_to_address(priv):
    """Ethereum address (EIP-55 checksummed) for a 32-byte/int key."""
    if isinstance(priv, (bytes, bytearray)):
        priv = int.from_bytes(priv, "big")
    if not 1 <= priv < _N:
        raise ValueError("private key out of range")
    x, y = _point_mul(priv)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    addr = keccak256(pub)[-20:]
    return to_checksum_address("0x" + addr.hex())


def to_checksum_address(address):
    """EIP-55 checksum. Input '0x' + 40 hex chars (any case)."""
    if not isinstance(address, str) or not address.startswith("0x") \
            or len(address) != 42:
        raise ValueError("address must be 0x + 40 hex chars")
    low = address[2:].lower()
    h = keccak256(low.encode("ascii")).hex()
    out = "0x"
    for i, ch in enumerate(low):
        out += ch.upper() if int(h[i], 16) >= 8 else ch
    return out


def _sign_digest(priv, digest):
    """ECDSA sign of a 32-byte digest. Returns (r, s, v); low-s."""
    if isinstance(priv, (bytes, bytearray)):
        priv = int.from_bytes(priv, "big")
    if not 1 <= priv < _N:
        raise ValueError("private key out of range")
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(priv, digest)
    r_point = _point_mul(k)
    r = r_point[0] % _N
    if r == 0:
        raise ValueError("unlucky nonce (r == 0)")
    s = (_inv(k, _N) * (z + r * priv)) % _N
    if s == 0:
        raise ValueError("unlucky nonce (s == 0)")
    # Low-s normalization (what every Ethereum signer does): if s is
    # in the upper half, flip it and flip the recovery bit.
    recid = (r_point[1] & 1)
    if s > _N // 2:
        s = _N - s
        recid ^= 1
    return r, s, 27 + recid


def ecrecover(digest, signature):
    """Recover the signer address from a 65-byte (r||s||v) signature.

    Returns the EIP-55 checksummed address, or raises ValueError.
    """
    if len(signature) != 65:
        raise ValueError("signature must be 65 bytes")
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    if v in (27, 28):
        recid = v - 27
    elif v in (0, 1):
        recid = v
    else:
        raise ValueError("bad recovery id v=%d" % v)
    if not 1 <= r < _N or not 1 <= s < _N:
        raise ValueError("signature r/s out of range")
    z = int.from_bytes(digest, "big")
    # R = r*G with the parity from recid; R = (x, y) where x = r and
    # y is chosen by recid. Then Q = r^-1 (sR - zG).
    x = r
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y & 1) != recid:
        y = _P - y
    r_point = (x, y)
    r_inv = _inv(r, _N)
    q = _point_add(
        _point_mul((s * r_inv) % _N, r_point),
        _point_mul((_N - z * r_inv % _N) % _N))
    if q is None:
        raise ValueError("recovery produced the point at infinity")
    pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    addr = keccak256(pub)[-20:]
    return to_checksum_address("0x" + addr.hex())


# ---------------------------------------------------------------- EIP-712

def _uint256(value):
    # Accepts an int or a decimal string: the x402 wire shape carries
    # value as a string ("2000000"), while the pinned oracle vectors
    # carry it as an int. Both encode identically.
    if isinstance(value, str):
        if not value.isdigit():
            raise ValueError("uint256 needs an integer, got %r" % (value,))
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < 0 or value >= (1 << 256):
        raise ValueError("uint256 out of range: %r" % (value,))
    return value.to_bytes(32, "big")


def _address_bytes(address):
    if not isinstance(address, str) or not address.startswith("0x") \
            or len(address) != 42:
        raise ValueError("address must be 0x + 40 hex chars: %r" % (address,))
    return bytes.fromhex(address[2:].lower()).rjust(32, b"\x00")


def _bytes32(value):
    if isinstance(value, str):
        if not value.startswith("0x") or len(value) != 66:
            raise ValueError("bytes32 must be 0x + 64 hex chars")
        return bytes.fromhex(value[2:])
    if isinstance(value, (bytes, bytearray)) and len(value) == 32:
        return bytes(value)
    raise ValueError("bytes32 must be 0x hex or 32 bytes")


def domain_separator(chain_id=CHAIN_ID, verifying_contract=USDC_BASE,
                     name=USDC_NAME, version=USDC_VERSION):
    """EIP-712 domain separator for USDC on a chain."""
    type_hash = keccak256(DOMAIN_TYPE.encode("ascii"))
    return keccak256(
        type_hash
        + keccak256(name.encode("utf-8"))
        + keccak256(version.encode("utf-8"))
        + _uint256(chain_id)
        + _address_bytes(verifying_contract)
    )


def transfer_struct_hash(authorization):
    """EIP-712 struct hash for one TransferWithAuthorization."""
    type_hash = keccak256(TRANSFER_TYPE.encode("ascii"))
    return keccak256(
        type_hash
        + _address_bytes(authorization["from"])
        + _address_bytes(authorization["to"])
        + _uint256(authorization["value"])
        + _uint256(authorization["validAfter"])
        + _uint256(authorization["validBefore"])
        + _bytes32(authorization["nonce"])
    )


def eip712_digest(authorization, chain_id=CHAIN_ID,
                  verifying_contract=USDC_BASE):
    """The 32-byte digest a payer signs: keccak(0x1901 || domain || struct)."""
    return keccak256(
        b"\x19\x01"
        + domain_separator(chain_id, verifying_contract)
        + transfer_struct_hash(authorization)
    )


def sign_authorization(priv, authorization, chain_id=CHAIN_ID,
                       verifying_contract=USDC_BASE):
    """Sign one EIP-3009 authorization. Returns the 65-byte signature.

    The private key is used here and never stored or returned.
    """
    digest = eip712_digest(authorization, chain_id, verifying_contract)
    r, s, v = _sign_digest(priv, digest)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


# ---------------------------------------------------------------- x402 v2

def new_nonce():
    """Fresh 32-byte nonce, 0x-hex. One nonce, one payment, ever."""
    return "0x" + secrets.token_hex(32)


def build_authorization(from_addr, to_addr, value, valid_before=None,
                        valid_after=0, nonce=None, now=None):
    """One EIP-3009 authorization dict (all values JSON-safe).

    value is atomic units (USDC has 6 decimals: 20000 = $0.02).
    validBefore defaults to now + MAX_TIMEOUT_SECONDS, matching the
    maxTimeoutSeconds the requirements advertise.
    """
    if now is None:
        now = int(time.time())
    if valid_before is None:
        valid_before = now + MAX_TIMEOUT_SECONDS
    return {
        "from": to_checksum_address(from_addr),
        "to": to_checksum_address(to_addr),
        "value": str(int(value)),
        "validAfter": str(int(valid_after)),
        "validBefore": str(int(valid_before)),
        "nonce": nonce or new_nonce(),
    }


def requirements_for_pay(to_addr, amount_atomic, resource="",
                         description=""):
    """Payment requirements for one exact/USDC payment on Base.

    Mirrors the shape DeepSearch Pro publishes (deepsearch_pro.py):
    scheme exact, network eip155:8453, amount in atomic units as a
    string, payTo, asset, maxTimeoutSeconds 300, extra name/version.
    """
    return {
        "scheme": SCHEME,
        "network": NETWORK,
        "amount": str(int(amount_atomic)),
        "resource": resource,
        "description": description or "USDC payment on Base via x402.",
        "mimeType": "application/json",
        "payTo": to_checksum_address(to_addr),
        "maxTimeoutSeconds": MAX_TIMEOUT_SECONDS,
        "asset": USDC_BASE,
        "extra": {"name": USDC_NAME, "version": USDC_VERSION},
    }


def build_payment_payload(signature, authorization):
    """The x402 v2 payment payload (what goes in the X-PAYMENT /
    PAYMENT-SIGNATURE header, base64 JSON)."""
    if isinstance(signature, (bytes, bytearray)):
        signature = "0x" + bytes(signature).hex()
    return {
        "x402Version": X402_VERSION,
        "scheme": SCHEME,
        "network": NETWORK,
        "payload": {
            "signature": signature,
            "authorization": {
                "from": authorization["from"],
                "to": authorization["to"],
                "value": str(authorization["value"]),
                "validAfter": str(authorization["validAfter"]),
                "validBefore": str(authorization["validBefore"]),
                "nonce": authorization["nonce"],
            },
        },
    }


def facilitator_body(payment_payload, requirements):
    """The POST body for the facilitator's /verify and /settle.

    Same shape DeepSearch Pro uses against the PayAI facilitator:
    {x402Version, paymentPayload, paymentRequirements}.
    """
    return {
        "x402Version": X402_VERSION,
        "paymentPayload": payment_payload,
        "paymentRequirements": requirements,
    }


def validate_against_requirements(requirements, authorization,
                                  signature=None, now=None):
    """Check an authorization against the requirements BEFORE it is
    submitted. Returns (ok, reason). Anything wrong is refused here,
    so a tampered payment never reaches a facilitator.

    Checks: network + asset + scheme match; to == payTo; value ==
    amount exactly (no overpay, no underpay); validAfter <= now <
    validBefore; validBefore within maxTimeoutSeconds of now; nonce
    is 32 bytes; from is a well-formed address; if a signature is
    supplied, it must recover to `from`.
    """
    if now is None:
        now = int(time.time())
    if requirements.get("scheme") != SCHEME:
        return False, "scheme is not %r" % SCHEME
    if requirements.get("network") != NETWORK:
        return False, "network is not %r" % NETWORK
    if requirements.get("asset", "").lower() != USDC_BASE.lower():
        return False, "asset is not Base USDC"
    try:
        to = to_checksum_address(authorization["to"])
        frm = to_checksum_address(authorization["from"])
    except ValueError as exc:
        return False, "bad address: %s" % exc
    if to != to_checksum_address(requirements["payTo"]):
        return False, "recipient %s is not payTo %s" % (
            to, requirements["payTo"])
    if str(authorization["value"]) != str(requirements["amount"]):
        return False, "value %s does not equal required amount %s" % (
            authorization["value"], requirements["amount"])
    try:
        valid_after = int(authorization["validAfter"])
        valid_before = int(authorization["validBefore"])
    except (KeyError, TypeError, ValueError):
        return False, "validAfter/validBefore must be integers"
    if not valid_after <= now < valid_before:
        return False, "authorization is not in its validity window"
    if valid_before - now > MAX_TIMEOUT_SECONDS:
        return False, "validBefore is more than %ds out" % (
            MAX_TIMEOUT_SECONDS,)
    try:
        nonce = _bytes32(authorization["nonce"])
    except ValueError as exc:
        return False, "bad nonce: %s" % exc
    if len(nonce) != 32:
        return False, "nonce is not 32 bytes"
    if signature is not None:
        try:
            sig = bytes.fromhex(signature[2:]) \
                if isinstance(signature, str) and signature.startswith("0x") \
                else bytes(signature)
            recovered = ecrecover(eip712_digest(authorization), sig)
        except (ValueError, TypeError) as exc:
            return False, "signature does not recover: %s" % exc
        if recovered != frm:
            return False, "signature recovers to %s, not payer %s" % (
                recovered, frm)
    return True, "ok"


def check_vectors(path=None):
    """Self-test against the pinned oracle vectors.

    Returns a list of (name, ok, detail). Raises nothing; a failed
    check is a failed entry, so the caller can print them all.
    """
    import os
    if path is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "x402_vectors.json")
    with open(path, encoding="utf-8") as f:
        vectors = json.load(f)
    out = []

    def check(name, ok, detail=""):
        out.append((name, bool(ok), detail))

    for text, expect in vectors["keccak_vectors"].items():
        got = keccak256(text.encode("utf-8")).hex()
        check("keccak256(%r)" % text, got == expect,
              "got %s" % got if got != expect else "")
    buyer_key = bytes.fromhex(vectors["buyer_key"][2:])
    check("buyer address from key",
          private_to_address(buyer_key) == vectors["buyer_address"],
          private_to_address(buyer_key))
    researcher_key = bytes.fromhex(vectors["researcher_key"][2:])
    check("researcher address from key",
          private_to_address(researcher_key) == vectors["researcher_address"],
          private_to_address(researcher_key))
    for vec in vectors["eip712_vectors"]:
        msg = vec["message"]
        auth = {
            "from": msg["from"], "to": msg["to"],
            "value": msg["value"], "validAfter": msg["validAfter"],
            "validBefore": msg["validBefore"], "nonce": msg["nonce"],
        }
        got_sep = domain_separator().hex()
        check("%s domain separator" % vec["name"],
              "0x" + got_sep == vec["domain_separator"].lower(),
              "got 0x%s" % got_sep)
        got_struct = transfer_struct_hash(auth).hex()
        check("%s struct hash" % vec["name"],
              "0x" + got_struct == vec["struct_hash"].lower(),
              "got 0x%s" % got_struct)
        got_digest = eip712_digest(auth).hex()
        check("%s digest" % vec["name"],
              "0x" + got_digest == vec["digest"].lower(),
              "got 0x%s" % got_digest)
        got_sig = sign_authorization(buyer_key, auth).hex()
        check("%s signature (byte-for-byte vs oracle)" % vec["name"],
              "0x" + got_sig == vec["signature"].lower(),
              "got 0x%s" % got_sig)
        rec = ecrecover(bytes.fromhex(got_digest),
                        bytes.fromhex(got_sig))
        check("%s ecrecover == signer" % vec["name"],
              rec == vec["signer"], rec)
    return out


if __name__ == "__main__":
    results = check_vectors()
    failed = 0
    for name, ok, detail in results:
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                             (" — " + detail) if detail and not ok else ""))
        if not ok:
            failed += 1
    print("%d/%d vector checks passed" % (len(results) - failed,
                                          len(results)))
    raise SystemExit(0 if failed == 0 else 1)

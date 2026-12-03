#!/usr/bin/env python3
"""walletd_x402.py — Axiom's x402 payer: one call pays, the kernel
does the rest.

The agent's side is a single call (walletd `pay` or `release`). Behind
it, this module does everything, in order, and refuses loudly at the
first thing that is wrong:

  1. Build the payment requirements from the job (or the direct-pay
     call): exact USDC on Base, amount in atomic units, payTo.
  2. Build the EIP-3009 authorization (fresh nonce, validAfter 0,
     validBefore now + 300s).
  3. Validate the authorization against the requirements LOCALLY
     (wrong amount, wrong recipient, bad window, bad nonce — refused
     here, before anything is signed or submitted).
  4. Ask secretd to sign it. secretd holds the key; this module never
     sees it, never stores it, never logs it. The signature comes
     back; the key does not.
  5. Validate the signature recovers to the payer, locally.
  6. Facilitator /verify, then /settle. A failed verify means no
     settle — nothing moves.
  7. Return the settlement receipt (tx hash, payer, amounts). The
     caller (walletd) writes the receipt to its ledger + chain.

What this module NEVER logs: the signature, the private key. The
chain carries the settlement receipt — who, whom, how much, tx hash,
nonce — and never the signature: an authorization + signature pair
that has not settled yet is still spendable by anyone who holds it,
so it must never be written anywhere the agent can read.

Facilitator client: plain urllib POSTs, same shape DeepSearch Pro
uses against the PayAI facilitator ({x402Version, paymentPayload,
paymentRequirements} to /verify and /settle). The facilitator URL is
injected — staging points it at the mock, live at PayAI.
"""

import json
import os
import urllib.error
import urllib.request

import ethx402
from axclient import call as ax_call


class VaultSigner:
    """The payer's signer interface, spoken over the secretd wire.

    address() learns a payer's EVM address from the vault (metadata,
    not the key). sign() asks the vault to EIP-712-sign one
    authorization. The key never passes through this object, this
    module, or walletd — only the signature comes back.
    """

    def __init__(self, secretd_sock):
        self.sock = secretd_sock

    def address(self, secret_name, agent_did):
        return ax_call(self.sock, "address",
                       {"name": secret_name, "agent_did": agent_did})

    def sign(self, authorization, secret_name, agent_did):
        return ax_call(self.sock, "use", {
            "name": secret_name, "agent_did": agent_did,
            "operation": "eip712_sign",
            "payload": {"authorization": authorization},
        })


class FacilitatorError(ValueError):
    """The facilitator refused, or could not be reached."""


class FacilitatorClient:
    """Minimal client for the facilitator's /verify and /settle."""

    def __init__(self, base_url, timeout=20.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _post(self, endpoint, body):
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + endpoint, data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            except Exception:
                return exc.code, {"error": "facilitator HTTP %d" % exc.code}
        except Exception as exc:  # noqa: BLE001 — unreachable facilitator
            return 0, {"error": "facilitator unreachable: %s" % exc}

    def verify(self, payment_payload, requirements):
        status, body = self._post(
            "/verify", ethx402.facilitator_body(payment_payload, requirements))
        if status != 200 or not body.get("isValid"):
            reason = body.get("invalidReason") or body.get("error") \
                or "verify failed (HTTP %s)" % status
            raise FacilitatorError("verify refused: %s" % reason)
        return body

    def settle(self, payment_payload, requirements):
        status, body = self._post(
            "/settle", ethx402.facilitator_body(payment_payload, requirements))
        if status != 200 or not body.get("success"):
            reason = body.get("errorReason") or body.get("error") \
                or "settle failed (HTTP %s)" % status
            raise FacilitatorError("settle refused: %s" % reason)
        return body


class X402Payer:
    """Pays USDC on Base through a facilitator, with secretd signing.

    signer: an object with sign(authorization, secret_name, agent_did)
        -> {"signature": "0x...", "address": "0x..."} and
        address(secret_name, agent_did) -> {"address": "0x...",
        "owner": did}. In production that object is the secretd wire
        client; in staging it is the mock secretd. Either way the key
        never passes through this module.
    """

    def __init__(self, facilitator_url, signer):
        self.facilitator = FacilitatorClient(facilitator_url)
        self.signer = signer

    def pay_one(self, from_secret, from_did, to_addr, amount_atomic,
                job_id="", kind="pay", memo=""):
        """One x402 payment. Returns the settlement receipt dict.

        from_secret: the secretd secret name holding the payer's key.
        from_did: the payer's Axiom DID (secretd authorizes on it).
        to_addr: the recipient's EVM address (0x...).
        amount_atomic: integer atomic units (USDC, 6 decimals).
        Raises ValueError (refused) or FacilitatorError (not settled).
        Nothing is recorded as settled unless /settle succeeds.
        """
        if not isinstance(amount_atomic, int) or isinstance(amount_atomic, bool) \
                or amount_atomic <= 0:
            raise ValueError("amount must be a positive integer (atomic USDC)")
        to_addr = ethx402.to_checksum_address(to_addr)
        # 1. The payer's address comes from the vault, not the caller:
        #    the caller names a secret, the vault says whose key it is.
        addr = self.signer.address(from_secret, from_did)
        from_addr = ethx402.to_checksum_address(addr["address"])
        # 2. Requirements + authorization, from the same numbers.
        requirements = ethx402.requirements_for_pay(
            to_addr, amount_atomic,
            resource=("axiom:job:%s" % job_id) if job_id else "axiom:pay",
            description=("Axiom %s payment (job %s)"
                         % (kind, job_id)) if job_id
                        else "Axiom direct payment.")
        authorization = ethx402.build_authorization(
            from_addr, to_addr, amount_atomic)
        # 3. Local validation BEFORE signing: a tampered payment is
        #    refused here and never reaches the vault or the chain.
        ok, reason = ethx402.validate_against_requirements(
            requirements, authorization)
        if not ok:
            raise ValueError("payment refused before signing: %s" % reason)
        # 4. The vault signs. The key never leaves secretd.
        signed = self.signer.sign(authorization, from_secret, from_did)
        signature = signed["signature"]
        if signed.get("address") and ethx402.to_checksum_address(
                signed["address"]) != from_addr:
            raise ValueError(
                "vault signed as %s, expected payer %s"
                % (signed["address"], from_addr))
        # 5. The signature must recover to the payer, checked locally.
        ok, reason = ethx402.validate_against_requirements(
            requirements, authorization, signature)
        if not ok:
            raise ValueError("payment refused after signing: %s" % reason)
        payload = ethx402.build_payment_payload(signature, authorization)
        # 6. Facilitator verify, then settle. Verify failing means
        #    settle is never attempted.
        self.facilitator.verify(payload, requirements)
        settled = self.facilitator.settle(payload, requirements)
        # 7. Receipt. No signature, no key — only what the chain may
        #    carry: who, whom, how much, tx hash, nonce.
        return {
            "job_id": job_id,
            "kind": kind,
            "from": from_addr,
            "to": to_addr,
            "amount": amount_atomic,
            "tx_hash": settled.get("transaction"),
            "network": settled.get("network") or ethx402.NETWORK,
            "payer": settled.get("payer") or from_addr,
            "nonce": authorization["nonce"],
            "memo": memo,
        }

#!/usr/bin/env python3
"""agent_common.py — shared wire helpers for the demo agents.

Both demo agents (researcher, verifier) are separate processes that
talk to the Axiom stack only through the published wire APIs: idd for
signing, busd for messages and the task board, memd for memory, capd
for capability checks, walletd for escrow. Nothing here reaches into
a service's database or files, except the one honestly-labelled
stand-in: reading the saved EDGAR fixture file, which stands in for
the paid filings API call that toold will serve in the live version.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from axclient import call  # noqa: E402


class Agent:
    """One demo agent: a name, a DID, and the stack's socket paths."""

    def __init__(self, name, stack_dir):
        self.name = name
        self.stack_dir = stack_dir
        self.run_dir = os.path.join(stack_dir, "run")
        with open(os.path.join(self.run_dir, "seed.json")) as f:
            seeds = json.load(f)
        self.did = seeds[name]
        self.sock = lambda n: os.path.join(self.run_dir, n + ".sock")
        self.cap = lambda m, p: call(self.sock("capd"), m, p)
        self.idd = lambda m, p: call(self.sock("idd"), m, p)
        self.bus = lambda m, p: call(self.sock("busd"), m, p)
        self.mem = lambda m, p: call(self.sock("memd"), m, p)
        self.wallet = lambda m, p: call(self.sock("walletd"), m, p)

    def sign(self, topic, message):
        return self.idd("sign", {"name": self.name,
                                 "message": topic + "\n" + message})["signature"]

    def publish(self, topic, message):
        return self.bus("publish", {
            "topic": topic, "sender_did": self.did,
            "message": message, "signature": self.sign(topic, message)})

    def poll(self, topic, since=0):
        return self.bus("poll", {"topic": topic, "since": since,
                                 "agent_did": self.did})

    def check_cap(self, capability, resource="*"):
        """Ask capd whether this agent holds a capability.

        Returns the capd answer dict. The kernel is the authority:
        the agent never decides for itself that it is allowed.
        """
        return self.cap("check", {"agent_did": self.did,
                                  "capability": capability,
                                  "resource": resource})

    def fetch_edgar_fixture(self, fixture_path):
        """STAND-IN for the paid filings call (toold, not built yet).

        The agent checks its tool.fetch grant with capd first and
        refuses to read the fixture without it. In the live version
        this function becomes a toold call that fetches EDGAR through
        the paid filings API; the grant check moves server-side into
        toold, and this file read disappears.
        """
        verdict = self.check_cap("tool.fetch", "edgar.fixture")
        if not verdict.get("allowed"):
            raise PermissionError(
                "tool.fetch denied for edgar.fixture: %s"
                % verdict.get("reason"))
        with open(fixture_path, encoding="utf-8") as f:
            return json.load(f)


def fail(msg):
    print("AGENT FAIL: %s" % msg, file=sys.stderr)
    sys.exit(1)

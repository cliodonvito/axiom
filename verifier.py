#!/usr/bin/env python3
"""verifier.py — the demo's verifier agent (role B).

Flow, all through the wire APIs and nothing else:
  1. Poll the bus topic swarm.dossier for the researcher's draft.
  2. Read the draft from memory (mem.get on the draft's entry id —
     needs mem.read on kind "dossier").
  3. INDEPENDENTLY re-fetch the filings (same stand-in fixture, gated
     on the verifier's own tool.fetch grant) and recompute every
     number from scratch: form sum, month subtotals, 8-K count and
     item instances (recounted from the 21 raw 8-K rows), financial
     figures, derived margins. The verifier never trusts the draft's
     arithmetic — it redoes it.
  4. Compare: every check must hold for a PASS. Any mismatch is a
     FAIL with the discrepancies listed as proof lines.
  5. Post the verdict to the bus, write it to memory (kind
     "verdict"), record it with walletd, then release the escrow on
     PASS or refund it on FAIL.

Usage:
  python3 verifier.py --stack <stack-dir> --job <job-id> \\
      --fixture <edgar_fixture.json>
Prints the verdict and the walletd settlement; exit 0 on a completed
verification (PASS or FAIL both complete — the outcome is in the
verdict), nonzero only on a refusal or an error.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent_common import Agent, fail  # noqa: E402

TOPIC = "swarm.dossier"


def recompute(fixture):
    """Redo every number from the fixture. Returns (checks, failures).

    checks: list of (name, expected, got) proof lines.
    failures: the subset that did not hold.
    """
    checks = []

    def add(name, expected, got):
        checks.append((name, expected, got))
        if expected != got:
            failures.append(
                "%s: expected %s, got %s" % (name, expected, got))

    forms = fixture["forms"]
    m25, m26 = fixture["months_2025"], fixture["months_2026"]
    items = fixture["eight_k_items"]
    fy25, fy26 = fixture["fy2025"], fixture["fy2026"]
    failures = []
    add("form tallies sum to period total",
        fixture["total_filings"], sum(forms.values()))
    add("2025 month subtotal", 96, sum(m25.values()))
    add("2026 month subtotal", 83, sum(m26.values()))
    add("month subtotals sum to period total",
        fixture["total_filings"],
        sum(m25.values()) + sum(m26.values()))
    # Recount the 8-Ks from the raw rows, not from the tallies.
    recount = {}
    for row in fixture["eight_k"]:
        for item in row["items"]:
            recount[item] = recount.get(item, 0) + 1
    add("8-K filings counted from raw rows", 21, len(fixture["eight_k"]))
    add("8-K item instances recounted from raw rows", 40,
        sum(recount.values()))
    for item, count in sorted(items.items()):
        add("8-K item %s recount" % item, count, recount.get(item, 0))
    add("FY2026 revenue", 303154000000, fy26["revenue"])
    add("FY2026 net income", 9226000000, fy26["net_income"])
    add("FY2025 revenue", 275235000000, fy25["revenue"])
    add("FY2025 net income", 8099000000, fy25["net_income"])
    add("net margin FY2026 (rounded)", 0.0304,
        round(fy26["net_income"] / fy26["revenue"], 4))
    add("net margin FY2025 (rounded)", 0.0294,
        round(fy25["net_income"] / fy25["revenue"], 4))
    add("latest-10 list length", 10, len(fixture["latest_10"]))
    return checks, failures


def main():
    ap = argparse.ArgumentParser(description="Axiom demo verifier agent")
    ap.add_argument("--stack", required=True)
    ap.add_argument("--job", required=True)
    ap.add_argument("--fixture", required=True)
    args = ap.parse_args()

    agent = Agent("verifier", args.stack)

    # 1. Find the draft on the bus.
    msgs = agent.poll(TOPIC, since=0)
    if isinstance(msgs, dict):
        fail("bus.poll denied: %s" % msgs.get("reason"))
    drafts = [json.loads(m["message"]) for m in msgs
              if json.loads(m["message"]).get("job_id") == args.job
              and "mem_entry" in json.loads(m["message"])]
    if not drafts:
        fail("no draft on %s for job %s" % (TOPIC, args.job))
    draft = drafts[-1]
    print("verifier: draft found (mem entry %s)" % draft["mem_entry"])

    # 2. Read the draft from memory.
    entry = agent.mem("get", {"id": draft["mem_entry"], "agent_did": agent.did})
    if isinstance(entry, dict) and entry.get("allowed") is False:
        fail("mem.get denied: %s" % entry.get("reason"))
    claimed = json.loads(entry["content"])
    print("verifier: draft read from memory (entry %s)" % entry["id"])

    # 3. Independent re-fetch + recompute.
    try:
        fixture = agent.fetch_edgar_fixture(args.fixture)
    except PermissionError as exc:
        fail(str(exc))
    checks, failures = recompute(fixture)

    # 4. Compare the draft's numbers against the recomputation.
    draft_failures = []
    if claimed["total_filings"] != fixture["total_filings"]:
        draft_failures.append(
            "draft total %d != fixture total %d"
            % (claimed["total_filings"], fixture["total_filings"]))
    if claimed["forms"] != fixture["forms"]:
        draft_failures.append("draft form tallies differ from fixture")
    if claimed["months_2025_subtotal"] != 96:
        draft_failures.append(
            "draft 2025 subtotal %d != 96" % claimed["months_2025_subtotal"])
    if claimed["months_2026_subtotal"] != 83:
        draft_failures.append(
            "draft 2026 subtotal %d != 83" % claimed["months_2026_subtotal"])
    if claimed["eight_k_item_instances"] != 40:
        draft_failures.append(
            "draft 8-K item instances %d != 40"
            % claimed["eight_k_item_instances"])
    if claimed["fy2026"]["revenue"] != 303154000000:
        draft_failures.append("draft FY2026 revenue mismatch")
    if claimed["fy2026"]["net_income"] != 9226000000:
        draft_failures.append("draft FY2026 net income mismatch")
    if claimed["net_margin_2026"] != 0.0304:
        draft_failures.append("draft FY2026 net margin mismatch")
    all_failures = failures + draft_failures
    outcome = "FAIL" if all_failures else "PASS"
    proof_lines = ["%s: expected %s, got %s" % (n, e, g) for n, e, g in checks]
    if all_failures:
        proof_lines.append("DISCREPANCIES: " + "; ".join(all_failures))
    proof = " | ".join(proof_lines)
    print("verifier: %d checks recomputed, %d failures"
          % (len(checks), len(all_failures)))
    for line in proof_lines:
        print("  check: %s" % line)

    # 5. Verdict on the bus, in memory, in the ledger — then settle.
    verdict_text = json.dumps(
        {"job_id": args.job, "outcome": outcome, "proof": proof,
         "checks": len(checks), "failures": all_failures,
         "draft_summary": draft["summary"]}, sort_keys=True)
    pub = agent.publish(TOPIC, verdict_text)
    if isinstance(pub, dict) and pub.get("allowed") is False:
        fail("bus.publish denied: %s" % pub.get("reason"))
    print("verifier: verdict %s posted to %s (seq %s)"
          % (outcome, TOPIC, pub.get("seq")))
    entry = agent.mem("append", {
        "agent_did": agent.did, "kind": "verdict",
        "content": verdict_text, "tags": ["verdict", args.job]})
    if isinstance(entry, dict) and entry.get("allowed") is False:
        fail("mem.append denied: %s" % entry.get("reason"))
    print("verifier: verdict written to memory, entry %d" % entry["id"])
    print("VERDICT_MEM_ENTRY=%d" % entry["id"])
    rec = agent.wallet("verdict", {
        "job_id": args.job, "outcome": outcome, "proof": proof,
        "agent_did": agent.did})
    if isinstance(rec, dict) and rec.get("allowed") is False:
        fail("wallet.verdict denied: %s" % rec.get("reason"))
    print("verifier: verdict %s recorded with walletd" % outcome)
    if outcome == "PASS":
        settled = agent.wallet("release", {"job_id": args.job,
                                           "agent_did": agent.did})
    else:
        settled = agent.wallet("refund", {"job_id": args.job,
                                          "agent_did": agent.did})
    if isinstance(settled, dict) and settled.get("allowed") is False:
        fail("wallet settlement denied: %s" % settled.get("reason"))
    print("verifier: settlement %s" % json.dumps(settled, sort_keys=True))
    print("VERDICT=%s" % outcome)
    return 0


if __name__ == "__main__":
    sys.exit(main())

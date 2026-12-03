#!/usr/bin/env python3
"""researcher.py — the demo's researcher agent (role A).

Flow, all through the wire APIs and nothing else:
  1. List the bus task board for the open job, claim it.
  2. Fetch the filings (STAND-IN: the saved EDGAR fixture, gated on
     a tool.fetch grant checked with capd — see agent_common).
  3. Compute the dossier tallies from the fixture: form tallies,
     month tallies, 8-K item tallies, FY2025/FY2026 financials and
     derived ratios. --tamper makes it publish a WRONG total (178
     instead of 179) so the verifier has a real failure to catch.
  4. Write the dossier to memory (kind "dossier"), post the draft to
     the bus topic swarm.dossier, mark the task done with the summary.

Usage:
  python3 researcher.py --stack <stack-dir> --job <job-id> \\
      --fixture <edgar_fixture.json> [--tamper] [--fetch-only]
--fetch-only performs step 2 only and exits: the proof uses it for the
revoked-grant negative test (fetch must refuse without the grant).
Prints the memd entry id of the dossier on success; exit 0 on success,
nonzero with a plain message on any refusal or error.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent_common import Agent, fail  # noqa: E402

TOPIC = "swarm.dossier"


def compute_dossier(fixture, tamper=False):
    """Tally the dossier from the fixture. Returns (dossier_dict, text)."""
    forms = fixture["forms"]
    m25 = fixture["months_2025"]
    m26 = fixture["months_2026"]
    items = fixture["eight_k_items"]
    fy25, fy26 = fixture["fy2025"], fixture["fy2026"]
    total = sum(forms.values())
    sub25 = sum(m25.values())
    sub26 = sum(m26.values())
    item_instances = sum(items.values())
    net_margin_25 = fy25["net_income"] / fy25["revenue"]
    net_margin_26 = fy26["net_income"] / fy26["revenue"]
    op_margin_25 = fy25["operating_income"] / fy25["revenue"]
    op_margin_26 = fy26["operating_income"] / fy26["revenue"]
    if tamper:
        # A wrong total that no longer matches the form or month sums.
        total = 178
    dossier = {
        "company": fixture["company"],
        "period": fixture["period"],
        "total_filings": total,
        "forms": forms,
        "months_2025_subtotal": sub25,
        "months_2026_subtotal": sub26,
        "eight_k_count": fixture["eight_k_count"],
        "eight_k_items": items,
        "eight_k_item_instances": item_instances,
        "fy2025": fy25,
        "fy2026": fy26,
        "net_margin_2025": round(net_margin_25, 4),
        "net_margin_2026": round(net_margin_26, 4),
        "op_margin_2025": round(op_margin_25, 4),
        "op_margin_2026": round(op_margin_26, 4),
        "source": fixture["source"],
    }
    text = (
        "Costco dossier (%(start)s..%(end)s): %(total)d filings; "
        "forms sum %(total)d; months %(s25)d + %(s26)d = %(msum)d; "
        "8-K %(k8)d filings, %(inst)d item instances; "
        "FY2026 revenue $%(rev)d, net income $%(ni)d, "
        "net margin %(nm).2f%%."
        % {"start": fixture["period"]["start"], "end": fixture["period"]["end"],
           "total": total, "s25": sub25, "s26": sub26, "msum": sub25 + sub26,
           "k8": fixture["eight_k_count"], "inst": item_instances,
           "rev": fy26["revenue"], "ni": fy26["net_income"],
           "nm": net_margin_26 * 100})
    return dossier, text


def main():
    ap = argparse.ArgumentParser(description="Axiom demo researcher agent")
    ap.add_argument("--stack", required=True)
    ap.add_argument("--job", required=True)
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--fetch-only", action="store_true")
    args = ap.parse_args()

    agent = Agent("researcher", args.stack)
    try:
        fixture = agent.fetch_edgar_fixture(args.fixture)
    except PermissionError as exc:
        fail(str(exc))
    print("researcher: fixture fetched (tool.fetch held)")
    if args.fetch_only:
        print("researcher: fetch-only ok")
        return 0

    # 1. Claim the job from the task board.
    tasks = agent.bus("task_list", {"agent_did": agent.did, "status": "open"})
    if isinstance(tasks, dict):
        fail("task_list denied: %s" % tasks.get("reason"))
    mine = [t for t in tasks
            if json.loads(t["details"]).get("job_id") == args.job]
    if not mine:
        fail("no open task for job %s" % args.job)
    task = mine[0]
    claimed = agent.bus("task_claim", {"task_id": task["task_id"],
                                       "claimed_by": agent.did})
    if isinstance(claimed, dict) and claimed.get("allowed") is False:
        fail("task_claim denied: %s" % claimed.get("reason"))
    print("researcher: claimed task %d for job %s"
          % (task["task_id"], args.job))

    # 2-3. Compute the dossier.
    dossier, text = compute_dossier(fixture, tamper=args.tamper)

    # 4. Memory, bus, board — in that order.
    entry = agent.mem("append", {
        "agent_did": agent.did, "kind": "dossier",
        "content": json.dumps(dossier, sort_keys=True),
        "tags": ["dossier", args.job, "costco"]})
    if isinstance(entry, dict) and entry.get("allowed") is False:
        fail("mem.append denied: %s" % entry.get("reason"))
    entry_id = entry["id"]
    print("researcher: dossier written to memory, entry %d" % entry_id)
    draft = json.dumps({"job_id": args.job, "mem_entry": entry_id,
                        "summary": text}, sort_keys=True)
    pub = agent.publish(TOPIC, draft)
    if isinstance(pub, dict) and pub.get("allowed") is False:
        fail("bus.publish denied: %s" % pub.get("reason"))
    print("researcher: draft posted to %s (seq %s)" % (TOPIC, pub.get("seq")))
    done = agent.bus("task_done", {"task_id": task["task_id"],
                                   "done_by": agent.did, "result": text})
    if isinstance(done, dict) and done.get("allowed") is False:
        fail("task_done denied: %s" % done.get("reason"))
    print("researcher: task %d done" % task["task_id"])
    print("DOSSIER_MEM_ENTRY=%d" % entry_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())

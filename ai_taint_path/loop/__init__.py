"""The remediation loop: from a ranked fix to a verified, measured outcome.

The engine says what to fix. The loop turns that into work and checks it:

1. **Ticket** each fix in the plan, plus the next-biggest single fixes and any
   exposed secret, with owner, priority, SLA, evidence and the paths it cuts.
2. **Route** each step through the action policy (policy.py): automatic
   containment, a named approver, or the owner by hand.
3. **Rate confidence** that the exposure is real, from the evidence on hand,
   and show the reasons; a recorded test (BAS, pen test, AI red team) settles it.
4. **Track** what owners report (remediation_log.json), and **verify**: a
   ticket closes only when a rescan no longer detects the finding, and the
   paths are re-scored to measure the risk that fix actually removed.
5. **Measure** the outcome: exposure index claimed vs verified, time to
   verified fix, reopened tickets, SLA breaches, automatic actions.

Nothing here changes a score: the engine's numbers are the only numbers.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import date
from statistics import median

from ..engine import ScanResult, exposure_index, find_paths
from . import policy
from .explain import explain

PRIORITY_SLA = {"P1": 7, "P2": 14, "P3": 30}
MAX_TICKETS = 8
LEVELS = ("high", "medium", "low")


def _read(env, name: str) -> dict:
    f = env.path / name
    return json.loads(f.read_text()) if f.exists() else {}


def _days(a: str, b: str) -> int:
    return (date.fromisoformat(b) - date.fromisoformat(a)).days


def confidence(f: dict, paths: list[dict], nodes: dict) -> dict:
    """How sure we are, before any test, that this exposure can really be used. Rules, not a model."""
    reasons, points = [], 0
    intel = f.get("intel") or {}
    if intel.get("kev"):
        points += 2
        reasons.append("On the CISA KEV list: exploited in the wild")
    elif (intel.get("epss") or 0) >= 0.5:
        points += 1
        reasons.append(f"EPSS {intel['epss']:.2f}: likely to be exploited")
    if f.get("source") == "discovery":
        if f.get("severity") == "critical":
            points += 1
        reasons.append("Seen directly by discovery (config or read-only probe)")
    best = paths[0] if paths else None
    if best:
        entry = nodes.get(best["entry"], {}).get("entry_point")
        if entry == "internet":
            points += 1
            reasons.append("Its worst path starts on the internet")
        else:
            reasons.append("Its worst path needs a user to open or click something")
        inferred = sum(1 for s in best["steps"] if s["origin"] == "discovery")
        if inferred:
            points -= 1 if inferred > 2 else 0
            reasons.append(f"{inferred} of {len(best['steps'])} hops on that path come from discovery, not a network map")
    else:
        points -= 2
        reasons.append("On no ranked attack path")
    level = "high" if points >= 3 else "medium" if points >= 1 else "low"
    return {"level": level, "reasons": reasons}


def build_loop(r: ScanResult, report: dict, *, writer=None) -> dict:
    env = r.env
    tests = {t["finding"]: t for t in _read(env, "validation.json").get("tests", [])}
    log = _read(env, "remediation_log.json")
    events: dict[str, list[dict]] = {}
    for ev in log.get("events", []):
        events.setdefault(ev["finding"], []).append(ev)
    opened = log.get("opened") or report["generated_at"][:10]
    as_of = log.get("as_of") or opened

    findings = {f["id"]: f for f in report["findings"]}
    nodes = {n["id"]: n for n in report["nodes"]}
    paths_by_finding: dict[str, list[dict]] = {}
    for p in report["paths"]:
        for fid in p["findings"]:
            paths_by_finding.setdefault(fid, []).append(p)
    chokes = {c["finding"]: c for c in report["choke_points"]}
    index = report["summary"]["exposure_index"]

    # Which findings get a ticket: the plan, then the biggest single fixes, then exposed secrets.
    chosen = [x["finding"] for x in report["remediation_plan"]]
    for c in report["choke_points"]:
        if len(chosen) >= MAX_TICKETS:
            break
        if c["finding"] not in chosen:
            chosen.append(c["finding"])
    chosen += [fid for fid, f in findings.items()
               if f.get("rule") == "AI-MCP-005" and f.get("status", "open") == "open" and fid not in chosen]

    # Verification: re-score with only the fixes a rescan confirmed, and with every fix owners reported.
    verified = {fid for fid in chosen if any(e["event"] == "rescan" and e.get("result") == "not_detected"
                                              for e in events.get(fid, []))}
    reported = {fid for fid in chosen if any(e["event"] == "reported_fixed" for e in events.get(fid, []))}
    index_verified = round(exposure_index(find_paths(r.graph, frozenset(verified))), 1)
    index_claimed = round(exposure_index(find_paths(r.graph, frozenset(reported))), 1)

    def removed(fid: str) -> float:
        """What this verified fix took off, given the other verified fixes."""
        others = frozenset(verified - {fid})
        return round(exposure_index(find_paths(r.graph, others)) - index_verified, 1)

    tickets = []
    for n, fid in enumerate(chosen, start=1):
        f = findings[fid]
        node = nodes.get(f["asset"])
        on = paths_by_finding.get(fid, [])
        tier = on[0]["tier"] if on else "low"
        priority = "P1" if tier == "critical" else "P2" if tier == "high" else "P3"
        test = tests.get(fid)
        if test and test["result"] == "exploited" and priority == "P1":
            sla = 3
        else:
            sla = PRIORITY_SLA[priority]
        internet = bool(node and node.get("entry_point") == "internet")
        actions = policy.actions_for(f, node, internet_facing=internet, crown_jewel=bool(node and node.get("crown_jewel")))
        conf = confidence(f, on, nodes)
        c = chokes.get(fid)
        owner = _owner(r, f["asset"])

        history = sorted(events.get(fid, []), key=lambda e: e["date"])
        state, closed_on, note = "open", None, None
        for e in history:
            kind = e["event"]
            if kind == "approval_requested":
                state = "awaiting_approval"
            elif kind == "approved":
                state = "approved"
            elif kind == "in_progress":
                state = "in_progress"
            elif kind == "reported_fixed":
                state = "reported_fixed"
            elif kind == "rescan":
                if e.get("result") == "not_detected":
                    state, closed_on = "verified_closed", e["date"]
                else:
                    state, note = "reopened", e.get("note")
        automatic_done = [e for e in history if e["event"] == "contained"]
        due = date.fromisoformat(opened).toordinal() + sla
        breached = state != "verified_closed" and date.fromisoformat(as_of).toordinal() > due

        jewels = list(dict.fromkeys(p["target_name"] for p in on))
        ev = {"ticket": f"T-{n:03d}", "finding": fid, "cve": f.get("cve"), "title": f.get("title"),
              "asset_name": f.get("asset_name"), "owner": owner, "paths": len(on), "crown_jewels": jewels,
              "worst_score": on[0]["score"] if on else 0.0, "max_score": 100,
              "reduction": c["reduction"] if c else 0.0, "reduction_pct": c["reduction_pct"] if c else 0.0,
              "validation": test["result"] if test else None, "kev": bool((f.get("intel") or {}).get("kev"))}
        tickets.append({
            "id": ev["ticket"], "finding": fid, "title": f.get("title"), "asset": f["asset"],
            "asset_name": f.get("asset_name"), "owner": owner, "priority": priority, "sla_days": sla,
            "due": date.fromordinal(due).isoformat(), "sla_breached": breached,
            "lane": policy.lane(actions), "actions": [a.to_dict() for a in actions],
            "automatic_actions_done": [{"date": e["date"], "note": e.get("note")} for e in automatic_done],
            "paths": [p["id"] for p in on], "worst_path_score": ev["worst_score"],
            "reduction": ev["reduction"], "reduction_pct": ev["reduction_pct"],
            "confidence": conf,
            "validation": None if not test else {k: test[k] for k in ("method", "date", "result", "evidence")},
            "exposure_state": "proven" if test and test["result"] == "exploited" else "reachable" if on else "theoretical",
            "state": state, "state_note": note, "closed_on": closed_on,
            "days_to_verified": _days(opened, closed_on) if closed_on else None,
            "risk_removed": max(0.0, removed(fid)) if fid in verified else 0.0,
            "history": history,
            "explanation": explain(ev, writer),
        })

    # Evaluations: grounding of every explanation, and confidence against recorded tests.
    calib = {lvl: {"tested": 0, "exploited": 0} for lvl in LEVELS}
    for fid, test in tests.items():
        f = findings.get(fid)
        if not f:
            continue
        lvl = confidence(f, paths_by_finding.get(fid, []), nodes)["level"]
        calib[lvl]["tested"] += 1
        calib[lvl]["exploited"] += test["result"] == "exploited"
    misses = [fid for fid, t in tests.items() if fid in findings and t["result"] == "blocked"
              and confidence(findings[fid], paths_by_finding.get(fid, []), nodes)["level"] == "high"]

    states = Counter(t["state"] for t in tickets)
    lanes = Counter(t["lane"] for t in tickets)
    done = [t["days_to_verified"] for t in tickets if t["days_to_verified"] is not None]
    return {
        "as_of": as_of,
        "opened": opened,
        "policy": policy.RULES,
        "tickets": tickets,
        "metrics": {
            "tickets": len(tickets),
            "states": {s: states.get(s, 0) for s in ("open", "awaiting_approval", "approved", "in_progress",
                                                     "reported_fixed", "reopened", "verified_closed")},
            "lanes": {m: lanes.get(m, 0) for m in policy.MODES},
            "automatic_actions_done": sum(len(t["automatic_actions_done"]) for t in tickets),
            "exposure_index_start": index,
            "exposure_index_verified": index_verified,
            "exposure_index_claimed": index_claimed,
            "verified_reduction_pct": round(100 * (index - index_verified) / index, 1) if index else 0.0,
            "claimed_reduction_pct": round(100 * (index - index_claimed) / index, 1) if index else 0.0,
            "median_days_to_verified": median(done) if done else None,
            "reopened": states.get("reopened", 0),
            "sla_breached": sum(1 for t in tickets if t["sla_breached"]),
            "proven_open": sum(1 for t in tickets if t["exposure_state"] == "proven" and t["state"] != "verified_closed"),
        },
        "evaluation": {
            "explanations": len(tickets),
            "explanations_grounded": sum(1 for t in tickets if t["explanation"]["grounded"]),
            "ai_drafts_rejected": sum(1 for t in tickets if "rejected_draft" in t["explanation"]),
            "writer": tickets[0]["explanation"]["source"] if tickets else "template",
            "confidence_vs_tests": [{"level": lvl, **calib[lvl]} for lvl in LEVELS],
            "high_confidence_blocked": misses,
        },
    }


def _owner(r: ScanResult, node_id: str) -> str:
    """Who fixes it: the CMDB or AI-inventory owner, else the owner of the host an AI component runs on,
    else the owner of what an identity is scoped to."""
    node = r.nodes.get(node_id)
    if node is None:
        return "Unassigned"
    inv = node.attrs.get("inventory") or {}
    for candidate in (node.attrs.get("owner"), inv.get("owner")):
        if candidate:
            return candidate
    for ref in (inv.get("host"), node.attrs.get("scope")):
        other = r.nodes.get(ref or "")
        if other and other.attrs.get("owner"):
            return other.attrs["owner"]
    return "Unassigned"

"""The remediation loop: tickets, the action policy, verification by rescan,
outcome metrics, the grounding check and confidence against recorded tests."""

from types import SimpleNamespace

from ai_taint_path.loop import build_loop, confidence
from ai_taint_path.loop.explain import explain, template
from ai_taint_path.loop.grounding import check
from ai_taint_path.loop.policy import AUTOMATIC


def tickets(report):
    return {t["finding"]: t for t in report["remediation_loop"]["tickets"]}


def test_every_plan_step_gets_a_ticket_with_an_owner(report):
    t = tickets(report)
    for step in report["remediation_plan"]:
        assert step["finding"] in t
    assert all(x["owner"] != "Unassigned" for x in t.values())
    # AI components and identities borrow the owner of their host or scope
    assert t["D-010"]["owner"] == "Data Team"
    assert t["F-0016"]["owner"] == "Cloud Platform"


def test_exposed_secrets_get_a_ticket_even_off_every_path(report):
    t = tickets(report)["D-019"]
    assert t["paths"] == [] and t["exposure_state"] == "theoretical" and t["priority"] == "P3"
    assert t["actions"][0]["mode"] == AUTOMATIC and t["actions"][0]["rule"] == "P-01"


def test_only_reversible_containment_runs_automatically(report):
    for t in report["remediation_loop"]["tickets"]:
        for a in t["actions"]:
            if a["mode"] == AUTOMATIC:
                assert a["kind"] == "containment" and a["reversible"]
        assert t["lane"] != AUTOMATIC  # a permanent fix always goes to a person


def test_policy_lanes(report):
    t = tickets(report)
    assert t["F-0001"]["actions"][0]["rule"] == "P-02"  # KEV on the internet-facing VPN: virtual patch first
    assert t["D-001"]["lane"] == "approval" and t["D-001"]["actions"][0]["rule"] == "P-04"
    assert t["F-0016"]["lane"] == "approval" and t["F-0016"]["actions"][0]["rule"] == "P-05"
    assert t["D-012"]["actions"][0]["rule"] == "P-03"


def test_a_ticket_closes_only_on_a_clean_rescan(report):
    t = tickets(report)
    assert t["F-0001"]["state"] == "verified_closed" and t["F-0001"]["days_to_verified"] == 4
    assert t["F-0003"]["state"] == "reopened" and "not restarted" in t["F-0003"]["state_note"]
    assert t["D-003"]["state"] == "awaiting_approval"
    assert t["F-0004"]["state"] == "in_progress"
    assert all(x["closed_on"] is None for x in t.values() if x["state"] != "verified_closed")


def test_claimed_vs_verified_exposure(report):
    m = report["remediation_loop"]["metrics"]
    # owners reported F-0003 fixed, but the rescan disagrees, so the verified index stays higher
    assert m["exposure_index_claimed"] < m["exposure_index_verified"] < m["exposure_index_start"]
    assert m["reopened"] == 1
    assert m["states"]["verified_closed"] == 5


def test_redundant_fix_removes_no_extra_risk(report):
    # the ops tools server only gated paths that the IAM fix (F-0016) already cut
    t = tickets(report)
    assert t["D-012"]["state"] == "verified_closed" and t["D-012"]["risk_removed"] == 0.0
    assert t["D-001"]["risk_removed"] > 0


def test_proven_exposures_get_the_short_sla(report):
    t = tickets(report)
    assert t["F-0001"]["exposure_state"] == "proven" and t["F-0001"]["sla_days"] == 3
    assert t["D-003"]["validation"]["result"] == "blocked" and t["D-003"]["sla_days"] == 7


def test_every_explanation_is_grounded(report):
    ev = report["remediation_loop"]["evaluation"]
    assert ev["explanations_grounded"] == ev["explanations"] == len(report["remediation_loop"]["tickets"])


def test_confidence_against_tests_is_reported(report):
    rows = {r["level"]: r for r in report["remediation_loop"]["evaluation"]["confidence_vs_tests"]}
    assert sum(r["tested"] for r in rows.values()) == 9
    assert rows["high"]["exploited"] == rows["high"]["tested"] > 0
    assert rows["low"]["exploited"] == 0


def test_confidence_drops_off_every_path():
    assert confidence({"intel": {"kev": True}}, [], {})["level"] != "high"  # exploited in the wild, but leads nowhere
    assert confidence({}, [], {})["level"] == "low"


EVIDENCE = {"finding": "F-0001", "cve": "CVE-2024-21887", "asset_name": "VPN", "paths": 5, "crown_jewels": ["AWS"],
            "worst_score": 85.5, "max_score": 100, "reduction": 106.6, "reduction_pct": 24.6, "validation": None}


def test_grounding_catches_invented_facts():
    assert check(template(EVIDENCE), EVIDENCE)["grounded"]
    bad = check("F-0001 is like CVE-2021-44228 and cuts 40% of the index.", EVIDENCE)
    assert not bad["grounded"] and bad["unsupported"] == ["CVE-2021-44228", "40%"]


class Scripted:
    """Stands in for the Anthropic client: returns the text it was given."""

    def __init__(self, text):
        self.messages = SimpleNamespace(create=lambda **_: SimpleNamespace(
            content=[SimpleNamespace(type="text", text=text)]))


def test_ai_draft_that_invents_a_cve_is_dropped():
    from ai_taint_path.loop.explain import ClaudeExplainer

    out = explain(EVIDENCE, ClaudeExplainer(client=Scripted("F-0001 also chains with CVE-2023-46805.")))
    assert out["source"] == "template" and "CVE-2023-46805" in out["note"] and out["grounded"]
    good = explain(EVIDENCE, ClaudeExplainer(client=Scripted("Patch F-0001 (CVE-2024-21887): it removes 106.6 points.")))
    assert good["source"].startswith("Claude") and good["grounded"]


def test_ai_failure_never_stops_a_scan():
    from ai_taint_path.loop.explain import ClaudeExplainer

    class Down:
        messages = SimpleNamespace(create=lambda **_: (_ for _ in ()).throw(RuntimeError("down")))

    out = explain(EVIDENCE, ClaudeExplainer(client=Down()))
    assert out["source"] == "template" and "failed" in out["note"]


def test_loop_without_logs_leaves_everything_open(result, report, tmp_path):
    env = result.env.copy()
    env.path = tmp_path  # no validation.json or remediation_log.json here
    loop = build_loop(result.__class__(**{**result.__dict__, "env": env}), report)
    assert {t["state"] for t in loop["tickets"]} == {"open"}
    assert loop["metrics"]["exposure_index_verified"] == loop["metrics"]["exposure_index_start"]

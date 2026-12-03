"""The action policy: which remediation steps run on their own, which need a
named approver, and which an owner does by hand.

This is deliberately deterministic. The same finding always gets the same
lanes, every rule has an ID that shows up on the ticket, and nothing an AI
writes can move a step into the automatic lane. Automatic steps are limited to
containment that is quick to undo (a WAF or IPS signature, a firewall rule, a
rotated secret); permanent fixes always go to a person.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

AUTOMATIC, APPROVAL, MANUAL = "automatic", "approval", "manual"
MODES = (AUTOMATIC, APPROVAL, MANUAL)

# Assets where a change can lock everyone out.
IDENTITY_INFRA = {"dc-01"}


@dataclass
class Action:
    kind: str  # containment | fix
    text: str
    mode: str  # automatic | approval | manual
    rule: str
    reversible: bool
    approver: str | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


# The rules in the order they are checked. Each one says why, so the ticket and
# the dashboard can show the reason next to the lane.
RULES = [
    {"id": "P-01", "when": "A secret or credential is exposed",
     "does": "Rotate it and revoke sessions automatically; the owner moves it to a secret store",
     "why": "Rotation is quick, reversible and stops reuse at once; it is what an analyst would do anyway."},
    {"id": "P-02", "when": "A CVE on the CISA KEV list sits on an internet-facing asset",
     "does": "Turn on a WAF or IPS signature or the vendor mitigation automatically; the owner patches",
     "why": "Exploitation is already happening in the wild; a signature can be switched off if it breaks something."},
    {"id": "P-03", "when": "An MCP server or vector database answers without authentication",
     "does": "Limit it to the hosts discovery saw using it, automatically; the owner adds authentication",
     "why": "A firewall rule built from observed clients rarely breaks anything and is one click to undo."},
    {"id": "P-04", "when": "An AI agent can act on outside input with no human approval",
     "does": "The agent's business owner approves the change before it is made",
     "why": "Adding an approval step changes a business workflow; security should not change it alone."},
    {"id": "P-05", "when": "The fix cuts privileges on a production identity or touches a crown jewel or the domain controller",
     "does": "A named approver signs off, then the owner makes the change in a change window",
     "why": "A wrong cut can stop production or lock admins out, and is hard to undo quickly."},
    {"id": "P-06", "when": "Anything else",
     "does": "The asset owner fixes it within the ticket's SLA",
     "why": "Default: the owner knows the system best."},
]


def _owner(node: dict | None) -> str | None:
    return (node or {}).get("owner")


def actions_for(finding: dict, node: dict | None, *, internet_facing: bool, crown_jewel: bool) -> list[Action]:
    """The containment and fix steps for one finding, with the rule that chose each lane."""
    rule = finding.get("rule") or ""
    fix_text = finding.get("remediation") or finding.get("fix") or "Fix per the vendor's guidance."
    owner = _owner(node)
    tags = set(finding.get("tags") or [])
    out: list[Action] = []

    if rule == "AI-MCP-005" or "leaked_credential" in tags:
        out.append(Action("containment", "Rotate the exposed secret and revoke its sessions.", AUTOMATIC, "P-01", True))
        out.append(Action("fix", fix_text if finding.get("remediation") else "Move the secret to a secret store.",
                          MANUAL, "P-01", True))
        return out

    if finding.get("cve") and (finding.get("intel") or {}).get("kev") and internet_facing:
        out.append(Action("containment", "Turn on the vendor mitigation or a WAF/IPS signature for this CVE.",
                          AUTOMATIC, "P-02", True))

    if rule in ("AI-MCP-001", "AI-VEC-001"):
        out.append(Action("containment", "Allow only the hosts discovery saw using it, at the firewall.",
                          AUTOMATIC, "P-03", True))
        out.append(Action("fix", fix_text, MANUAL, "P-03", True))
        return out

    if rule == "AI-AGT-001":
        out.append(Action("fix", fix_text, APPROVAL, "P-04", True, approver=owner or "Agent owner"))
        return out

    sensitive = crown_jewel or (node or {}).get("id") in IDENTITY_INFRA or (
        finding.get("type") == "misconfig" and (node or {}).get("kind") == "identity" and "excess_privilege" in tags)
    if sensitive:
        out.append(Action("fix", fix_text, APPROVAL, "P-05", False, approver=owner or "Change board"))
        return out

    out.append(Action("fix", fix_text, MANUAL, "P-02" if out else "P-06", False))
    return out


def lane(actions: list[Action]) -> str:
    """The ticket's lane is its fix's mode: automatic containment never closes a ticket on its own."""
    fixes = [a.mode for a in actions if a.kind == "fix"]
    for mode in (APPROVAL, MANUAL, AUTOMATIC):
        if mode in fixes:
            return mode
    return MANUAL

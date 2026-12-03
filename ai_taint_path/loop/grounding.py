"""The grounding check: an explanation may only cite facts the ticket carries.

Every finding ID, ticket ID, CVE and number in an explanation must appear in
the ticket's evidence. A draft that names a CVE the ticket does not have, or a
score the engine did not compute, fails, and the ticket keeps the template
text instead. The check runs on template text too, so the two are graded the
same way.
"""

from __future__ import annotations

import re

TOKEN = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|[FDT]-\d{3,4}|P-\d{2})\b|(?<![\w.-])\d+(?:\.\d+)?%?(?![\w-])")


def allowed_facts(evidence: dict) -> set[str]:
    """Every token an explanation may cite, from the evidence dict a ticket was built from."""
    out: set[str] = set()

    def add(value):
        if value is None or isinstance(value, bool):
            return
        if isinstance(value, (int, float)):
            for text in (f"{value:g}", f"{value:.1f}", f"{round(value)}"):
                out.add(text)
                out.add(text + "%")
        elif isinstance(value, str):
            out.update(TOKEN.findall(value))
        elif isinstance(value, dict):
            for v in value.values():
                add(v)
        elif isinstance(value, (list, tuple)):
            for v in value:
                add(v)

    add(evidence)
    return out


def check(text: str, evidence: dict) -> dict:
    """{'grounded': bool, 'cited': [...], 'unsupported': [...]}"""
    cited = list(dict.fromkeys(TOKEN.findall(text or "")))
    allowed = allowed_facts(evidence)
    unsupported = [t for t in cited if t not in allowed]
    return {"grounded": not unsupported and bool(text), "cited": cited, "unsupported": unsupported}

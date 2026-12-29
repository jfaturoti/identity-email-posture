"""The strategy layer: a scorecard by area and a 30/60/90-day roadmap.

Each finding is placed by risk and effort. Critical findings and cheap high ones come
first, because closing an easy hole an attacker would use beats a large project that
pays off in a year. Within a phase, higher risk goes first, then lower effort, then the
finding that covers more accounts or domains.
"""

from __future__ import annotations

import json

from .dmarc import DomainSummary
from .model import EFFORT, SEVERITY, Finding

AREAS = ["Workforce identity", "External identity", "Applications", "Non-human identity", "AI agents",
         "Access policy", "Email authentication", "Email enforcement", "Email transport"]
WEIGHT = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}
PHASES = ["30 days", "60 days", "90 days", "Later"]


def phase(f: Finding) -> str | None:
    s, e = f.severity, f.effort
    if s == "info":
        return None
    if s == "critical":
        return "30 days" if e != "large" else "60 days"
    if s == "high":
        return {"small": "30 days", "medium": "60 days", "large": "90 days"}[e]
    if s == "medium":
        return "60 days" if e == "small" else "90 days"
    return "90 days" if e == "small" else "Later"


def scorecard(findings: list[Finding]) -> list[dict]:
    rows = []
    for area in AREAS:
        fs = [f for f in findings if f.area == area]
        score = max(0, 100 - sum(WEIGHT[f.severity] for f in fs))
        grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
        worst = max((f.severity for f in fs), key=lambda s: SEVERITY[s], default="none")
        rows.append({"area": area, "score": score, "grade": grade, "findings": len(fs), "worst": worst})
    return rows


def plan(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {p: [] for p in PHASES}
    for f in findings:
        p = phase(f)
        if p:
            out[p].append(f)
    for p in out:
        out[p].sort(key=lambda f: (-f.risk, EFFORT[f.effort], -f.count, f.check))
    return out


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(org: str, as_of: str, findings: list[Finding], dmarc: list[DomainSummary]) -> str:
    cards, steps = scorecard(findings), plan(findings)
    total = sum(c["score"] for c in cards) // len(cards)
    crit = sum(f.severity == "critical" for f in findings)
    high = sum(f.severity == "high" for f in findings)
    lines = [f"# Identity and email security posture: {org}", "", f"As of {as_of}. Overall score {total}/100, "
             f"{crit} critical and {high} high findings.", "", "## Scorecard", "",
             "| Area | Score | Grade | Findings | Worst |", "|---|---|---|---|---|"]
    lines += [f"| {c['area']} | {c['score']} | {c['grade']} | {c['findings']} | {c['worst']} |" for c in cards]
    lines += ["", "## Roadmap", ""]
    for p in PHASES:
        if not steps[p]:
            continue
        lines += [f"### {p}", "", "| # | Risk | Effort | Finding | Fix |", "|---|---|---|---|---|"]
        lines += [f"| {i} | {f.severity} | {f.effort} | {_cell(f.title)} | {_cell(f.fix)} |"
                  for i, f in enumerate(steps[p], 1)]
        lines.append("")
    if dmarc:
        lines += ["## DMARC: path to p=reject", "", "| Domain | Policy now | Days of reports | Legitimate mail "
                  "passing | Spoofed messages | Next step |", "|---|---|---|---|---|---|"]
        lines += [f"| {d.domain} | {d.policy or 'none'} | {d.days:.0f} | {d.legit_rate:.1%} | {d.spoofed} | "
                  f"{_cell(d.next_step())} |" for d in dmarc]
        lines.append("")
    lines += ["## All findings", ""]
    for f in sorted(findings, key=lambda f: (-f.risk, f.area, f.check)):
        lines.append(f"**{f.check}** ({f.severity}, {f.area}): {f.title}")
        lines.append(f"Fix: {f.fix}" + (f" References: {'; '.join(f.refs)}." if f.refs else ""))
        if f.evidence:
            lines.append("Examples: " + "; ".join(f"`{e}`" for e in f.evidence))
        lines.append("")
    return "\n".join(lines)


def to_json(org: str, as_of: str, findings: list[Finding], dmarc: list[DomainSummary]) -> str:
    steps = plan(findings)
    return json.dumps({
        "org": org, "as_of": as_of, "scorecard": scorecard(findings),
        "roadmap": {p: [f.check + ": " + f.title for f in fs] for p, fs in steps.items()},
        "dmarc": [{"domain": d.domain, "policy": d.policy, "days": round(d.days, 1), "legit_pass_rate":
                   round(d.legit_rate, 4), "spoofed": d.spoofed, "next_step": d.next_step()} for d in dmarc],
        "findings": [f.to_dict() for f in findings]}, indent=2)

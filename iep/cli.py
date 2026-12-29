"""Command line.

  iep scan --identity FILE [--agp-db FILE] [--email FILE --zone FILE | --live] [--dmarc DIR]
           [--out report.md] [--json report.json] [--fail-on critical|high|medium|none]
  iep dns DOMAIN [--selector S ...] [--parked]   live checks for one domain over DNS-over-HTTPS
  iep demo                                       the example organization in examples/
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import dmarc, email, roadmap
from .dns import DohResolver, FixtureResolver
from .identity import Identity, agents_from_agp
from .model import SEVERITY

ROOT = Path(__file__).resolve().parent.parent


def scan(identity_path: Path | None, agp_db: Path | None, email_cfg: Path | None, resolver, dmarc_dir: Path | None):
    findings, summaries, org, as_of, errors = [], [], "your organization", "today", []
    if identity_path:
        ident = Identity.load(identity_path)
        org, as_of = ident.d.get("org", org), str(ident.as_of)
        agents = agents_from_agp(agp_db) if agp_db else None
        findings += ident.run(agents)
    cfg = json.loads(email_cfg.read_text(encoding="utf-8")) if email_cfg else {"domains": [], "known_senders": []}
    for dom in cfg.get("domains", []):
        findings += email.check_domain(resolver, dom["name"], dom.get("sends_mail", True),
                                       dom.get("dkim_selectors", []))
    if dmarc_dir:
        reports, errors = dmarc.load_dir(dmarc_dir)
        summaries = dmarc.summarize(reports, cfg.get("known_senders", []))
        findings += dmarc.findings(summaries)
    return org, as_of, findings, summaries, errors


def worst_at_least(findings, level: str) -> bool:
    return level != "none" and any(SEVERITY[f.severity] >= SEVERITY[level] for f in findings)


def print_summary(org, as_of, findings, summaries, errors) -> None:
    cards = roadmap.scorecard(findings)
    print(f"{org}, as of {as_of}")
    print(f"  {'area':<22}{'score':>6}  grade  findings  worst")
    for c in cards:
        print(f"  {c['area']:<22}{c['score']:>6}  {c['grade']:^5}  {c['findings']:>8}  {c['worst']}")
    steps = roadmap.plan(findings)
    for p in roadmap.PHASES:
        if steps[p]:
            print(f"\n  {p}:")
            for f in steps[p][:6]:
                print(f"    [{f.severity:<8}] {f.title}")
            if len(steps[p]) > 6:
                print(f"    ... and {len(steps[p]) - 6} more")
    for s in summaries:
        print(f"\n  DMARC {s.domain}: {s.legit_rate:.1%} of legitimate mail passes over {s.days:.0f} days; "
              f"{s.spoofed} spoofed messages. {s.next_step()}")
    for e in errors:
        print(f"  skipped report {e}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="iep", description="Identity and email security posture")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--identity", type=Path)
    s.add_argument("--agp-db", type=Path, help="governed-agent-platform database, read-only")
    s.add_argument("--email", type=Path, help="domains and known senders")
    s.add_argument("--zone", type=Path, help="DNS records as JSON (offline)")
    s.add_argument("--live", action="store_true", help="look DNS up over DNS-over-HTTPS")
    s.add_argument("--dmarc", type=Path, help="folder of DMARC aggregate reports")
    s.add_argument("--out", type=Path, help="write the Markdown report here")
    s.add_argument("--json", type=Path, help="write the JSON report here")
    s.add_argument("--fail-on", default="critical", choices=["critical", "high", "medium", "none"])
    d = sub.add_parser("dns")
    d.add_argument("domain")
    d.add_argument("--selector", action="append", default=[])
    d.add_argument("--parked", action="store_true", help="the domain doesn't send mail")
    sub.add_parser("demo")
    args = ap.parse_args(argv)

    if args.cmd == "dns":
        try:
            fs = email.check_domain(DohResolver(), args.domain.lower(), not args.parked, args.selector)
        except OSError as exc:
            print(f"couldn't reach the DNS-over-HTTPS resolver: {exc}", file=sys.stderr)
            return 2
        for f in fs:
            print(f"[{f.severity:<8}] {f.check:<22} {f.title}\n{'':11}fix: {f.fix}")
        print(f"{len(fs)} finding(s) for {args.domain}")
        return 1 if worst_at_least(fs, "high") else 0

    if args.cmd == "demo":
        ex = ROOT / "examples"
        args.identity, args.agp_db, args.email = ex / "identity.json", None, ex / "email.json"
        args.zone, args.live, args.dmarc = ex / "dns-zone.json", False, ex / "dmarc"
        args.out, args.json, args.fail_on = None, None, "none"
    if args.email and not (args.zone or args.live):
        ap.error("--email needs --zone (offline records) or --live")
    resolver = DohResolver() if args.live else FixtureResolver.load(args.zone) if args.zone else None
    try:
        org, as_of, findings, summaries, errors = scan(args.identity, args.agp_db, args.email, resolver, args.dmarc)
    except OSError as exc:
        print(f"couldn't complete the scan: {exc}", file=sys.stderr)
        return 2
    print_summary(org, as_of, findings, summaries, errors)
    if args.out:
        args.out.write_text(roadmap.markdown(org, as_of, findings, summaries), encoding="utf-8")
        print(f"\nreport written to {args.out}")
    if args.json:
        args.json.write_text(roadmap.to_json(org, as_of, findings, summaries), encoding="utf-8")
    return 1 if worst_at_least(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())

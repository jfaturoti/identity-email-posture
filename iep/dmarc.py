"""DMARC aggregate reports (RFC 7489, appendix C): who is sending as each domain, and how
close the domain is to p=reject without blocking real mail.

Reports arrive from outside, so they're treated as hostile input: size limits before and
after decompression, one member per zip, and any DTD or entity declaration is refused
before the XML parser sees it.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import re
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

from .model import Finding, sample

MAX_FILE = 10 * 1024 * 1024
MAX_XML = 50 * 1024 * 1024
DAYS_NEEDED = 14
READY_QUARANTINE, READY_REJECT = 0.98, 0.99
R_DMARC = "RFC 7489 (DMARC)"


class ReportError(ValueError):
    pass


@dataclass
class Row:
    source: str
    count: int
    header_from: str
    dkim: str
    spf: str
    disposition: str

    @property
    def aligned(self) -> bool:
        return self.dkim == "pass" or self.spf == "pass"


@dataclass
class Report:
    org: str
    report_id: str
    domain: str
    policy: str
    begin: int
    end: int
    pct: int = 100
    rows: list[Row] = field(default_factory=list)


def _read_limited(stream, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReportError("report is larger than allowed after decompression")
    return data


def read_bytes(path: Path) -> bytes:
    if path.stat().st_size > MAX_FILE:
        raise ReportError(f"{path.name} is larger than {MAX_FILE // (1024 * 1024)} MB")
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
            return _read_limited(g, MAX_XML)
    if raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members = [m for m in z.infolist() if not m.is_dir()]
            if len(members) != 1:
                raise ReportError(f"{path.name} should hold exactly one report, it holds {len(members)}")
            with z.open(members[0]) as f:
                return _read_limited(f, MAX_XML)
    return raw


def parse(data: bytes) -> Report:
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        raise ReportError("report contains a DTD or entity declaration; refused")
    try:
        # DTDs and entities are refused above, ElementTree never fetches external entities, and
        # expat (2.4.1+, bundled with every supported Python) limits entity expansion.
        root = ET.fromstring(data)  # noqa: S314
    except ET.ParseError as e:
        raise ReportError(f"report isn't valid XML: {e}") from None

    def text(node, path: str, default: str = "") -> str:
        el = node.find(path)
        return (el.text or "").strip() if el is not None and el.text else default

    try:
        rep = Report(org=text(root, "report_metadata/org_name"), report_id=text(root, "report_metadata/report_id"),
                     domain=text(root, "policy_published/domain").lower(), policy=text(root, "policy_published/p"),
                     begin=int(text(root, "report_metadata/date_range/begin", "0")),
                     end=int(text(root, "report_metadata/date_range/end", "0")),
                     pct=int(text(root, "policy_published/pct", "100")))
        for rec in root.findall("record"):
            ip = text(rec, "row/source_ip")
            ipaddress.ip_address(ip)
            rep.rows.append(Row(source=ip, count=int(text(rec, "row/count", "0")),
                                header_from=text(rec, "identifiers/header_from").lower(),
                                dkim=text(rec, "row/policy_evaluated/dkim").lower(),
                                spf=text(rec, "row/policy_evaluated/spf").lower(),
                                disposition=text(rec, "row/policy_evaluated/disposition").lower()))
    except ValueError as e:
        raise ReportError(f"report has a bad value: {e}") from None
    if not rep.domain:
        raise ReportError("report has no policy_published/domain")
    return rep


def load_dir(folder: Path) -> tuple[list[Report], list[str]]:
    reports, errors, seen = [], [], set()
    for path in sorted(p for p in folder.iterdir() if p.is_file()):
        try:
            rep = parse(read_bytes(path))
        except (ReportError, OSError, zipfile.BadZipFile, gzip.BadGzipFile, EOFError) as e:
            errors.append(f"{path.name}: {e}")
            continue
        key = (rep.org, rep.report_id)
        if key in seen:
            continue
        seen.add(key)
        reports.append(rep)
    return reports, errors


class Senders:
    def __init__(self, known: list[dict]) -> None:
        self.nets = [(s["name"], ipaddress.ip_network(n, strict=False)) for s in known for n in s.get("ips", [])]

    def name(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        return next((name for name, net in self.nets if addr.version == net.version and addr in net), None)


@dataclass
class DomainSummary:
    domain: str
    policy: str
    pct: int
    days: float
    total: int
    legit_total: int
    legit_aligned: int
    failing_senders: dict[str, int]
    spoofed: int
    unknown_passing: dict[str, int]

    @property
    def legit_rate(self) -> float:
        return self.legit_aligned / self.legit_total if self.legit_total else 0.0

    def next_step(self) -> str:
        p = (self.policy or "none").lower()
        if self.days < DAYS_NEEDED:
            return f"Collect at least {DAYS_NEEDED} days of reports first ({self.days:.0f} so far)"
        if p == "none":
            if self.legit_rate >= READY_QUARANTINE:
                return "Ready: move to p=quarantine; pct=25, then 50 and 100 a week apart"
            return (f"Not ready: {self.legit_rate:.1%} of legitimate mail passes; fix the failing senders to reach "
                    f"{READY_QUARANTINE:.0%}")
        if p == "quarantine":
            if self.legit_rate >= READY_REJECT and self.pct < 100:
                return f"Raise pct from {self.pct} to 100 at quarantine, then move to p=reject"
            if self.legit_rate >= READY_REJECT:
                return "Ready: move to p=reject"
            return f"Hold at quarantine: {self.legit_rate:.1%} of legitimate mail passes; reach {READY_REJECT:.0%}"
        return "At p=reject: keep watching reports for new senders before they're onboarded"


def summarize(reports: list[Report], known: list[dict]) -> list[DomainSummary]:
    senders = Senders(known)
    by_domain: dict[str, list[Report]] = defaultdict(list)
    for r in reports:
        by_domain[r.domain].append(r)
    out = []
    for domain, reps in sorted(by_domain.items()):
        latest = max(reps, key=lambda r: r.end)
        days = (max(r.end for r in reps) - min(r.begin for r in reps)) / 86400
        total = legit_total = legit_aligned = spoofed = 0
        failing: dict[str, int] = defaultdict(int)
        unknown_ok: dict[str, int] = defaultdict(int)
        for rep in reps:
            for row in rep.rows:
                total += row.count
                name = senders.name(row.source)
                if name:
                    legit_total += row.count
                    if row.aligned:
                        legit_aligned += row.count
                    else:
                        failing[name] += row.count
                elif row.aligned:
                    unknown_ok[row.source] += row.count
                else:
                    spoofed += row.count
        out.append(DomainSummary(domain, latest.policy, latest.pct, days, total, legit_total, legit_aligned,
                                 dict(failing),
                                 spoofed, dict(unknown_ok)))
    return out


def findings(summaries: list[DomainSummary]) -> list[Finding]:
    out = []
    for s in summaries:
        if s.failing_senders:
            out.append(Finding("MAIL-DMARC-SENDERS", "Email enforcement", "high", "medium",
                               f"{s.domain}: {sum(s.failing_senders.values())} messages from your own services fail "
                               "DMARC and would be blocked at p=reject",
                               "Set up DKIM signing with your domain (or aligned SPF) in each of these services",
                               s.domain, len(s.failing_senders),
                               sample(f"{k}: {v} messages" for k, v in sorted(s.failing_senders.items())), [R_DMARC]))
        if s.unknown_passing:
            out.append(Finding("MAIL-DMARC-UNKNOWN", "Email enforcement", "medium", "small",
                               f"{s.domain}: {sum(s.unknown_passing.values())} messages pass DMARC from sources not "
                               "in the sender inventory", "Identify each source; add it to the inventory or "
                               "remove its access to your DKIM key or SPF", s.domain, len(s.unknown_passing),
                               sample(s.unknown_passing), [R_DMARC]))
        if s.spoofed and (s.policy or "none").lower() != "reject":
            out.append(Finding("MAIL-DMARC-SPOOFED", "Email enforcement", "high", "medium",
                               f"{s.domain}: {s.spoofed} unauthenticated messages claimed to be from this domain and "
                               f"weren't refused (policy {s.policy or 'none'})", s.next_step(), s.domain, s.spoofed,
                               refs=[R_DMARC]))
    return out


def is_report_name(name: str) -> bool:
    return bool(re.search(r"\.(xml|xml\.gz|gz|zip)$", name, re.I))

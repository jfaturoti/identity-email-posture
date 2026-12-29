"""Email authentication posture for each domain: SPF, DKIM, DMARC, MTA-STS and TLS-RPT, and
the lock-down that parked domains need so nobody can send as them."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from .dns import Resolver
from .model import Finding

SPF_LIMIT, VOID_LIMIT = 10, 2
LOOKUP_TERMS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")
R_SPF, R_DMARC, R_DKIM, R_DKIM_KEYS = "RFC 7208 (SPF)", "RFC 7489 (DMARC)", "RFC 6376 (DKIM)", "RFC 8301 (DKIM keys)"
R_MTASTS, R_TLSRPT, R_NULLMX, R_BOD = "RFC 8461 (MTA-STS)", "RFC 8460 (TLS-RPT)", "RFC 7505 (null MX)", \
    "CISA BOD 18-01"


@dataclass
class SpfCount:
    lookups: int = 0
    voids: int = 0
    loops: list[str] | None = None


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def spf_records(r: Resolver, domain: str) -> list[str]:
    return [t for t in r.txt(domain) if t.lower().startswith("v=spf1")]


def count_spf(r: Resolver, domain: str, seen: tuple[str, ...] = (), out: SpfCount | None = None) -> SpfCount:
    """Count DNS lookups the way a receiving server must (RFC 7208, section 4.6.4)."""
    out = out or SpfCount(loops=[])
    if domain in seen:
        out.loops.append(" -> ".join((*seen, domain)))
        return out
    recs = spf_records(r, domain)
    if not recs:
        if seen:
            out.voids += 1
        return out
    for term in recs[0].split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            out.lookups += 1
            target = t.split(":", 1)[1] if t.startswith("include:") else t.split("=", 1)[1]
            if out.lookups <= SPF_LIMIT + 5:
                count_spf(r, target, (*seen, domain), out)
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            out.lookups += 1
    return out


def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """One DER element at i: (tag, start of content, end of content)."""
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported length")
        ln, i = int.from_bytes(buf[i:i + n], "big"), i + n
    if i + ln > len(buf):
        raise ValueError("truncated")
    return tag, i, i + ln


def _rsa_modulus_bits(der: bytes) -> int:
    tag, s, e = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a SEQUENCE")
    first, fs, fe = _tlv(der, s)
    if first == 0x30:                       # SubjectPublicKeyInfo: algorithm, then BIT STRING
        bit, bs, be = _tlv(der, fe)
        if bit != 0x03:
            raise ValueError("no BIT STRING")
        return _rsa_modulus_bits(der[bs + 1:be])
    if first != 0x02:                       # RSAPublicKey: modulus INTEGER first
        raise ValueError("no modulus")
    modulus = der[fs:fe].lstrip(b"\x00")
    return len(modulus) * 8 - (8 - modulus[0].bit_length())


def dkim_key_bits(record: str) -> int | None:
    """Key size in bits, 0 for a revoked key (empty p=), None if it can't be read."""
    tags = parse_tags(record)
    key = re.sub(r"\s+", "", tags.get("p", ""))
    if not key:
        return 0
    if tags.get("k", "rsa").lower() == "ed25519":
        return 256
    try:
        return _rsa_modulus_bits(base64.b64decode(key + "=" * (-len(key) % 4), validate=False))
    except (ValueError, IndexError):
        return None


def check_domain(r: Resolver, domain: str, sends_mail: bool, dkim_selectors: list[str]) -> list[Finding]:
    out: list[Finding] = []
    area_auth, area_enf, area_tr = "Email authentication", "Email enforcement", "Email transport"
    recs = spf_records(r, domain)
    dmarc = [t for t in r.txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]

    if not sends_mail:
        mx = r.mx(domain)
        problems = []
        if not recs or recs[0].split()[-1] != "-all" or len(recs[0].split()) > 2:
            problems.append("SPF should be exactly 'v=spf1 -all'")
        if not dmarc or parse_tags(dmarc[0]).get("p") != "reject":
            problems.append("DMARC should be p=reject")
        if mx and mx != [(0, ".")] and mx != [(0, "")]:
            problems.append("MX should be the null MX '0 .'")
        if problems:
            out.append(Finding("MAIL-PARKED", area_enf, "high", "small",
                               f"{domain} doesn't send mail but isn't locked down, so anyone can send as it",
                               "Publish SPF '-all', DMARC p=reject and a null MX", domain, len(problems), problems,
                               [R_SPF, R_DMARC, R_NULLMX, R_BOD]))
        return out

    if not recs:
        out.append(Finding("MAIL-SPF-MISSING", area_auth, "high", "small", f"{domain} has no SPF record",
                           "Publish SPF listing every service that sends as this domain", domain, refs=[R_SPF]))
    elif len(recs) > 1:
        out.append(Finding("MAIL-SPF-MULTIPLE", area_auth, "high", "small",
                           f"{domain} has {len(recs)} SPF records, which makes SPF fail everywhere",
                           "Merge them into one record", domain, len(recs), recs, [R_SPF]))
    else:
        rec = recs[0]
        last = rec.split()[-1].lower()
        if last in ("+all", "all", "?all"):
            out.append(Finding("MAIL-SPF-OPEN", area_auth, "critical", "small",
                               f"{domain}'s SPF ends in {last}, which lets any server pass",
                               "End SPF with -all (or ~all while DMARC is still at p=none)", domain, evidence=[rec],
                               refs=[R_SPF]))
        if " ptr" in f" {rec.lower()}":
            out.append(Finding("MAIL-SPF-PTR", area_auth, "low", "small", f"{domain}'s SPF uses ptr, which RFC 7208 "
                               "says not to use", "Replace ptr with ip4/ip6 ranges or include:", domain, evidence=[rec],
                               refs=[R_SPF]))
        c = count_spf(r, domain)
        if c.lookups > SPF_LIMIT:
            out.append(Finding("MAIL-SPF-LOOKUPS", area_auth, "high", "medium",
                               f"{domain}'s SPF needs {c.lookups} DNS lookups; over {SPF_LIMIT}, receivers treat it "
                               "as an error and SPF fails", "Remove unused senders, or replace includes with the "
                               "senders' ip4 ranges, to get under 10", domain, c.lookups, [rec], [R_SPF]))
        if c.voids > VOID_LIMIT:
            out.append(Finding("MAIL-SPF-VOID", area_auth, "medium", "small",
                               f"{domain}'s SPF has {c.voids} includes that point at nothing",
                               "Remove includes for services you no longer use", domain, c.voids, refs=[R_SPF]))
        if c.loops:
            out.append(Finding("MAIL-SPF-LOOP", area_auth, "high", "small", f"{domain}'s SPF includes loop back on "
                               "themselves", "Break the loop", domain, len(c.loops), c.loops[:3], [R_SPF]))

    if not dmarc:
        out.append(Finding("MAIL-DMARC-MISSING", area_enf, "critical", "small", f"{domain} has no DMARC record",
                           "Publish 'v=DMARC1; p=none; rua=mailto:...' now to start collecting reports, then "
                           "move to reject", domain, refs=[R_DMARC, R_BOD]))
    else:
        t = parse_tags(dmarc[0])
        p, sp, pct = t.get("p", "none").lower(), t.get("sp", t.get("p", "none")).lower(), t.get("pct", "100")
        if p == "none":
            out.append(Finding("MAIL-DMARC-NONE", area_enf, "high", "medium",
                               f"{domain}'s DMARC is p=none, so spoofed mail is still delivered",
                               "Use the aggregate reports to fix legitimate senders, then step up to quarantine "
                               "and reject", domain, evidence=[dmarc[0]], refs=[R_DMARC, R_BOD]))
        elif p == "quarantine":
            out.append(Finding("MAIL-DMARC-QUARANTINE", area_enf, "medium", "small",
                               f"{domain}'s DMARC is p=quarantine; spoofed mail goes to spam rather than being refused",
                               "Move to p=reject once reports show legitimate mail passing", domain,
                               evidence=[dmarc[0]], refs=[R_DMARC, R_BOD]))
        if p in ("quarantine", "reject") and pct != "100":
            out.append(Finding("MAIL-DMARC-PCT", area_enf, "medium", "small",
                               f"{domain}'s DMARC policy applies to only {pct}% of failing mail",
                               "Raise pct to 100 in steps", domain, evidence=[dmarc[0]], refs=[R_DMARC]))
        if p == "reject" and sp in ("none", "quarantine"):
            out.append(Finding("MAIL-DMARC-SUBDOMAIN", area_enf, "medium", "small",
                               f"{domain}'s subdomains are only at sp={sp}, so attackers can spoof any subdomain",
                               "Set sp=reject, or remove sp so subdomains inherit p=reject", domain,
                               evidence=[dmarc[0]], refs=[R_DMARC]))
        if "rua" not in t:
            out.append(Finding("MAIL-DMARC-RUA", area_enf, "medium", "small",
                               f"{domain}'s DMARC has no rua address, so nobody sees who is sending as the domain",
                               "Add rua=mailto: to a mailbox or a DMARC reporting service", domain,
                               evidence=[dmarc[0]], refs=[R_DMARC]))
        else:
            for uri in t["rua"].split(","):
                m = re.match(r"\s*mailto:[^@]+@([^!\s]+)", uri)
                if m and not (m.group(1).lower() == domain or m.group(1).lower().endswith("." + domain)):
                    auth = f"{domain}._report._dmarc.{m.group(1).lower()}"
                    if not [x for x in r.txt(auth) if x.lower().startswith("v=dmarc1")]:
                        out.append(Finding("MAIL-DMARC-RUA-AUTH", area_enf, "low", "small",
                                           f"{domain} sends DMARC reports to {m.group(1)}, which hasn't published "
                                           "permission to receive them", "Ask the report receiver to publish the "
                                           f"record at {auth}", domain, refs=[R_DMARC]))

    for sel in dkim_selectors:
        recs_k = [x for x in r.txt(f"{sel}._domainkey.{domain}") if "p=" in x]
        if not recs_k:
            out.append(Finding("MAIL-DKIM-MISSING", area_auth, "high", "small",
                               f"{domain} has no DKIM key for selector {sel}", "Publish the key from the sending "
                               "service, or remove the selector from the inventory", domain, refs=[R_DKIM]))
            continue
        tags = parse_tags(recs_k[0])
        bits = dkim_key_bits(recs_k[0])
        if bits == 0:
            out.append(Finding("MAIL-DKIM-REVOKED", area_auth, "info", "small",
                               f"{domain} selector {sel} is revoked (empty key)", "Remove the record if nothing "
                               "signs with it", domain, refs=[R_DKIM]))
        elif bits is not None and bits < 1024:
            out.append(Finding("MAIL-DKIM-WEAK", area_auth, "high", "small",
                               f"{domain} selector {sel} uses a {bits}-bit key, below the 1024-bit minimum",
                               "Rotate to a 2048-bit key", domain, refs=[R_DKIM_KEYS]))
        elif bits is not None and bits < 2048 and tags.get("k", "rsa") == "rsa":
            out.append(Finding("MAIL-DKIM-1024", area_auth, "low", "small",
                               f"{domain} selector {sel} uses a {bits}-bit key", "Rotate to 2048 bits at the next "
                               "key change", domain, refs=[R_DKIM_KEYS]))
        if "y" in tags.get("t", "").split(":"):
            out.append(Finding("MAIL-DKIM-TESTING", area_auth, "medium", "small",
                               f"{domain} selector {sel} is in test mode (t=y), so receivers may ignore it",
                               "Remove t=y", domain, refs=[R_DKIM]))

    sts = [x for x in r.txt(f"_mta-sts.{domain}") if x.lower().startswith("v=stsv1")]
    policy = r.https_text(f"https://mta-sts.{domain}/.well-known/mta-sts.txt") if sts else None
    if not sts:
        out.append(Finding("MAIL-MTASTS-MISSING", area_tr, "medium", "medium",
                           f"{domain} doesn't publish MTA-STS, so mail sent to it can be downgraded to plain text",
                           "Publish an MTA-STS policy in testing mode, then enforce", domain, refs=[R_MTASTS]))
    elif policy is None:
        out.append(Finding("MAIL-MTASTS-POLICY", area_tr, "medium", "small",
                           f"{domain} announces MTA-STS but its policy file can't be fetched",
                           f"Serve https://mta-sts.{domain}/.well-known/mta-sts.txt", domain, refs=[R_MTASTS]))
    else:
        mode = re.search(r"(?mi)^mode:\s*(\w+)", policy)
        if not mode or mode.group(1).lower() != "enforce":
            out.append(Finding("MAIL-MTASTS-TESTING", area_tr, "low", "small",
                               f"{domain}'s MTA-STS policy is in {mode.group(1) if mode else 'an unknown'} mode",
                               "Switch to mode: enforce once TLS reports are clean", domain, refs=[R_MTASTS]))
    if not [x for x in r.txt(f"_smtp._tls.{domain}") if x.lower().startswith("v=tlsrptv1")]:
        out.append(Finding("MAIL-TLSRPT", area_tr, "low", "small",
                           f"{domain} doesn't ask for TLS failure reports", "Publish a TLS-RPT record", domain,
                           refs=[R_TLSRPT]))
    return out

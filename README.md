# identity-email-posture

A lab tool for the first 90 days of an identity and email security program: it reads what
the identity and email systems say today and turns it into a scored list of gaps and a
30/60/90-day plan.

* **Identity across five groups.** Employees, contractors, partners, applications, and
  non-human identities, including AI agents. It looks at MFA strength by group, admins,
  leavers, stale accounts, contractor end dates, partner sponsors, SSO and SCIM coverage,
  risky OAuth consent, service accounts, API keys, and conditional access policy gaps.
* **Email authentication.** SPF (including the 10-lookup limit, counted the way receivers
  count it), DKIM key strength, DMARC policy, MTA-STS and TLS-RPT for each sending domain,
  plus the lock-down that domains which never send mail need.
* **DMARC reports.** Parses aggregate reports to show which of your own services would break
  at `p=reject`, who is spoofing you, and whether each domain is ready for the next policy
  step.
* **Strategy.** A scorecard by area and a roadmap that places each finding by risk and effort,
  with references to NIST SP 800-63B and 800-53, CISA guidance, and the email RFCs.

AI agents are counted as identities. The tool can read agents straight from
[governed-agent-platform](https://github.com/jfaturoti/governed-agent-platform)'s database
and flag ones running after their approval ended, without an owner, or acting on patient data
with no human approval step.

It's plain Python with no dependencies, it runs offline on made-up data, and nothing here
comes from a real organization.

## Try it

```bash
python -m iep demo
```

```
Example Health, as of 2026-12-28
  area                   score  grade  findings  worst
  Workforce identity         0    F           7  critical
  External identity          0    F           7  critical
  Applications              46    D           6  high
  Non-human identity        31    F           7  high
  AI agents                 25    F           5  critical
  Access policy             33    F           5  high
  Email authentication      60    C           4  high
  Email enforcement          1    F           9  high
  Email transport           94    A           2  low

  30 days:
    [critical] 2 of 6 admins can sign in without phishing-resistant MFA
    [critical] 2 accounts are still enabled after HR recorded the person as gone
    [critical] 1 AI agent is still deployed after its approval ended
    [critical] 1 contractor or partner account holds admin roles
    ...

  DMARC example-careers.test: 100.0% of legitimate mail passes over 16 days; 48 spoofed messages.
  Raise pct from 50 to 100 at quarantine, then move to p=reject

  DMARC example-health.test: 91.9% of legitimate mail passes over 21 days; 418 spoofed messages.
  Not ready: 91.9% of legitimate mail passes; fix the failing senders to reach 98%
  skipped report suspicious.xml: report contains a DTD or entity declaration; refused
```

The example organization is deliberately in poor shape, so every check has something to
find.

Full report, as Markdown and JSON:

```bash
python -m iep scan --identity examples/identity.json \
  --email examples/email.json --zone examples/dns-zone.json --dmarc examples/dmarc \
  --out report.md --json report.json
```

`scan` exits 1 when there's a finding at or above `--fail-on` (default `critical`), so it can
gate a pipeline.

Live checks for one domain, over DNS-over-HTTPS:

```bash
python -m iep dns example.org --selector selector1 --selector google
python -m iep dns old-brand.example --parked
```

## What it checks

### Identity

| Check | What it finds | Area |
|---|---|---|
| IAM-MFA-NONE, IAM-MFA-WEAK, IAM-MFA-PR | People with no MFA, only SMS, voice or email codes, or no phishing-resistant method, by group | Workforce, External |
| IAM-ADMIN-MFA, IAM-ADMIN-SEP | Admins without phishing-resistant MFA; admin roles on everyday accounts | Workforce |
| IAM-LEAVER, IAM-STALE | Accounts enabled after HR termination; no sign-in for 90+ days | Workforce |
| IAM-CONTRACTOR-ENDED, IAM-CONTRACTOR-NOEND | Contractors past their end date or with none | External |
| IAM-PARTNER-SPONSOR, IAM-EXTERNAL-ADMIN | Partners with no active sponsor; outside accounts holding admin roles | External |
| IAM-APP-SSO, IAM-APP-SCIM, IAM-APP-LOCAL | Apps off SSO (sensitive data first), without SCIM, or still allowing local passwords | Applications |
| IAM-OAUTH, IAM-OAUTH-UNVERIFIED | User-consented apps with mail or file access; unverified publishers | Applications |
| IAM-NHI-OWNER, IAM-NHI-INTERACTIVE, IAM-NHI-ROTATION | Service accounts with no owner, interactive sign-in, or year-old passwords | Non-human |
| IAM-KEY-OWNER, IAM-KEY-EXPIRY, IAM-KEY-AGE, IAM-KEY-UNUSED | API keys owned by leavers, with no expiry, old, or unused | Non-human |
| IAM-AGENT-LAPSED, IAM-AGENT-OWNER, IAM-AGENT-NOEXPIRY, IAM-AGENT-AUTONOMY | AI agents past approval, ownerless, with no end date, or acting on sensitive data alone | AI agents |
| IAM-CA-MFA, IAM-CA-EXCLUDE, IAM-CA-LEGACY, IAM-CA-ADMIN, IAM-CA-REPORTONLY, IAM-CA-GUESTS, IAM-BREAKGLASS | No MFA policy for everyone, exclusions, legacy sign-in, admin strength, report-only policies, guests left out, break-glass count | Access policy |

### Email

| Check | What it finds | Area |
|---|---|---|
| MAIL-SPF-MISSING, -MULTIPLE, -OPEN, -LOOKUPS, -VOID, -LOOP, -PTR | No SPF, two records, `+all` or `?all`, over 10 lookups, includes that point at nothing, loops, `ptr` | Authentication |
| MAIL-DKIM-MISSING, -WEAK, -1024, -TESTING, -REVOKED | Missing selectors, keys under 1024 or at 1024 bits (read from the key itself), test mode | Authentication |
| MAIL-DMARC-MISSING, -NONE, -QUARANTINE, -PCT, -SUBDOMAIN, -RUA, -RUA-AUTH | No DMARC, policy short of reject, partial pct, weaker subdomains, no reports, unauthorized report receiver | Enforcement |
| MAIL-PARKED | Domains that don't send mail but lack SPF `-all`, DMARC reject and a null MX | Enforcement |
| MAIL-DMARC-SENDERS, -UNKNOWN, -SPOOFED | From reports: your services failing DMARC, unknown sources passing, spoofed volume | Enforcement |
| MAIL-MTASTS-MISSING, -POLICY, -TESTING, MAIL-TLSRPT | No MTA-STS, an unreachable policy, testing mode, no TLS reports | Transport |

## How the roadmap is built

| Risk | Small effort | Medium effort | Large effort |
|---|---|---|---|
| Critical | 30 days | 30 days | 60 days |
| High | 30 days | 60 days | 90 days |
| Medium | 60 days | 90 days | 90 days |
| Low | 90 days | Later | Later |

Within a phase, higher risk comes first, then lower effort, then the finding that covers
more accounts or domains. The point is to close the cheap holes an attacker would use first
(leavers, admins without strong MFA, open SPF) while the long projects, such as passkeys for
everyone and SSO for every app, are started in parallel.

## DMARC: the path to reject

For each domain, the reports are sorted into known senders (from `email.json`), unknown
sources passing, and unknown sources failing. A domain is ready for the next step when:

| Now | Ready when | Next step |
|---|---|---|
| `p=none` | 14+ days of reports and 98% of legitimate mail passing | `p=quarantine; pct=25`, then 50 and 100 a week apart |
| `p=quarantine` | 99% of legitimate mail passing | raise `pct` to 100 if needed, then `p=reject` |
| `p=reject` | | keep watching reports for new senders |

Reports come from outside, so they're handled as hostile input: a size limit before and
after decompression, one report per zip, and anything with a DTD or entity declaration is
refused before parsing.

## Inputs

* `examples/identity.json`: one vendor-neutral export of users, HR status, apps, OAuth
  grants, service accounts, API keys, conditional access policies, break-glass accounts and
  AI agents. See [docs/export-format.md](docs/export-format.md) for every field.
* `examples/email.json`: domains (sending or parked, with DKIM selectors) and the known
  sender inventory for DMARC.
* `examples/dns-zone.json`: DNS records for offline runs. Use `--live` instead to look them up.
* `examples/dmarc/`: aggregate reports as `.xml`, `.xml.gz` or `.zip`.
* `--agp-db`: governed-agent-platform's SQLite database, opened read-only.

## Tests

```bash
pip install pytest ruff
ruff check .
pytest -q
```

The tests cover each identity check on a clean organization and on the example one; SPF
lookup counting with nested includes, void lookups and loops; DKIM key sizes read from real
2048- and 1024-bit keys and a hand-built 512-bit key; every DMARC policy step; DMARC reports
with an entity attack, a decompression bomb, a zip holding two files, bad IPs, broken XML and
duplicates; the roadmap placement table; the DNS-over-HTTPS parser against a stand-in
resolver; and reading agents from a governed-agent-platform database.

## Limits

* It reads exports; it doesn't connect to Entra ID, Okta or an HR system. Each organization
  needs a small script to produce `identity.json` from its own systems.
* DKIM selectors can't be discovered from DNS, so they must be listed per domain.
* Live DNS checks were tested against a stand-in resolver, not the public internet.
* The look-alike domain watch is planned, not built.

## Releases and supply chain

* Every GitHub Action in CI is pinned to a full commit hash, and Dependabot proposes updates
  weekly.
* Tagging a version (`git tag v0.1.0 && git push --tags`) publishes the tagged source as a
  release with SHA-256 checksums, an SPDX SBOM, and build-provenance and SBOM attestations
  signed through Sigstore. Check a download with:

  ```bash
  gh attestation verify identity-email-posture-0.1.0.tar.gz --repo jfaturoti/identity-email-posture
  ```

"""Identity posture across five populations: employees, contractors, partners,
applications and non-human identities, including AI agents.

Input is one vendor-neutral JSON export (docs/export-format.md), so the same checks work
whether the data came from Entra ID, Okta, Active Directory or an HR system. AI agents can
also be read straight from governed-agent-platform's database.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

from .model import Finding, sample

WEAK_MFA = {"sms", "voice", "email"}
PHISHING_RESISTANT = {"fido2", "passkey", "windows_hello", "piv", "certificate"}
POPULATIONS = ("employee", "contractor", "partner")
RISKY_SCOPES = {
    "mail.read", "mail.readwrite", "mail.send", "mailboxsettings.readwrite", "files.read.all", "files.readwrite.all",
    "sites.readwrite.all", "directory.readwrite.all", "user.readwrite.all", "application.readwrite.all",
    "full_access_as_user", "https://mail.google.com/", "https://www.googleapis.com/auth/drive",
}
SENSITIVE_DATA = {"phi", "pii", "financial", "confidential"}
STALE_DAYS, KEY_AGE_DAYS, PASSWORD_AGE_DAYS = 90, 90, 365
AREA = {"employee": "Workforce identity", "contractor": "External identity", "partner": "External identity"}
REF_AAL = "NIST SP 800-63B (authenticator assurance levels)"
REF_IA2, REF_AC2, REF_AC6, REF_IA5 = "NIST SP 800-53 IA-2", "NIST SP 800-53 AC-2", "NIST SP 800-53 AC-6", \
    "NIST SP 800-53 IA-5"
REF_CISA_PR = "CISA, Implementing Phishing-Resistant MFA"


def _date(text: str | None) -> dt.date | None:
    return dt.date.fromisoformat(text[:10]) if text else None


class Identity:
    def __init__(self, data: dict) -> None:
        self.d = data
        self.as_of = _date(data.get("as_of")) or dt.date.today()
        self.users = data.get("users", [])
        self.hr = {h["hr_id"]: h for h in data.get("hr", [])}
        self.by_id = {u["id"]: u for u in self.users}
        self.break_glass = set(data.get("break_glass", []))

    @classmethod
    def load(cls, path: Path) -> Identity:
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def days_since(self, text: str | None) -> int | None:
        d = _date(text)
        return None if d is None else (self.as_of - d).days

    def active_person(self, uid: str | None) -> bool:
        u = self.by_id.get(uid or "")
        if not u or not u.get("enabled", True):
            return False
        h = self.hr.get(u.get("hr_id", ""))
        return not (h and h.get("status") == "terminated")

    def enabled(self, kind: str | None = None) -> list[dict]:
        return [u for u in self.users if u.get("enabled", True) and u["id"] not in self.break_glass
                and (kind is None or u.get("type") == kind)]

    # people ---------------------------------------------------------------------------
    def mfa(self) -> list[Finding]:
        out = []
        for kind in POPULATIONS:
            people = self.enabled(kind)
            if not people:
                continue
            none = [u["id"] for u in people if not set(u.get("mfa", [])) - {"none"}]
            weak = [u["id"] for u in people if set(u.get("mfa", [])) and set(u["mfa"]) <= WEAK_MFA]
            no_pr = [u["id"] for u in people if not set(u.get("mfa", [])) & PHISHING_RESISTANT]
            if none:
                out.append(Finding("IAM-MFA-NONE", AREA[kind], "critical", "medium",
                                   f"{len(none)} of {len(people)} {kind}s can sign in with a password alone",
                                   "Require MFA at sign-in for everyone in this group, starting with registration "
                                   "campaigns and a cut-off date", kind, len(none), sample(none),
                                   [REF_IA2, REF_AAL]))
            if weak:
                out.append(Finding("IAM-MFA-WEAK", AREA[kind], "high", "medium",
                                   f"{len(weak)} {kind}s only have SMS, voice or email codes, which can be phished "
                                   "or SIM-swapped", "Move them to an authenticator app now and to passkeys or "
                                   "security keys next", kind, len(weak), sample(weak), [REF_AAL, REF_CISA_PR]))
            share = 1 - len(no_pr) / len(people)
            if no_pr and kind == "employee":
                out.append(Finding("IAM-MFA-PR", AREA[kind], "medium", "large",
                                   f"{share:.0%} of employees have phishing-resistant MFA (passkeys, security keys "
                                   "or Windows Hello)", "Roll out passkeys by group, then make them required "
                                   "for remote access and sensitive apps", kind, len(no_pr), sample(no_pr),
                                   [REF_AAL, REF_CISA_PR]))
        admins = [u for u in self.enabled() if u.get("admin_roles")]
        weak_admins = [u["id"] for u in admins if not set(u.get("mfa", [])) & PHISHING_RESISTANT]
        if weak_admins:
            out.append(Finding("IAM-ADMIN-MFA", "Workforce identity", "critical", "small",
                               f"{len(weak_admins)} of {len(admins)} admins can sign in without phishing-resistant MFA",
                               "Issue security keys to every admin and require them for admin roles", "admins",
                               len(weak_admins), sample(weak_admins), [REF_AAL, REF_CISA_PR, REF_AC6]))
        daily = [u["id"] for u in admins if u.get("daily_account")]
        if daily:
            out.append(Finding("IAM-ADMIN-SEP", "Workforce identity", "medium", "medium",
                               f"{len(daily)} admin roles sit on everyday accounts that also read email and browse",
                               "Give admins a separate admin account, or make the roles just-in-time with approval",
                               "admins", len(daily), sample(daily), [REF_AC6]))
        return out

    def lifecycle(self) -> list[Finding]:
        out = []
        leavers = [u["id"] for u in self.enabled() if self.hr.get(u.get("hr_id", ""), {}).get("status") == "terminated"]
        if leavers:
            out.append(Finding("IAM-LEAVER", "Workforce identity", "critical", "small",
                               f"{len(leavers)} accounts are still enabled after HR recorded the person as gone",
                               "Disable them today, then drive offboarding from the HR feed so it can't lag",
                               "leavers", len(leavers), sample(leavers), [REF_AC2]))
        stale = []
        for u in self.enabled():
            if u.get("type") == "service":
                continue
            since = self.days_since(u.get("last_sign_in"))
            if (since is not None and since > STALE_DAYS) or (since is None and
                                                              (self.days_since(u.get("created")) or 0) > 30):
                stale.append(u["id"])
        if stale:
            out.append(Finding("IAM-STALE", "Workforce identity", "medium", "small",
                               f"{len(stale)} enabled accounts haven't signed in for {STALE_DAYS}+ days",
                               "Confirm with each manager, then disable; automate it at 90 days", "stale accounts",
                               len(stale), sample(stale), [REF_AC2]))
        contractors = self.enabled("contractor")
        no_end = [u["id"] for u in contractors if not u.get("end_date")]
        past = [u["id"] for u in contractors if u.get("end_date") and _date(u["end_date"]) < self.as_of]
        if past:
            out.append(Finding("IAM-CONTRACTOR-ENDED", "External identity", "high", "small",
                               f"{len(past)} contractor accounts are enabled past their contract end date",
                               "Disable them and make the end date expire the account by itself", "contractors",
                               len(past), sample(past), [REF_AC2]))
        if no_end:
            out.append(Finding("IAM-CONTRACTOR-NOEND", "External identity", "medium", "small",
                               f"{len(no_end)} contractor accounts have no end date",
                               "Require an end date (at most 12 months) and a renewal by the sponsor", "contractors",
                               len(no_end), sample(no_end), [REF_AC2]))
        partners = self.enabled("partner")
        orphan = [u["id"] for u in partners if not self.active_person(u.get("sponsor"))]
        if orphan:
            out.append(Finding("IAM-PARTNER-SPONSOR", "External identity", "high", "small",
                               f"{len(orphan)} partner accounts have no sponsor, or a sponsor who has left",
                               "Assign an active employee sponsor or disable; review partners every quarter",
                               "partners", len(orphan), sample(orphan), [REF_AC2]))
        ext_admin = [u["id"] for u in contractors + partners if u.get("admin_roles")]
        if ext_admin:
            out.append(Finding("IAM-EXTERNAL-ADMIN", "External identity", "critical", "small",
                               f"{len(ext_admin)} contractor or partner accounts hold admin roles",
                               "Remove standing admin from outside accounts; grant time-boxed access with approval",
                               "external admins", len(ext_admin), sample(ext_admin), [REF_AC6]))
        return out

    # applications -----------------------------------------------------------------------
    def apps(self) -> list[Finding]:
        out = []
        apps = self.d.get("apps", [])
        no_sso = [a for a in apps if a.get("sso", "none") == "none"]
        sensitive = [a["name"] for a in no_sso if set(a.get("data", [])) & SENSITIVE_DATA]
        other = [a["name"] for a in no_sso if a["name"] not in sensitive]
        if sensitive:
            out.append(Finding("IAM-APP-SSO", "Applications", "high", "medium",
                               f"{len(sensitive)} apps holding sensitive data use their own passwords instead of SSO",
                               "Put them behind SSO (SAML or OIDC) so MFA and offboarding apply", "apps",
                               len(sensitive), sample(sensitive), [REF_IA2]))
        if other:
            out.append(Finding("IAM-APP-SSO", "Applications", "medium", "medium",
                               f"{len(other)} more apps aren't behind SSO", "Add them to the SSO backlog by user count",
                               "apps", len(other), sample(other), [REF_IA2]))
        no_scim = [a["name"] for a in apps if a.get("sso", "none") != "none" and a.get("provisioning") != "scim"]
        if no_scim:
            out.append(Finding("IAM-APP-SCIM", "Applications", "medium", "medium",
                               f"{len(no_scim)} SSO apps create and remove accounts by hand, so leavers can keep "
                               "accounts inside them", "Turn on SCIM provisioning, starting with the largest apps",
                               "apps", len(no_scim), sample(no_scim), [REF_AC2]))
        local = [a["name"] for a in apps if a.get("sso", "none") != "none" and a.get("local_accounts")]
        if local:
            out.append(Finding("IAM-APP-LOCAL", "Applications", "medium", "small",
                               f"{len(local)} SSO apps still allow local password sign-in alongside SSO",
                               "Turn off local sign-in except for one documented break-glass account", "apps",
                               len(local), sample(local), [REF_IA2]))
        risky = [g for g in self.d.get("oauth_grants", []) if g.get("consent") == "user"
                 and {s.lower() for s in g.get("scopes", [])} & RISKY_SCOPES]
        if risky:
            out.append(Finding("IAM-OAUTH", "Applications", "high", "small",
                               f"{len(risky)} third-party apps got mail or file access through user consent, "
                               f"covering {sum(g.get('users', 1) for g in risky)} users",
                               "Review and revoke; then require admin approval for these permissions",
                               "oauth apps", len(risky),
                               sample(f"{g['app']} ({', '.join(sorted(set(g['scopes'])))})" for g in risky),
                               [REF_AC6]))
        unverified = [g["app"] for g in self.d.get("oauth_grants", []) if not g.get("publisher_verified")
                      and g not in risky]
        if unverified:
            out.append(Finding("IAM-OAUTH-UNVERIFIED", "Applications", "low", "small",
                               f"{len(unverified)} connected apps come from unverified publishers",
                               "Allow user consent only for verified publishers and low-risk permissions",
                               "oauth apps", len(unverified), sample(unverified), [REF_AC6]))
        return out

    # non-human identities -----------------------------------------------------------------
    def non_human(self) -> list[Finding]:
        out = []
        svc = self.d.get("service_accounts", [])
        orphan = [s["name"] for s in svc if not self.active_person(s.get("owner"))]
        if orphan:
            out.append(Finding("IAM-NHI-OWNER", "Non-human identity", "high", "small",
                               f"{len(orphan)} service accounts have no owner, or an owner who has left",
                               "Assign an owning team for each, or disable it after a two-week notice",
                               "service accounts",
                               len(orphan), sample(orphan), [REF_AC2]))
        interactive = [s["name"] for s in svc if s.get("interactive_login")]
        priv_inter = [s["name"] for s in svc if s.get("interactive_login") and s.get("privileged")]
        if priv_inter:
            out.append(Finding("IAM-NHI-INTERACTIVE", "Non-human identity", "high", "small",
                               f"{len(priv_inter)} privileged service accounts allow interactive sign-in",
                               "Block interactive sign-in and move their secrets into the vault", "service accounts",
                               len(priv_inter), sample(priv_inter), [REF_AC6]))
        elif interactive:
            out.append(Finding("IAM-NHI-INTERACTIVE", "Non-human identity", "medium", "small",
                               f"{len(interactive)} service accounts allow interactive sign-in",
                               "Block interactive sign-in for service accounts", "service accounts", len(interactive),
                               sample(interactive), [REF_AC6]))
        old = [s["name"] for s in svc if (self.days_since(s.get("password_last_set")) or 0) > PASSWORD_AGE_DAYS]
        if old:
            out.append(Finding("IAM-NHI-ROTATION", "Non-human identity", "medium", "medium",
                               f"{len(old)} service account passwords are over a year old",
                               "Rotate through the vault on a schedule, or move to managed identities",
                               "service accounts",
                               len(old), sample(old), [REF_IA5]))
        keys = self.d.get("api_keys", [])
        no_exp = [k["id"] for k in keys if not k.get("expires")]
        aged = [k["id"] for k in keys if (self.days_since(k.get("created")) or 0) > KEY_AGE_DAYS]
        unused = [k["id"] for k in keys if (self.days_since(k.get("last_used")) or 9999) > KEY_AGE_DAYS]
        gone = [k["id"] for k in keys if not self.active_person(k.get("owner"))]
        if gone:
            out.append(Finding("IAM-KEY-OWNER", "Non-human identity", "high", "small",
                               f"{len(gone)} API keys belong to people who have left or no one",
                               "Revoke them, and tie new keys to a team rather than a person", "api keys", len(gone),
                               sample(gone), [REF_IA5]))
        if no_exp:
            out.append(Finding("IAM-KEY-EXPIRY", "Non-human identity", "medium", "small",
                               f"{len(no_exp)} API keys never expire", "Set a 90-day maximum and rotate before expiry",
                               "api keys", len(no_exp), sample(no_exp), [REF_IA5]))
        if aged:
            out.append(Finding("IAM-KEY-AGE", "Non-human identity", "medium", "small",
                               f"{len(aged)} API keys are older than {KEY_AGE_DAYS} days", "Rotate them",
                               "api keys", len(aged), sample(aged), [REF_IA5]))
        if unused:
            out.append(Finding("IAM-KEY-UNUSED", "Non-human identity", "low", "small",
                               f"{len(unused)} API keys haven't been used in {KEY_AGE_DAYS}+ days",
                               "Revoke unused keys", "api keys", len(unused), sample(unused), [REF_IA5]))
        return out

    def agents(self, agents: list[dict]) -> list[Finding]:
        out = []
        if not agents:
            return out
        today = dt.datetime.combine(self.as_of, dt.time()).timestamp()
        live = [a for a in agents if a.get("state") == "deployed"]
        orphan = [a["name"] for a in agents if not self.active_person(a.get("owner"))]
        lapsed = [a["name"] for a in live if a.get("expires_at") and a["expires_at"] <= today]
        no_exp = [a["name"] for a in live if not a.get("expires_at")]
        sensitive_auto = [a["name"] for a in live if set(a.get("data_classes", [])) & {"pii", "phi"}
                          and a.get("autonomy") == "act"]
        out.append(Finding("IAM-AGENT-INVENTORY", "AI agents", "info", "small",
                           f"{len(agents)} AI agents found ({len(live)} deployed); they are identities too",
                           "Review agents in the same access reviews as people and service accounts", "ai agents",
                           len(agents), sample(a["name"] for a in agents), [REF_AC2]))
        if lapsed:
            out.append(Finding("IAM-AGENT-LAPSED", "AI agents", "critical", "small",
                               f"{len(lapsed)} AI agents are still deployed after their approval ended",
                               "Stop each one until it is re-reviewed; run the platform's expiry job daily",
                               "ai agents", len(lapsed), sample(lapsed), [REF_AC2]))
        if orphan:
            out.append(Finding("IAM-AGENT-OWNER", "AI agents", "high", "small",
                               f"{len(orphan)} AI agents have no owner, or an owner who has left",
                               "Assign an accountable owner before the next review, or retire the agent", "ai agents",
                               len(orphan), sample(orphan), [REF_AC2]))
        if no_exp:
            out.append(Finding("IAM-AGENT-NOEXPIRY", "AI agents", "high", "small",
                               f"{len(no_exp)} deployed AI agents have no approval end date",
                               "Give every agent approval an end date (90 to 180 days by risk)", "ai agents",
                               len(no_exp), sample(no_exp), [REF_AC2]))
        if sensitive_auto:
            out.append(Finding("IAM-AGENT-AUTONOMY", "AI agents", "high", "medium",
                               f"{len(sensitive_auto)} AI agents act on personal or patient data with no human "
                               "approval step", "Require a person to approve each action for these agents",
                               "ai agents", len(sensitive_auto), sample(sensitive_auto), [REF_AC6]))
        return out

    # access policy -------------------------------------------------------------------------
    def policies(self) -> list[Finding]:
        out = []
        pols = self.d.get("conditional_access", [])
        on = [p for p in pols if p.get("state") == "enabled"]

        def covers_all(p) -> bool:
            return "all" in p.get("users", {}).get("include", [])

        mfa_all = [p for p in on if covers_all(p) and set(p.get("grant", [])) & {"mfa", "phishing_resistant_mfa"}]
        if not mfa_all:
            out.append(Finding("IAM-CA-MFA", "Access policy", "critical", "small",
                               "No enabled policy requires MFA for all users",
                               "Create one policy requiring MFA for all users and all apps, excluding only "
                               "break-glass accounts", "policy", refs=[REF_IA2]))
        for p in mfa_all:
            extra = [g for g in p.get("users", {}).get("exclude", []) if g not in self.break_glass]
            if extra:
                out.append(Finding("IAM-CA-EXCLUDE", "Access policy", "high", "small",
                                   f"The MFA policy '{p['name']}' excludes {', '.join(extra)}",
                                   "Remove the exclusions; give anyone who truly can't use MFA a documented, "
                                   "time-boxed exception", "policy", len(extra), sample(extra), [REF_IA2]))
        legacy = [p for p in on if "legacy" in p.get("conditions", {}).get("client_apps", [])
                  and "block" in p.get("grant", [])]
        if not legacy:
            out.append(Finding("IAM-CA-LEGACY", "Access policy", "high", "small",
                               "Legacy sign-in methods (IMAP, POP, basic auth) aren't blocked, and they skip MFA",
                               "Block legacy authentication for all users; check sign-in logs first for anything "
                               "still using it", "policy", refs=[REF_IA2]))
        admin_pr = [p for p in on if "admins" in p.get("users", {}).get("include", [])
                    and "phishing_resistant_mfa" in p.get("grant", [])]
        if not admin_pr:
            out.append(Finding("IAM-CA-ADMIN", "Access policy", "high", "small",
                               "No policy requires phishing-resistant MFA for admin roles",
                               "Require security keys or passkeys for every admin role", "policy",
                               refs=[REF_AAL, REF_CISA_PR]))
        report_only = [p["name"] for p in pols if p.get("state") == "report_only"]
        if report_only:
            out.append(Finding("IAM-CA-REPORTONLY", "Access policy", "medium", "small",
                               f"{len(report_only)} access policies are in report-only mode and enforce nothing",
                               "Review their sign-in impact reports and switch them on, or delete them", "policy",
                               len(report_only), sample(report_only), [REF_IA2]))
        guests_out = [p["name"] for p in mfa_all if "guests" in p.get("users", {}).get("exclude", [])]
        if guests_out:
            out.append(Finding("IAM-CA-GUESTS", "Access policy", "high", "small",
                               "Guests and partners are left out of the MFA policy",
                               "Include guests, and trust partner MFA only where cross-tenant settings allow it",
                               "policy", len(guests_out), sample(guests_out), [REF_IA2]))
        n = len(self.break_glass)
        if n != 2:
            out.append(Finding("IAM-BREAKGLASS", "Access policy", "low" if n else "medium", "small",
                               f"{n} break-glass accounts are defined; two is the usual number",
                               "Keep two cloud-only emergency accounts with security keys, excluded from policies, "
                               "and alert on every sign-in", "policy", refs=[REF_AC2]))
        return out

    def run(self, agents: list[dict] | None = None) -> list[Finding]:
        agents = agents if agents is not None else self.d.get("agents", [])
        return self.mfa() + self.lifecycle() + self.apps() + self.non_human() + self.agents(agents) + self.policies()


def agents_from_agp(db_path: Path) -> list[dict]:
    """Read AI agents from governed-agent-platform's database, read-only."""
    uri = f"file:{db_path.resolve()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT name, version, state, expires_at, manifest FROM agents WHERE state NOT IN "
                          "('superseded') ORDER BY id").fetchall()
    out = {}
    for r in rows:
        m = json.loads(r["manifest"])["manifest"]
        out[r["name"]] = {"name": r["name"], "version": r["version"], "state": r["state"],
                          "expires_at": r["expires_at"],
                          "owner": m.get("owner"), "team": m.get("team"), "data_classes": m.get("data_classes", []),
                          "autonomy": m.get("autonomy")}
    return list(out.values())

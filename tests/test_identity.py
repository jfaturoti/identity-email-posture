import sqlite3

from conftest import by, checks

from iep.identity import Identity, agents_from_agp


def run(data, agents=None):
    return Identity(data).run(agents)


def minimal():
    return {"as_of": "2026-12-28", "break_glass": ["bg-01", "bg-02"],
            "users": [{"id": "a", "type": "employee", "mfa": ["fido2"], "last_sign_in": "2026-12-27",
                       "admin_roles": ["Global Administrator"], "hr_id": "1"},
                      {"id": "bg-01", "type": "employee", "mfa": ["fido2"]},
                      {"id": "bg-02", "type": "employee", "mfa": ["fido2"]}],
            "hr": [{"hr_id": "1", "status": "active"}],
            "conditional_access": [
                {"name": "mfa", "state": "enabled", "users": {"include": ["all"], "exclude": ["bg-01", "bg-02"]},
                 "grant": ["mfa"]},
                {"name": "legacy", "state": "enabled", "users": {"include": ["all"]},
                 "conditions": {"client_apps": ["legacy"]}, "grant": ["block"]},
                {"name": "admins", "state": "enabled", "users": {"include": ["admins"]},
                 "grant": ["phishing_resistant_mfa"]}]}


def test_clean_org_has_no_findings():
    assert run(minimal()) == []


def test_example_org_hits_every_identity_area(ident_data):
    found = checks(run(ident_data))
    for c in ("IAM-MFA-NONE", "IAM-MFA-WEAK", "IAM-MFA-PR", "IAM-ADMIN-MFA", "IAM-ADMIN-SEP", "IAM-LEAVER",
              "IAM-STALE", "IAM-CONTRACTOR-ENDED", "IAM-CONTRACTOR-NOEND", "IAM-PARTNER-SPONSOR",
              "IAM-EXTERNAL-ADMIN", "IAM-APP-SSO", "IAM-APP-SCIM", "IAM-APP-LOCAL", "IAM-OAUTH", "IAM-NHI-OWNER",
              "IAM-NHI-INTERACTIVE", "IAM-NHI-ROTATION", "IAM-KEY-OWNER", "IAM-KEY-EXPIRY", "IAM-AGENT-LAPSED",
              "IAM-AGENT-OWNER", "IAM-AGENT-NOEXPIRY", "IAM-AGENT-AUTONOMY", "IAM-CA-EXCLUDE", "IAM-CA-LEGACY",
              "IAM-CA-ADMIN", "IAM-CA-REPORTONLY", "IAM-CA-GUESTS"):
        assert c in found, c


def test_mfa_counts_by_population(ident_data):
    fs = by(run(ident_data), "IAM-MFA-NONE")
    got = {f.subject: f.count for f in fs}
    assert got == {"employee": 4, "contractor": 1, "partner": 2}


def test_break_glass_not_counted_as_admins_or_stale():
    d = minimal()
    d["users"][1]["last_sign_in"] = "2025-01-01"
    assert run(d) == []


def test_leaver_and_sponsor_logic():
    d = minimal()
    d["hr"].append({"hr_id": "2", "status": "terminated"})
    d["users"] += [{"id": "gone", "type": "employee", "mfa": ["fido2"], "hr_id": "2", "last_sign_in": "2026-12-20"},
                   {"id": "p1", "type": "partner", "mfa": ["fido2"], "sponsor": "gone", "last_sign_in": "2026-12-20"},
                   {"id": "p2", "type": "partner", "mfa": ["fido2"], "sponsor": "a", "last_sign_in": "2026-12-20"}]
    fs = run(d)
    assert by(fs, "IAM-LEAVER")[0].evidence == ["gone"]
    assert by(fs, "IAM-PARTNER-SPONSOR")[0].evidence == ["p1"]


def test_policy_gaps():
    d = minimal()
    d["conditional_access"][1]["state"] = "report_only"
    d["conditional_access"][0]["users"]["exclude"].append("guests")
    d["break_glass"] = ["bg-01"]
    found = checks(run(d))
    assert {"IAM-CA-LEGACY", "IAM-CA-REPORTONLY", "IAM-CA-GUESTS", "IAM-CA-EXCLUDE", "IAM-BREAKGLASS"} <= found
    d["conditional_access"] = []
    assert "IAM-CA-MFA" in checks(run(d))


def test_oauth_scope_matching_is_case_insensitive():
    d = minimal()
    d["oauth_grants"] = [{"app": "x", "consent": "user", "publisher_verified": True, "scopes": ["MAIL.READWRITE"]},
                         {"app": "y", "consent": "admin", "publisher_verified": True, "scopes": ["Mail.Read"]}]
    assert by(run(d), "IAM-OAUTH")[0].evidence[0].startswith("x ")


def test_singular_titles(ident_data):
    titles = [f.title for f in run(ident_data)]
    assert "1 AI agent is still deployed after its approval ended" in titles
    assert not any(t.startswith("1 ") and " are " in t.split(",")[0] for t in titles)


def test_agents_from_agp_database(tmp_path):
    db = tmp_path / "agp.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE agents (id INTEGER PRIMARY KEY, name TEXT, version TEXT, state TEXT, "
                  "expires_at REAL, manifest TEXT)")
        m = '{"manifest": {"owner": "a", "team": "t", "data_classes": ["phi"], "autonomy": "act"}, "prompt": "p"}'
        c.execute("INSERT INTO agents (name, version, state, expires_at, manifest) VALUES "
                  "('x', '1.0.0', 'superseded', NULL, ?), ('x', '1.1.0', 'deployed', NULL, ?)", (m, m))
    agents = agents_from_agp(db)
    assert agents == [{"name": "x", "version": "1.1.0", "state": "deployed", "expires_at": None, "owner": "a",
                       "team": "t", "data_classes": ["phi"], "autonomy": "act"}]
    found = checks(run(minimal(), agents))
    assert {"IAM-AGENT-NOEXPIRY", "IAM-AGENT-AUTONOMY", "IAM-AGENT-INVENTORY"} <= found

import gzip
import io
import json
import zipfile

import pytest
from conftest import EX, by, checks

from iep import cli, dmarc, roadmap
from iep.identity import Identity
from iep.model import Finding

KNOWN = json.loads((EX / "email.json").read_text())["known_senders"]


def test_load_example_reports():
    reports, errors = dmarc.load_dir(EX / "dmarc")
    assert len(reports) == 37 and len(errors) == 1 and "DTD" in errors[0]
    sums = {s.domain: s for s in dmarc.summarize(reports, KNOWN)}
    h, c = sums["example-health.test"], sums["example-careers.test"]
    assert h.failing_senders == {"Marketing platform": 2520}
    assert h.unknown_passing == {"100.64.33.7": 75}
    assert round(h.days) == 21 and 0.9 < h.legit_rate < 0.95 and "Not ready" in h.next_step()
    assert c.legit_rate == 1.0 and "Raise pct from 50" in c.next_step()


def test_findings_from_reports():
    reports, _ = dmarc.load_dir(EX / "dmarc")
    found = checks(dmarc.findings(dmarc.summarize(reports, KNOWN)))
    assert {"MAIL-DMARC-SENDERS", "MAIL-DMARC-UNKNOWN", "MAIL-DMARC-SPOOFED"} <= found


def xml(domain="d.test", p="none", rows=(("192.0.2.1", 5, "pass", "pass"),), begin=0, rid="1"):
    recs = "".join(f"<record><row><source_ip>{ip}</source_ip><count>{n}</count><policy_evaluated><dkim>{d}</dkim>"
                   f"<spf>{s}</spf></policy_evaluated></row><identifiers><header_from>{domain}</header_from>"
                   f"</identifiers></record>" for ip, n, d, s in rows)
    return (f"<feedback><report_metadata><org_name>R</org_name><report_id>{rid}</report_id><date_range><begin>{begin}"
            f"</begin><end>{begin + 86400}</end></date_range></report_metadata><policy_published><domain>{domain}"
            f"</domain><p>{p}</p></policy_published>{recs}</feedback>").encode()


def test_hostile_inputs(tmp_path):
    (tmp_path / "entity.xml").write_bytes(b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><feedback>&e;</feedback>')
    (tmp_path / "bomb.xml.gz").write_bytes(gzip.compress(b"<feedback>" + b" " * (dmarc.MAX_XML + 10) + b"</feedback>"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.xml", xml())
        z.writestr("b.xml", xml(rid="2"))
    (tmp_path / "two.zip").write_bytes(buf.getvalue())
    (tmp_path / "bad-ip.xml").write_bytes(xml(rows=(("not-an-ip", 1, "pass", "pass"),)))
    (tmp_path / "broken.xml").write_bytes(b"<feedback><oops>")
    (tmp_path / "ok.xml").write_bytes(xml())
    (tmp_path / "dup.xml").write_bytes(xml())
    reports, errors = dmarc.load_dir(tmp_path)
    assert len(reports) == 1 and len(errors) == 5
    text = " ".join(errors)
    assert "DTD" in text and "larger than allowed" in text and "exactly one" in text and "valid XML" in text


def test_readiness_thresholds():
    known = [{"name": "corp", "ips": ["192.0.2.0/24"]}]
    def step(rows, p="none", days=15):
        reps = [dmarc.parse(xml(p=p, rows=rows, begin=d * 86400, rid=str(d))) for d in range(days)]
        return dmarc.summarize(reps, known)[0].next_step()
    assert "Ready: move to p=quarantine" in step((("192.0.2.1", 99, "pass", "pass"), ("192.0.2.2", 1, "fail", "fail")))
    assert "Not ready" in step((("192.0.2.1", 90, "pass", "pass"), ("192.0.2.2", 10, "fail", "fail")))
    assert "Ready: move to p=reject" in step((("192.0.2.1", 100, "pass", "pass"),), p="quarantine")
    assert "At p=reject" in step((("192.0.2.1", 100, "pass", "pass"),), p="reject")
    assert "Collect at least" in step((("192.0.2.1", 100, "pass", "pass"),), days=5)


def f(sev, eff, area="Applications", check="X"):
    return Finding(check, area, sev, eff, f"{sev} {eff}", "fix")


@pytest.mark.parametrize("sev, eff, phase", [
    ("critical", "small", "30 days"), ("critical", "large", "60 days"), ("high", "small", "30 days"),
    ("high", "medium", "60 days"), ("high", "large", "90 days"), ("medium", "small", "60 days"),
    ("medium", "large", "90 days"), ("low", "small", "90 days"), ("low", "large", "Later"), ("info", "small", None),
])
def test_phases(sev, eff, phase):
    assert roadmap.phase(f(sev, eff)) == phase


def test_plan_order_and_scorecard():
    fs = [f("high", "small", check="B"), f("critical", "medium", check="A"), f("critical", "small", check="C")]
    assert [x.check for x in roadmap.plan(fs)["30 days"]] == ["C", "A", "B"]
    card = {c["area"]: c for c in roadmap.scorecard(fs)}
    assert card["Applications"]["score"] == 25 and card["Email transport"]["score"] == 100


def test_bad_severity_rejected():
    with pytest.raises(ValueError):
        Finding("X", "Applications", "urgent", "small", "t", "f")


def test_reports_render(tmp_path):
    out, js = tmp_path / "r.md", tmp_path / "r.json"
    code = cli.main(["scan", "--identity", str(EX / "identity.json"), "--email", str(EX / "email.json"),
                     "--zone", str(EX / "dns-zone.json"), "--dmarc", str(EX / "dmarc"), "--out", str(out),
                     "--json", str(js)])
    assert code == 1
    md = out.read_text()
    assert "## Scorecard" in md and "### 30 days" in md and "path to p=reject" in md
    data = json.loads(js.read_text())
    assert data["org"] == "Example Health" and len(data["findings"]) > 40
    assert cli.main(["scan", "--identity", str(EX / "identity.json"), "--fail-on", "none"]) == 0


def test_demo_and_arg_errors(capsys):
    assert cli.main(["demo"]) == 0
    assert "Example Health" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["scan", "--email", str(EX / "email.json")])


def test_identity_only_run():
    data = json.loads((EX / "identity.json").read_text())
    assert by(Identity(data).run(), "IAM-AGENT-INVENTORY")[0].count == 4

import base64

import pytest
from conftest import by, checks

from iep.dns import DohResolver, FixtureResolver
from iep.email import check_domain, count_spf, dkim_key_bits


def clean_zone(key):
    return {"txt": {"good.test": ["v=spf1 ip4:192.0.2.0/24 -all"],
                    "_dmarc.good.test": ["v=DMARC1; p=reject; rua=mailto:dmarc@good.test"],
                    "s1._domainkey.good.test": [f"v=DKIM1; k=rsa; p={key}"],
                    "_mta-sts.good.test": ["v=STSv1; id=1"],
                    "_smtp._tls.good.test": ["v=TLSRPTv1; rua=mailto:t@good.test"],
                    "parked.test": ["v=spf1 -all"], "_dmarc.parked.test": ["v=DMARC1; p=reject"]},
            "mx": {"parked.test": [[0, "."]]},
            "https": {"https://mta-sts.good.test/.well-known/mta-sts.txt": "version: STSv1\nmode: enforce\n"}}


@pytest.fixture
def key2048(zone):
    rec = zone["txt"]["s1._domainkey.example-health.test"][0]
    return rec.split("p=", 1)[1]


def test_clean_domains(key2048):
    r = FixtureResolver(clean_zone(key2048))
    assert check_domain(r, "good.test", True, ["s1"]) == []
    assert check_domain(r, "parked.test", False, []) == []


def test_example_health_findings(zone):
    fs = check_domain(FixtureResolver(zone), "example-health.test", True, ["s1", "legacy", "mktg"])
    assert {"MAIL-SPF-LOOKUPS", "MAIL-DMARC-NONE", "MAIL-DMARC-RUA-AUTH", "MAIL-DKIM-MISSING", "MAIL-DKIM-1024",
            "MAIL-DKIM-TESTING", "MAIL-MTASTS-TESTING", "MAIL-TLSRPT"} <= checks(fs)
    assert by(fs, "MAIL-SPF-LOOKUPS")[0].count == 13


def test_spf_counting_rules():
    z = {"txt": {"d.test": ["v=spf1 include:a.test include:gone1.test include:gone2.test include:gone3.test "
                            "mx a ip4:1.2.3.4 -all"],
                 "a.test": ["v=spf1 include:b.test -all"], "b.test": ["v=spf1 include:a.test -all"]}}
    c = count_spf(FixtureResolver(z), "d.test")
    assert c.voids == 3 and c.loops and c.lookups >= 7
    fs = check_domain(FixtureResolver(z), "d.test", True, [])
    assert {"MAIL-SPF-VOID", "MAIL-SPF-LOOP"} <= checks(fs)


@pytest.mark.parametrize("spf, check", [
    ("v=spf1 +all", "MAIL-SPF-OPEN"), ("v=spf1 ip4:1.2.3.4 ?all", "MAIL-SPF-OPEN"),
    ("v=spf1 ptr -all", "MAIL-SPF-PTR"),
])
def test_spf_bad_qualifiers(spf, check):
    assert check in checks(check_domain(FixtureResolver({"txt": {"d.test": [spf]}}), "d.test", True, []))


def test_multiple_spf_and_missing_dmarc():
    r = FixtureResolver({"txt": {"d.test": ["v=spf1 -all", "v=spf1 ip4:1.1.1.1 -all"]}})
    assert {"MAIL-SPF-MULTIPLE", "MAIL-DMARC-MISSING"} <= checks(check_domain(r, "d.test", True, []))


def test_dmarc_policy_steps():
    def f(rec):
        z = {"txt": {"d.test": ["v=spf1 -all"], "_dmarc.d.test": [rec]}}
        return checks(check_domain(FixtureResolver(z), "d.test", True, []))
    assert "MAIL-DMARC-QUARANTINE" in f("v=DMARC1; p=quarantine; rua=mailto:x@d.test")
    assert "MAIL-DMARC-PCT" in f("v=DMARC1; p=reject; pct=25; rua=mailto:x@d.test")
    assert "MAIL-DMARC-SUBDOMAIN" in f("v=DMARC1; p=reject; sp=none; rua=mailto:x@d.test")
    assert "MAIL-DMARC-RUA" in f("v=DMARC1; p=reject")


def test_parked_domain_not_locked(zone):
    fs = check_domain(FixtureResolver(zone), "example-health-old.test", False, [])
    assert by(fs, "MAIL-PARKED")[0].count == 3


def test_dkim_key_sizes(zone):
    k2048 = zone["txt"]["s1._domainkey.example-health.test"][0]
    k1024 = zone["txt"]["legacy._domainkey.example-health.test"][0]
    assert dkim_key_bits(k2048) == 2048 and dkim_key_bits(k1024) == 1024
    assert dkim_key_bits("v=DKIM1; p=") == 0
    assert dkim_key_bits("v=DKIM1; k=ed25519; p=abc") == 256
    assert dkim_key_bits("v=DKIM1; p=" + base64.b64encode(b"junk").decode()) is None
    # 512-bit key: SubjectPublicKeyInfo built by hand around a 64-byte modulus
    modulus = b"\x00" + b"\xc1" * 64
    rsa = b"\x30" + bytes([len(modulus) + 2 + 5]) + b"\x02" + bytes([len(modulus)]) + modulus + b"\x02\x03\x01\x00\x01"
    bit = b"\x03" + bytes([len(rsa) + 1]) + b"\x00" + rsa
    alg = bytes.fromhex("300d06092a864886f70d0101010500")
    spki = b"\x30" + bytes([len(alg) + len(bit)]) + alg + bit
    weak = "v=DKIM1; p=" + base64.b64encode(spki).decode()
    assert dkim_key_bits(weak) == 512
    z = {"txt": {"d.test": ["v=spf1 -all"], "w._domainkey.d.test": [weak]}}
    assert "MAIL-DKIM-WEAK" in checks(check_domain(FixtureResolver(z), "d.test", True, ["w"]))


def test_doh_requires_https():
    with pytest.raises(ValueError):
        DohResolver("http://dns.example.test")
    assert DohResolver().https_text("http://mta-sts.example.test/x") is None


def test_doh_parsing(monkeypatch):
    import io
    import json as _json

    answers = {
        ("d.test", "TXT"): [{"type": 16, "data": '"v=spf1 " "ip4:192.0.2.0/24 -all"'}],
        ("d.test", "MX"): [{"type": 15, "data": "10 mx.d.test."}],
        ("d.test", "A"): [{"type": 1, "data": "192.0.2.1"}],
    }

    def fake(req, timeout=None):
        from urllib.parse import parse_qs, urlsplit
        q = parse_qs(urlsplit(req.full_url).query)
        assert req.get_header("Accept") == "application/dns-json"
        body = {"Answer": answers.get((q["name"][0], q["type"][0]), [])}
        return io.BytesIO(_json.dumps(body).encode())

    monkeypatch.setattr("iep.dns.urllib.request.urlopen", fake)
    r = DohResolver()
    assert r.txt("d.test") == ["v=spf1 ip4:192.0.2.0/24 -all"]
    assert r.mx("d.test") == [(10, "mx.d.test")]
    assert r.exists("d.test") and not r.exists("none.test")

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from certwatch.api import app
from certwatch.audit import CertError, audit_bundle, audit_fleet, hostname_matches, load_pem_bundle
from certwatch.cli import main

SAMPLES = Path(__file__).resolve().parents[1] / "certwatch" / "samples"
REF = datetime(2026, 12, 3, tzinfo=UTC)


def fleet():
    inv = json.loads((SAMPLES / "inventory.json").read_text())
    return audit_fleet([(f, (SAMPLES / f).read_bytes(), h) for f, h in inv.items()], REF)


def kinds(bundles, name):
    return {i["kind"] for i in next(b for b in bundles if b["name"] == name)["issues"]}


def test_hostname_matching():
    assert hostname_matches("a.example.com", ["*.example.com"])
    assert not hostname_matches("a.b.example.com", ["*.example.com"])
    assert not hostname_matches("example.com", ["*.example.com"])
    assert hostname_matches("WWW.Example.com.", ["www.example.com"])
    assert hostname_matches("10.0.0.1", ["10.0.0.1"])
    assert not hostname_matches("10.0.0.2", ["10.0.0.1"])


def test_demo_fleet_findings():
    r = fleet()
    b = r["bundles"]
    assert r["verdict"] == "FAIL" and r["expired"] == 1 and r["expiring_30d"] == 2
    assert kinds(b, "legacy-admin.pem") == {"EXPIRED"}
    assert "EXPIRES_SOON" in kinds(b, "payments.pem")
    assert kinds(b, "status-page.pem") == {"MISSING_INTERMEDIATE"}
    assert kinds(b, "intranet-wiki.pem") == {"SELF_SIGNED"}
    assert "WEAK_KEY" in kinds(b, "old-vpn.pem")
    assert {"NO_SAN", "LONG_VALIDITY"} <= kinds(b, "mail-relay.pem")
    assert kinds(b, "grafana.pem") == {"HOSTNAME_MISMATCH"}
    assert kinds(b, "wildcard-cdn.pem") == {"WILDCARD"}
    assert kinds(b, "shop-www.pem") == set()
    assert b[0]["worst"] == "critical" and b[-1]["worst"] == "ok"
    full = next(x for x in b if x["name"] == "shop-www.pem")
    assert [c["role"] for c in full["certificates"]] == ["leaf", "intermediate"] and full["chain_length"] == 2


def _ca(name, key, issuer=None, issuer_key=None):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(n)
        .issuer_name(issuer.subject if issuer else n)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(REF - timedelta(days=1))
        .not_valid_after(REF + timedelta(days=100))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(issuer_key or key, hashes.SHA256())
    )


def pem(*cs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in cs)


def test_chain_order_and_broken_signature():
    rk, ik, other = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    root = _ca("Root", rk)
    inter = _ca("Inter", ik, root, rk)
    r = audit_bundle("x", pem(root, inter), REF)
    assert "WRONG_ORDER" in {i["kind"] for i in r["chain_issues"]}
    assert [c["role"] for c in r["certificates"]] == ["leaf", "root"]
    fake = _ca("Inter", ik, root, other)  # claims Root as issuer but signed by another key
    bad = audit_bundle("y", pem(fake, root), REF)
    assert "UNRELATED_CERTS" in {i["kind"] for i in bad["chain_issues"]}


def test_input_validation():
    with pytest.raises(CertError, match="no PEM"):
        load_pem_bundle(b"hello")
    with pytest.raises(CertError, match="private key"):
        load_pem_bundle(b"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----")
    with pytest.raises(CertError, match="could not be parsed"):
        load_pem_bundle(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    with pytest.raises(CertError):
        audit_fleet([])
    r = audit_fleet([("bad.pem", b"x", None), ("ok.pem", (SAMPLES / "shop-www.pem").read_bytes(), None)], REF)
    assert r["errors"][0]["name"] == "bad.pem" and len(r["bundles"]) == 1
    with pytest.raises(CertError):
        audit_fleet([("bad.pem", b"x", None)], REF)


def test_cli(capsys, tmp_path):
    assert main(["scan", "--inventory", str(SAMPLES / "inventory.json")]) == 1
    assert "legacy-admin.pem" in capsys.readouterr().out
    assert main(["scan", str(SAMPLES / "shop-www.pem"), "--host", "www.shop.example", "--format", "json"]) in (0, 1)
    assert main(["scan", str(SAMPLES)]) == 1
    evil = tmp_path / "inv.json"
    evil.write_text(json.dumps({"../../etc/passwd": "x"}))
    assert main(["scan", "--inventory", str(evil)]) == 2
    assert main(["scan", str(tmp_path / "missing.pem")]) == 2


def test_api():
    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    s = c.get("/api/sample")
    assert s.status_code == 200 and len(s.json()["bundles"]) == 10 and s.headers["cache-control"] == "no-store"
    pem_text = (SAMPLES / "shop-www.pem").read_text()
    ok = c.post("/api/audit", json={"bundles": [{"name": "a.pem", "pem": pem_text, "hostname": "www.shop.example"}]})
    assert ok.status_code == 200 and ok.json()["bundles"][0]["certificates"][0]["sans"] == ["www.shop.example"]
    assert c.post("/api/audit", json={"bundles": [{"name": "a", "pem": "nope"}]}).status_code == 422
    assert (
        c.post("/api/audit", json={"bundles": [{"name": "a", "pem": pem_text, "hostname": "bad host!"}]}).status_code
        == 422
    )
    assert c.post("/api/audit", json={"bundles": []}).status_code == 422
    assert "CertWatch" in c.get("/").text

"""Generate demo certificates (no private keys are written) for a fictional fleet.

Dates are relative to REF so the README stays accurate; regenerate to refresh them.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = Path(__file__).resolve().parents[1] / "backend" / "certwatch" / "samples"
REF = datetime(2026, 12, 3, tzinfo=UTC)
D = lambda n: REF + timedelta(days=n)  # noqa: E731


def name(cn, org="Example Demo Corp"):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)])


def make(subject, issuer_name, issuer_key, key, nb, na, ca=False, sans=None, h=hashes.SHA256(), eku=True):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    if not ca and eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return b.sign(issuer_key, h)


pem = lambda *cs: b"".join(c.public_bytes(serialization.Encoding.PEM) for c in cs)  # noqa: E731
ec_key = lambda: ec.generate_private_key(ec.SECP256R1())  # noqa: E731
root_k, int_k = ec_key(), ec_key()
root = make(name("CertWatch Demo Root CA"), name("CertWatch Demo Root CA"), root_k, root_k, D(-2000), D(3000), ca=True)
inter = make(name("CertWatch Demo Issuing CA 1"), root.subject, root_k, int_k, D(-900), D(1500), ca=True)

fleet = {}


def leaf(file, host, nb, na, sans=None, key=None, h=hashes.SHA256(), chain=True, self_signed=False, eku=True, ca=False):
    k = key or ec_key()
    if self_signed:
        c = make(name(host), name(host), k, k, nb, na, sans=sans if sans is not None else [host], h=h, eku=eku)
        data = pem(c)
    else:
        c = make(name(host), inter.subject, int_k, k, nb, na, sans=sans if sans is not None else [host], h=h, eku=eku, ca=ca)
        data = pem(c, inter) if chain else pem(c)
    (OUT / file).write_bytes(data)
    fleet[file] = host


leaf("shop-www.pem", "www.shop.example", D(-30), D(75))
leaf("api-gateway.pem", "api.shop.example", D(-80), D(10))
leaf("payments.pem", "pay.shop.example", D(-89), D(2))
leaf("legacy-admin.pem", "admin.shop.example", D(-400), D(-12))
leaf("status-page.pem", "status.shop.example", D(-20), D(70), chain=False)
leaf("intranet-wiki.pem", "wiki.corp.example", D(-100), D(265), self_signed=True)
leaf("old-vpn.pem", "vpn.corp.example", D(-200), D(165), key=rsa.generate_private_key(65537, 1024))
leaf("mail-relay.pem", "mail.corp.example", D(-10), D(815), sans=[])
leaf("wildcard-cdn.pem", "cdn.shop.example", D(-15), D(340), sans=["*.shop.example", "shop.example"])
leaf("grafana.pem", "grafana.ops.example", D(-5), D(85), sans=["grafana.ops.example"])
(OUT / "inventory.json").write_text(json.dumps({**fleet, "grafana.pem": "metrics.ops.example"}, indent=1) + "\n")
print("wrote", len(fleet), "bundles")

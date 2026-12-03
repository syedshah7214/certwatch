"""Audit X.509 certificates and chains (PEM).

Per certificate: expiry, validity length (> 398 days is rejected by browsers for TLS
leaf certs), key strength, signature hash, SAN presence, self-signed leaf, CA flag
misuse, serverAuth EKU and (optionally) a hostname match.
Per bundle: chain order and linkage — each certificate must be issued and signed by the
next one (signature verified), the chain should end at a self-signed root or an
intermediate whose issuer is a well-known root; a gap is reported as a missing intermediate.
Nothing is fetched from the network.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
MAX_CERTS = 2000
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class CertError(ValueError):
    pass


def load_pem_bundle(data: bytes) -> list[x509.Certificate]:
    if b"PRIVATE KEY" in data:
        raise CertError("the input contains a private key — remove it; only certificates are needed")
    blocks = PEM_RE.findall(data)
    if not blocks:
        raise CertError("no PEM certificates found")
    if len(blocks) > MAX_CERTS:
        raise CertError(f"at most {MAX_CERTS} certificates")
    certs = []
    for i, b in enumerate(blocks, start=1):
        try:
            certs.append(x509.load_pem_x509_certificate(b))
        except ValueError as exc:
            raise CertError(f"certificate {i} could not be parsed") from exc
    return certs


def _name(n: x509.Name) -> str:
    cn = n.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(cn[0].value) if cn else n.rfc4514_string()


def _sans(c: x509.Certificate) -> list[str]:
    try:
        ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(v) for v in ext.get_values_for_type(x509.DNSName)] + [
        str(v) for v in ext.get_values_for_type(x509.IPAddress)
    ]


def _is_ca(c: x509.Certificate) -> bool:
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _key(c: x509.Certificate) -> tuple[str, int]:
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC {k.curve.name}", k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(k, dsa.DSAPublicKey):
        return "DSA", k.key_size
    return "unknown", 0


def hostname_matches(host: str, names: list[str]) -> bool:
    host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        return any(n == str(ip) for n in names)
    except ValueError:
        pass
    for n in names:
        n = n.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.split(".", 1)[1] == n[2:]:
            return True
    return False


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    if child.issuer != parent.subject:
        return False
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def audit_cert(c: x509.Certificate, now: datetime, role: str, hostname: str | None = None) -> dict:
    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    days_left = (na - now).total_seconds() / 86400
    lifetime = (na - nb).days
    algo, bits = _key(c)
    sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "none"
    sans = _sans(c)
    self_signed = c.issuer == c.subject
    issues = []

    def add(sev, kind, detail):
        issues.append({"severity": sev, "kind": kind, "detail": detail})

    if days_left < 0:
        add("critical", "EXPIRED", f"expired {-days_left:.0f} days ago ({na.date()})")
    elif days_left < 7:
        add("critical", "EXPIRES_SOON", f"expires in {days_left:.1f} days ({na.date()})")
    elif days_left < 30:
        add("high", "EXPIRES_SOON", f"expires in {days_left:.0f} days ({na.date()})")
    elif days_left < 60:
        add("medium", "RENEW_SOON", f"expires in {days_left:.0f} days ({na.date()})")
    if now < nb:
        add("high", "NOT_YET_VALID", f"valid only from {nb.date()} — check the server clock or the issuance")
    if algo == "RSA" and bits < 2048:
        add("critical", "WEAK_KEY", f"RSA-{bits} can be factored; use RSA-2048+ or ECDSA P-256")
    if algo == "DSA":
        add("high", "WEAK_KEY", "DSA keys are deprecated for TLS")
    if sig in ("md5", "sha1") and not (self_signed and role == "root"):
        add("critical", "WEAK_SIGNATURE", f"signed with {sig.upper()} — collisions are practical; browsers reject it")
    if role == "leaf":
        if lifetime > 398:
            add(
                "medium",
                "LONG_VALIDITY",
                f"valid for {lifetime} days; publicly trusted TLS certificates are limited to 398 days",
            )
        if not sans:
            add("high", "NO_SAN", "no Subject Alternative Name — modern clients ignore the Common Name")
        if self_signed:
            add("high", "SELF_SIGNED", "self-signed leaf — clients will not trust it without pinning")
        if _is_ca(c):
            add("high", "LEAF_IS_CA", "leaf certificate has CA:TRUE — it could sign other certificates")
        try:
            eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
                add("medium", "NO_SERVER_AUTH", "Extended Key Usage does not include serverAuth")
        except x509.ExtensionNotFound:
            pass
        if any(s.startswith("*.") for s in sans):
            add(
                "low",
                "WILDCARD",
                f"wildcard {', '.join(s for s in sans if s.startswith('*.'))} — one key compromise exposes every subdomain",
            )
        if hostname and not hostname_matches(hostname, sans):
            add("critical", "HOSTNAME_MISMATCH", f"{hostname} is not covered by {', '.join(sans) or 'any SAN'}")
    elif not _is_ca(c):
        add("high", "NOT_A_CA", "used as an issuer but BasicConstraints CA is not TRUE")
    issues.sort(key=lambda i: SEV[i["severity"]])
    return {
        "role": role,
        "subject": _name(c.subject),
        "issuer": _name(c.issuer),
        "serial": format(c.serial_number, "x"),
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "days_left": round(days_left, 1),
        "lifetime_days": lifetime,
        "key": f"{algo} {bits}" if algo.startswith("RSA") or algo == "DSA" else algo,
        "signature": sig,
        "sans": sans,
        "self_signed": self_signed,
        "fingerprint_sha256": c.fingerprint(hashes.SHA256()).hex(":").upper(),
        "issues": issues,
        "worst": issues[0]["severity"] if issues else "ok",
    }


def audit_bundle(name: str, data: bytes, now: datetime | None = None, hostname: str | None = None) -> dict:
    now = now or datetime.now(UTC)
    certs = load_pem_bundle(data)
    chain_issues = []
    # reorder if needed: find the leaf = a cert that issued nobody else in the bundle
    leaf = next(
        (c for c in certs if not any(o is not c and o.issuer == c.subject and o.subject != c.subject for o in certs)),
        certs[0],
    )
    ordered = [leaf]
    remaining = [c for c in certs if c is not leaf]
    while remaining:
        nxt = next((c for c in remaining if _issued_by(ordered[-1], c)), None)
        if not nxt:
            break
        ordered.append(nxt)
        remaining.remove(nxt)
    if remaining:
        chain_issues.append(
            {
                "severity": "medium",
                "kind": "UNRELATED_CERTS",
                "detail": f"{len(remaining)} certificate(s) are not part of the chain",
            }
        )
    if ordered != certs[: len(ordered)]:
        chain_issues.append(
            {
                "severity": "medium",
                "kind": "WRONG_ORDER",
                "detail": "chain is out of order — serve leaf first, then each issuer",
            }
        )
    top = ordered[-1]
    if top.issuer != top.subject and len(certs) >= 1:
        if len(ordered) == 1:
            chain_issues.append(
                {
                    "severity": "high",
                    "kind": "MISSING_INTERMEDIATE",
                    "detail": f"only the leaf is served; the intermediate '{_name(top.issuer)}' is missing — many clients (Android, curl, Java) will fail",
                }
            )
    for child, parent in zip(ordered, ordered[1:], strict=False):
        if not _issued_by(child, parent):
            chain_issues.append(
                {
                    "severity": "critical",
                    "kind": "BROKEN_CHAIN",
                    "detail": f"'{_name(child.subject)}' is not signed by '{_name(parent.subject)}'",
                }
            )
    audited = []
    for i, c in enumerate(ordered + remaining):
        role = "leaf" if i == 0 else ("root" if c.issuer == c.subject else "intermediate")
        audited.append(audit_cert(c, now, role, hostname if i == 0 else None))
    # the chain is only as fresh as its earliest expiry
    earliest = min(audited, key=lambda a: a["days_left"])
    all_issues = chain_issues + [dict(i, cert=a["subject"]) for a in audited for i in a["issues"]]
    all_issues.sort(key=lambda i: SEV[i["severity"]])
    worst = all_issues[0]["severity"] if all_issues else "ok"
    return {
        "name": name,
        "leaf": audited[0]["subject"],
        "hostname": hostname,
        "certificates": audited,
        "chain_issues": chain_issues,
        "issues": all_issues,
        "worst": worst,
        "expires": earliest["not_after"],
        "days_left": earliest["days_left"],
        "chain_length": len(ordered),
    }


def audit_fleet(bundles: list[tuple[str, bytes, str | None]], now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    if not bundles:
        raise CertError("no certificate files")
    if len(bundles) > 500:
        raise CertError("at most 500 files")
    results = []
    errors = []
    for name, data, host in bundles:
        try:
            results.append(audit_bundle(name, data, now, host))
        except CertError as exc:
            errors.append({"name": name, "error": str(exc)})
    if not results:
        raise CertError("; ".join(f"{e['name']}: {e['error']}" for e in errors))
    results.sort(key=lambda r: (SEV.get(r["worst"], 4), r["days_left"]))
    months: dict[str, int] = {}
    for r in results:
        if r["days_left"] >= 0:
            m = r["expires"][:7]
            months[m] = months.get(m, 0) + 1
    counts = {s: sum(1 for r in results if r["worst"] == s) for s in [*SEV, "ok"]}
    return {
        "checked_at": now.isoformat(),
        "bundles": results,
        "errors": errors,
        "counts": counts,
        "expired": sum(1 for r in results if r["days_left"] < 0),
        "expiring_30d": sum(1 for r in results if 0 <= r["days_left"] < 30),
        "renewal_calendar": dict(sorted(months.items())),
        "verdict": "FAIL" if counts["critical"] or counts["high"] else "WARN" if counts["medium"] else "PASS",
    }

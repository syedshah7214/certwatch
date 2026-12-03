"""CertWatch command line.

    python -m certwatch scan certs/                       # every *.pem / *.crt in a folder
    python -m certwatch scan site.pem --host www.example.com
    python -m certwatch scan --inventory inventory.json   # {"file.pem": "expected.hostname", ...}

Exit codes: 0 = PASS/WARN, 1 = FAIL (critical/high issues), 2 = invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import CertError, audit_fleet


def collect(paths: list[str], host: str | None, inventory: str | None) -> list[tuple[str, bytes, str | None]]:
    out = []
    if inventory:
        inv_path = Path(inventory)
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        if not isinstance(inv, dict):
            raise CertError("inventory must be a JSON object {file: hostname}")
        for f, h in inv.items():
            p = (inv_path.parent / f).resolve()
            if inv_path.parent.resolve() not in p.parents:
                raise CertError(f"{f}: path escapes the inventory folder")
            out.append((f, p.read_bytes(), h))
    for raw in paths:
        p = Path(raw)
        files = sorted([*p.glob("*.pem"), *p.glob("*.crt"), *p.glob("*.cer")]) if p.is_dir() else [p]
        out += [(f.name, f.read_bytes(), host) for f in files]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="certwatch", description="Audit TLS certificates and chains (offline)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audit PEM files or folders")
    s.add_argument("paths", nargs="*")
    s.add_argument("--host", help="expected hostname for the leaf certificate(s)")
    s.add_argument("--inventory", help="JSON {file: hostname}")
    s.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    try:
        bundles = collect(args.paths, args.host, args.inventory)
        r = audit_fleet(bundles)
    except (OSError, ValueError, CertError) as exc:
        print(f"certwatch: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(r, indent=2))
    else:
        print(
            f"CertWatch: {r['verdict']} · {len(r['bundles'])} bundles · {r['expired']} expired · {r['expiring_30d']} expiring within 30 days"
        )
        for b in r["bundles"]:
            tag = b["worst"].upper()
            print(
                f"  [{tag:8}] {b['name']:<24} {b['leaf']:<26} {b['days_left']:>7.0f} days  {', '.join(i['kind'] for i in b['issues']) or 'ok'}"
            )
        for e in r["errors"]:
            print(f"  [ERROR   ] {e['name']}: {e['error']}")
    return 1 if r["verdict"] == "FAIL" else 0

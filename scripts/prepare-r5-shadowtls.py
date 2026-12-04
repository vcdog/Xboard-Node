#!/usr/bin/env python3
"""Exact-source research-only correction; never patch installed services."""
import hashlib
import pathlib
import shutil
import sys

EXPECTED = "2a914eded201c63b97a8431a9831be025c79aea1"
OLD = b"w.isTLS13 = isServerHelloSupportTLS13(buffer[5:])"
NEW = b"w.isTLS13 = isServerHelloSupportTLS13(buffer)"

def main():
    root = pathlib.Path.cwd()
    if (root / ".git").exists() or not (root / ".snell-compat/sing-snell").is_dir():
        raise SystemExit("disposable prepared core required")
    source = pathlib.Path(sys.argv[1]).resolve(strict=True)
    target = root / ".snell-compat/sing-shadowtls"
    if target.exists():
        raise SystemExit("research overlay already exists")
    raw = (source / "v3_client.go").read_bytes()
    digest = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if digest != EXPECTED or raw.count(OLD) != 1:
        raise SystemExit("unknown ShadowTLS source; do not patch")
    shutil.copytree(source, target)
    for p in [target, *target.rglob("*")]:
        if p.is_symlink():
            raise SystemExit("unexpected symlink in module")
        p.chmod(p.stat().st_mode | 0o200)
    (target / "v3_client.go").write_bytes(raw.replace(OLD, NEW))
    print("Research-only: align TLS1.3 parser input with full TLS record; strict mode unchanged.")

if __name__ == "__main__":
    main()

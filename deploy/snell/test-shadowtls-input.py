#!/usr/bin/env python3
"""Offline regression tests for the installer's embedded input validator."""

import pathlib
import re
import subprocess
import sys


INSTALLER = pathlib.Path(__file__).with_name("install-snell.sh")


def validator_source():
    text = INSTALLER.read_text(encoding="utf-8")
    match = re.search(r"python3 - \"\$panel\" \"\$network_ip\" \"\$shadow_port\" \"\$shadow_sni\" <<'PY'\n(.*?)\nPY\n", text, re.DOTALL)
    if not match:
        raise AssertionError("embedded panel/network validator not found")
    return match.group(1)


SOURCE = validator_source()


def valid(panel="https://panel.example.com", network_ip="198.51.100.10", port="443", sni="www.example.com"):
    result = subprocess.run(
        [sys.executable, "-", panel, network_ip, port, sni],
        input=SOURCE,
        text=True,
        capture_output=True,
        check=False,
    )
    return result.returncode == 0


def expect_valid(**kwargs):
    assert valid(**kwargs), f"expected valid input: {kwargs}"


def expect_invalid(**kwargs):
    assert not valid(**kwargs), f"expected invalid input: {kwargs}"


def main():
    expect_valid(port="443")
    expect_valid(port="1024")
    expect_valid(port="65535")
    expect_invalid(port="442")
    expect_invalid(port="1023")
    expect_invalid(port="65536")
    expect_invalid(port="0443")
    expect_invalid(network_ip="")
    expect_invalid(network_ip="127.0.0.1")
    expect_invalid(port="443", sni="")
    expect_invalid(port="443", sni="192.0.2.1")
    expect_invalid(port="443", sni="WWW.EXAMPLE.COM")
    print("shadowtls input validator tests passed")


if __name__ == "__main__":
    main()

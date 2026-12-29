"""Build two isolated Linux test executables. Never mount a real state directory."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
old = Path(sys.argv[1]).resolve(strict=True)
if root == old:
    raise ValueError("expected an independent checkout of the legacy release")

fixture = (root / "scripts/ha-upgrade_test.go.txt").read_text(encoding="utf8")
env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOWORK="off")
with tempfile.TemporaryDirectory() as folder:
    tmp = Path(folder)
    for name, repo in (("old", old), ("new", root)):
        source = tmp / (name + ".go")
        source.write_text(fixture.replace("// MANAGED_CLIENT", "c=c.WithRecoveryMachine(14)" if repo == root else ""), encoding="utf8")
        overlay = tmp / (name + ".json")
        overlay.write_text(json.dumps({"Replace": {
            str(repo / "internal/snell/ha_upgrade_linux_test.go"): str(source)
        }}), encoding="utf8")
        opts = ["go", "test", "-c", "-mod=readonly", "-tags=xboard_snell_preview", "-overlay=" + str(overlay)]
        if env.get("XSE_PREVIEW_MODFILE"):
            opts.append("-modfile=" + str(Path(env["XSE_PREVIEW_MODFILE"]).resolve()))
        sp.run(opts + ["-o", str(tmp/name), "./internal/snell"], cwd=repo, env=env, check=True)

    script = r"""
set -eu
umask 077
mkdir /tmp/ha-state
export XSE_HA_BOUNDARY
run_case() {
    echo "Testing $1 $2"
    XSE_HA_BOUNDARY="$2" /bin-lab/"$1" -test.v -test.run '^TestHAUpgradeBoundary$' > /tmp/log || { cat /tmp/log; exit 1; }
    cat /tmp/log
    grep -q '^--- PASS: TestHAUpgradeBoundary ' /tmp/log
}
run_case old seed
run_case new reject
hash=$(sha256sum /tmp/ha-state/traffic-state.json | cut -d' ' -f1)
file=/etc/xboard-node-snell/review-1-11.json
echo '{"Origin":"https://upgrade.example.invalid","Scope":1,"Machine":14,"Node":11,"FileSHA256":"'"$hash"'","Decision":"reconciled_unknown_window","Expires":'$(($(date +%s)+120))'}' > "$file"
chmod 0666 "$file"
run_case new reject
chmod 0600 "$file"
run_case new approve
run_case old downgrade
"""
    sp.run(["docker", "run", "--rm", "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,size=32m,mode=1777",
            "--tmpfs", "/etc/xboard-node-snell:rw,size=1m,mode=0700",
            "-v", str(tmp) + ":/bin-lab:ro", "node:20-alpine", "sh", "-ec", script],
           check=True)

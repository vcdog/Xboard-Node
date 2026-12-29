"""Inject filesystem failures only into a temporary Go test build via -overlay."""
from pathlib import Path
import json
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
src = root / "internal/snell/accounting_linux.go"
sites = {
    "file_sync": "f.Sync()",
    "rename": "os.Rename(f.Name(),a.path())",
    "directory_sync": "d.Sync()",
}
code = src.read_text(encoding="utf8")
for name, call in sites.items():
    if code.count(call) != 1:
        raise ValueError(f"unexpected checkpoint implementation for {name}")
    code = code.replace(call, f'haInject("{name}",func()error{{return {call}}})')

with tempfile.TemporaryDirectory() as folder:
    tmp = Path(folder)
    overlay = tmp / "overlay.json"
    impl = tmp / "checkpoint.go"
    impl.write_text(code + """
var haFailSite string
var haCountdown int
var haKill bool
func haInject(site string, op func()error)error{
 if site==haFailSite {
  haCountdown--
  if haCountdown==0{
   if haKill { _ = unix.Kill(os.Getpid(),unix.SIGKILL); panic("SIGKILL failed") }
   return unix.EIO
  }
 }
 return op()
}
""", encoding="utf8")
    fixture = root / "scripts/ha-faults_test.go.txt"
    overlay.write_text(json.dumps({"Replace": {
        str(src): str(impl),
        str(src.with_name("ha_overlay_linux_test.go")): str(fixture),
    }}), encoding="utf8")
    opts = ["go","test","-mod=readonly","-tags=xboard_snell_preview","-overlay="+str(overlay)]
    if os.getenv("XSE_PREVIEW_MODFILE"):
        opts.append("-modfile="+os.environ["XSE_PREVIEW_MODFILE"])
    if os.name=="nt":
        binary=tmp/"faults.test"
        subprocess.run(opts+["-c","-o",str(binary),"./internal/snell"],cwd=root,check=True,
                       env={**os.environ,"GOOS":"linux","GOARCH":"amd64","CGO_ENABLED":"0"})
        subprocess.run(["docker","run","--rm","--network","none","--read-only",
                        "--tmpfs","/tmp:rw,mode=1777,size=64m","-v",str(binary)+":/faults:ro",
                        "--entrypoint","/faults","node:20-alpine","-test.v","-test.run","^TestHAFaultOverlay$"],check=True)
    else:
        subprocess.run(opts+["-v","-count=1","-run","^TestHAFaultOverlay$","./internal/snell"],cwd=root,check=True)

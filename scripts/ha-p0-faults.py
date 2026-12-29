"""Inject filesystem failures only into a temporary Go test build via -overlay."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import sys

guest = sys.argv[1:] == ["--guest-ext4"]
if sys.argv[1:] and not guest:
    raise SystemExit("expected no arguments or --guest-ext4")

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
    if guest:
        # Only the disposable guest build contains a mount operation.
        data = fixture.read_text(encoding="utf8")
        for anchor in ("paths, _ := filepath.Glob", "r, err := OpenAccountingReporter(c, dir)"):
            if data.count(anchor) != 1:
                raise ValueError("unexpected recovery fixture")
            data = data.replace(anchor, 'remountLab(t, dir)\n' + anchor)
        fixture = tmp / "guest.go"
        fixture.write_text(data + """
func remountLab(t *testing.T, dir string) {
 if os.Getenv("XSE_EXT4_LAB") != "1" || !strings.HasPrefix(dir,"/data/") {
  t.Fatal("not on disposable guest disk")
 }
 if err:=unix.Unmount("/data",0);err!=nil{t.Fatal("unmount",err)}
 if err:=unix.Mount("/dev/vda","/data","ext4",0,"");err!=nil{t.Fatal("mount",err)}
 t.Log("remounted ext4 before recovery")
}
""", encoding="utf8")
    overlay.write_text(json.dumps({"Replace": {
        str(src): str(impl),
        str(src.with_name("ha_overlay_linux_test.go")): str(fixture),
    }}), encoding="utf8")
    opts = ["go","test","-mod=readonly","-tags=xboard_snell_preview","-overlay="+str(overlay)]
    if os.getenv("XSE_PREVIEW_MODFILE"):
        opts.append("-modfile="+os.environ["XSE_PREVIEW_MODFILE"])
    if guest:
        from ha_ext4_guest import run_guest
        binary = tmp / "faults.test"
        subprocess.run(opts+["-c","-o",str(binary),"./internal/snell"],cwd=root,check=True,
                       env={**os.environ,"GOOS":"linux","GOARCH":"amd64","CGO_ENABLED":"0"})
        run_guest(tmp, binary)
    elif os.name=="nt":
        binary=tmp/"faults.test"
        subprocess.run(opts+["-c","-o",str(binary),"./internal/snell"],cwd=root,check=True,
                       env={**os.environ,"GOOS":"linux","GOARCH":"amd64","CGO_ENABLED":"0"})
        subprocess.run(["docker","run","--rm","--network","none","--read-only",
                        "--tmpfs","/tmp:rw,mode=1777,size=64m","-v",str(binary)+":/faults:ro",
                        "--entrypoint","/faults","node:20-alpine","-test.v","-test.run","^TestHAFaultOverlay$"],check=True)
    else:
        subprocess.run(opts+["-v","-count=1","-run","^TestHAFaultOverlay$","./internal/snell"],cwd=root,check=True)

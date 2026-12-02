//go:build linux

package snell

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "golang.org/x/sys/unix"
)

// Exercise a real ENOSPC from the kernel, not an injected rename error.
// The test refuses to fill ordinary filesystems or shared host storage.
func TestM53ActualENOSPC(t *testing.T){
 root:=os.Getenv("XSE_CI_ENOSPC_DIR")
 if root==""{t.Skip("requires bounded disposable CI tmpfs")}
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("RUNNER_TEMP")==""||
  root!=filepath.Join(os.Getenv("RUNNER_TEMP"),"xse-enospc"){t.Fatal("not isolated ENOSPC fixture")}
 resolved,e:=filepath.EvalSymlinks(root);if e!=nil||resolved!=root{t.Fatal("unsafe mount")}
 var fs unix.Statfs_t
 if e=unix.Statfs(root,&fs);e!=nil||fs.Type!=unix.TMPFS_MAGIC||fs.Bsize<=0||
  fs.Blocks>uint64((8<<20)/fs.Bsize)||fs.Blocks<16{t.Fatal("not bounded small tmpfs",e)}
 dir,e:=os.MkdirTemp(root,"accounting-");if e!=nil{t.Fatal(e)}
 defer os.RemoveAll(dir)
 c,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
 c=c.BillingPreview()
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 if e=a.Begin(context.Background());e!=nil{t.Fatal(e)}
 grants:=map[int64]string{1:strings.Repeat("b",64)}
 if e=a.Capture(map[int][2]int64{1:{3,5}},grants);e!=nil{t.Fatal(e)}
 old:=a.state.Pending[0]
 prior,e:=os.ReadFile(a.path());if e!=nil{t.Fatal(e)}
 fill:=filepath.Join(root,"fill.bin")
 f,e:=os.OpenFile(fill,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{t.Fatal(e)}
 defer os.Remove(fill)
 defer f.Close()
 payload:=make([]byte,65536)
 reached:=false
 for i:=0;i<129;i++{
  _,e=f.Write(payload)
  if errors.Is(e,unix.ENOSPC){reached=true;break}
  if e!=nil{t.Fatal(e)}
 }
 if !reached{t.Fatal("filesystem did not reach ENOSPC within strict fixture limit")}
 if e=f.Close();e!=nil{t.Fatal(e)}
 e=a.Capture(map[int][2]int64{1:{7,11}},grants)
 if !errors.Is(e,unix.ENOSPC)||!a.poisoned{t.Fatal("actual ENOSPC did not poison accounting writer",e)}
 after,e:=os.ReadFile(a.path());if e!=nil||!reflect.DeepEqual(prior,after){t.Fatal("committed state altered by failed save",e)}
 if e=os.Remove(fill);e!=nil{t.Fatal(e)}
 if e=a.Capture(map[int][2]int64{1:{7,11}},grants);e==nil{t.Fatal("poisoned writer resumed without reopen")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if len(b.state.Pending)!=1||!reflect.DeepEqual(b.state.Pending[0],old)||b.state.Totals[1]!=[2]int64{3,5}{
  t.Fatal("committed pending report or checkpoint lost")
 }
 t.Log("PASS real kernel ENOSPC: previous durable checkpoint retained, writer fails closed")
}

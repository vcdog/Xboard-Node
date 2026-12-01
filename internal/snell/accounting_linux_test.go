//go:build linux

package snell

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "net/http"
 "os"
 "os/exec"
 "reflect"
 "strings"
 "sync"
 "testing"
)

func TestM53CheckpointRetryAcrossRestart(t *testing.T){
 var mu sync.Mutex
 stored:=map[string]TrafficReport{}
 var totals [2]int64
 fail:=true
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path!="/api/v2/server/snell/native/settle"{t.Error("wrong endpoint");w.WriteHeader(404);return}
  var got TrafficReport
  if err:=json.NewDecoder(r.Body).Decode(&got);err!=nil{t.Error(err);w.WriteHeader(400);return}
  digest,err:=reportDigest(got);if err!=nil{t.Error(err);w.WriteHeader(400);return}
  mu.Lock();defer mu.Unlock()
  status:="recorded"
  if old,ok:=stored[got.ReportID];ok{if !reflect.DeepEqual(old,got){t.Error("changed report on retry")};status="duplicate"}else{
   stored[got.ReportID]=got
   for _,row:=range got.Rows{totals[0]+=row.Upload;totals[1]+=row.Download}
  }
  if fail{w.WriteHeader(503);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:got.NodeID,ReportID:got.ReportID,Digest:digest,Status:status,Charged:true})
 }))
 c=c.BillingPreview()
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 if _,e=OpenAccountingReporter(c,dir);e==nil{t.Fatal("second writer allowed")}
 ctx:=context.Background()
 if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 grants:=map[int64]string{1:strings.Repeat("b",64)}
 if e=a.Capture(map[int][2]int64{1:{3,9}},grants);e!=nil{t.Fatal(e)}
 if e=a.Drain(ctx);e==nil{t.Fatal("lost ACK accepted")}
 // Even if first ACK was lost, final sample stages distinct delta and
 // checkpoint atomically; restart must preserve both report IDs.
 if e=a.Capture(map[int][2]int64{1:{7,19}},grants);e!=nil{t.Fatal(e)}
 if e=a.Capture(map[int][2]int64{1:{6,19}},grants);e==nil{t.Fatal("counter regression accepted")}
 if len(a.state.Pending)!=2||a.state.Totals[1]!=[2]int64{7,19}{t.Fatal("checkpoint mismatch")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 mu.Lock();fail=false;mu.Unlock()
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 if len(b.state.Pending)!=0||len(b.state.Totals)!=0{t.Fatal("fresh tracker baseline not reset")}
 if e=b.Capture(map[int][2]int64{1:{2,4}},grants);e!=nil{t.Fatal(e)}
 if e=b.Capture(map[int][2]int64{1:{2,4}},grants);e!=nil{t.Fatal(e)}
 if len(b.state.Pending)!=1{t.Fatal("same cumulative totals duplicated")}
 if e=b.Drain(ctx);e!=nil{t.Fatal(e)}
 mu.Lock();defer mu.Unlock()
 if totals!=[2]int64{9,23}||len(stored)!=3{t.Fatal("duplicate or lost staged usage",totals,len(stored))}
}

func TestM53BillingDigest(t *testing.T){
 r:=TrafficReport{NodeID:11,ReportID:strings.Repeat("a",32),Rows:[]TrafficRow{{2,7,19},{1,3,9}},Grants:map[int64]string{1:strings.Repeat("b",64),2:strings.Repeat("c",64)}}
 got,e:=ReceiptDigest(r);if e!=nil{t.Fatal(e)}
 // Reference canonical payload matches NativeBilling::canonical.
 reference:=sha256.Sum256([]byte(`[{"user_id":1,"upload":3,"download":9,"grant_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"user_id":2,"upload":7,"download":19,"grant_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]`))
 expected:=hex.EncodeToString(reference[:])
 if got!=expected{t.Fatalf("cross-language digest mismatch: %s",got)}
}

func TestM53CheckpointAbruptProcessExit(t *testing.T){
 if dir:=os.Getenv("XB_M53_TEST_CRASH_DIR");dir!=""{
  client,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
  a,e:=OpenAccountingReporter(client.BillingPreview(),dir);if e!=nil{t.Fatal(e)}
  if e=a.Begin(context.Background());e!=nil{t.Fatal(e)}
  if e=a.Capture(map[int][2]int64{1:{7,19}},map[int64]string{1:strings.Repeat("b",64)});e!=nil{t.Fatal(e)}
  os.Exit(91) // skip all cleanup, including explicit flock close
 }
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 cmd:=exec.Command(os.Args[0],"-test.run=^TestM53CheckpointAbruptProcessExit$")
 cmd.Env=append(os.Environ(),"XB_M53_TEST_CRASH_DIR="+dir)
 out,e:=cmd.CombinedOutput()
 exit,ok:=e.(*exec.ExitError);if !ok||exit.ExitCode()!=91{t.Fatalf("child failed: %v %s",e,out)}
 client,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(client.BillingPreview(),dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 if len(a.state.Pending)!=1||a.state.Totals[1]!=[2]int64{7,19}||a.state.Pending[0].Rows[0]!=(TrafficRow{1,7,19}){t.Fatal("abrupt exit lost committed checkpoint")}
}

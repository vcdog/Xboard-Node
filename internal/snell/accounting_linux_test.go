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
 "path/filepath"
 "time"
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

func TestM53SlowACKDoesNotBlockCheckpoint(t *testing.T){
 received:=make(chan struct{},1)
 release:=make(chan struct{})
 var once sync.Once
 unblock:=func(){once.Do(func(){close(release)})}
 defer unblock()
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var got TrafficReport
  if e:=json.NewDecoder(r.Body).Decode(&got);e!=nil{t.Error(e);w.WriteHeader(400);return}
  select{case received<-struct{}{}:default:}
  <-release
  digest,e:=ReceiptDigest(got);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:got.NodeID,ReportID:got.ReportID,Digest:digest,Status:"recorded",Charged:true})
 }))
 // testControl closes server in cleanup; release must precede that cleanup.
 c=c.BillingPreview()
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 grants:=map[int64]string{1:strings.Repeat("b",64)}
 if e=a.Capture(map[int][2]int64{1:{3,9}},grants);e!=nil{t.Fatal(e)}
 done:=make(chan error,1)
 go func(){done<-a.Drain(ctx)}()
 defer unblock()
 select{case <-received:case <-ctx.Done():t.Fatal("HTTP sender did not start")}
 captured:=make(chan error,1)
 go func(){captured<-a.Capture(map[int][2]int64{1:{7,19}},grants)}()
 select{case e:=<-captured:if e!=nil{t.Fatal(e)}
 case <-time.After(time.Second):unblock();t.Fatal("slow ACK blocked durable checkpoint")}
 raw,e:=os.ReadFile(filepath.Join(dir,"traffic-state.json"));if e!=nil{t.Fatal(e)}
 var disk accountingState
 if e=json.Unmarshal(raw,&disk);e!=nil||len(disk.Pending)!=2||disk.Totals[1]!=[2]int64{7,19}{t.Fatal("new checkpoint not durable during network wait")}
 unblock()
 if e=<-done;e!=nil{t.Fatal(e)}
 if len(a.state.Pending)!=0||a.state.Totals[1]!=[2]int64{7,19}{t.Fatal("ACK overwrote newer checkpoint")}
}

func TestM53QueueReserveAndFailedPublication(t *testing.T){
 c,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c.BillingPreview(),dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 if e=a.Begin(context.Background());e!=nil{t.Fatal(e)}
 grants:=map[int64]string{1:strings.Repeat("b",64)}
 for i:=int64(1);i<=maxLiveAccountingPending;i++{if e=a.Capture(map[int][2]int64{1:{i,i}},grants);e!=nil{t.Fatal(e)}}
 if e=a.Capture(map[int][2]int64{1:{7,7}},grants);e==nil{t.Fatal("live queue consumed final reserve")}
 if e=a.CaptureFinal(map[int][2]int64{1:{7,7}},grants);e!=nil{t.Fatal(e)}
 path:=a.path()
 saved:=path+".fixture-saved"
 if e=os.Rename(path,saved);e!=nil{t.Fatal(e)}
 if e=os.Mkdir(path,0700);e!=nil{t.Fatal(e)}
 // A directory in place of the destination injects a deterministic
 // publication error, not a real ENOSPC/power-loss test.
 if e=a.CaptureFinal(map[int][2]int64{1:{8,8}},grants);e==nil||!a.poisoned{t.Fatal("failed publication was not fail-closed")}
 if a.state.Totals[1]!=[2]int64{7,7}||len(a.state.Pending)!=7{t.Fatal("failed save advanced in-memory checkpoint")}
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 if e=os.Rename(saved,path);e!=nil{t.Fatal(e)}
 if e=a.CaptureFinal(map[int][2]int64{1:{8,8}},grants);e==nil{t.Fatal("poisoned writer resumed without reopening")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 recovered,e:=OpenAccountingReporter(c.BillingPreview(),dir);if e!=nil{t.Fatal(e)}
 defer recovered.Close()
 if recovered.state.Totals[1]!=[2]int64{7,7}||len(recovered.state.Pending)!=7{t.Fatal("committed checkpoint not recovered")}
}

func TestM53IsolatedReceiptPersistsBlockedGrant(t *testing.T){
 var fixtureMu sync.Mutex
 var bad=true
 var seen string
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var got struct{TrafficReport;Isolate bool `json:"isolate"`}
  if e:=json.NewDecoder(r.Body).Decode(&got);e!=nil||!got.Isolate{t.Error("missing isolation contract");w.WriteHeader(400);return}
  digest,e:=ReceiptDigest(got.TrafficReport);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  fixtureMu.Lock();defer fixtureMu.Unlock()
  if seen!=""&&seen!=got.ReportID{t.Error("report identity changed on retry")}
  seen=got.ReportID
  ids:=[]int64{2};if bad{ids=[]int64{3}}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:got.NodeID,ReportID:got.ReportID,Digest:digest,Status:"isolated",Charged:false,IsolatedUsers:ids})
 }))
 c=c.IsolatedBillingPreview()
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 ctx:=context.Background()
 if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 grants:=map[int64]string{1:strings.Repeat("b",64),2:strings.Repeat("c",64)}
 if e=a.Capture(map[int][2]int64{1:{3,9},2:{1,5}},grants);e!=nil{t.Fatal(e)}
 if e=a.Drain(ctx);e==nil||len(a.state.Pending)!=1{t.Fatal("invalid isolated receipt cleared pending")}
 fixtureMu.Lock();bad=false;fixtureMu.Unlock()
 if e=a.Drain(ctx);e!=nil{t.Fatal(e)}
 if len(a.state.Pending)!=0||a.IsGrantBlocked(1,grants[1])||!a.IsGrantBlocked(2,grants[2]){t.Fatal("incorrect user isolation")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 legacy:=*c;legacy.isolate=false
 if b,e:=OpenAccountingReporter(&legacy,dir);e==nil{b.Close();t.Fatal("unsafe downgrade")}
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 if !b.IsGrantBlocked(2,grants[2])||b.IsGrantBlocked(2,strings.Repeat("d",64)){t.Fatal("blocked grant did not persist or new grant blocked")}
 if e=b.BlockGrant(1,grants[1]);e!=nil||!b.IsGrantBlocked(1,grants[1]){t.Fatal("explicit grant block failed",e)}
}

func TestM53IsolatedReceiptContract(t *testing.T){
 r:=TrafficReport{NodeID:11,ReportID:strings.Repeat("a",32),Rows:[]TrafficRow{{1,1,1},{2,2,2}},Grants:map[int64]string{1:strings.Repeat("b",64),2:strings.Repeat("c",64)}}
 digest,e:=ReceiptDigest(r);if e!=nil{t.Fatal(e)}
 a:=Receipt{NodeID:r.NodeID,ReportID:r.ReportID,Digest:digest,Status:"isolated",IsolatedUsers:[]int64{2}}
 if e=verifyReceiptMode(r,a,true);e!=nil{t.Fatal(e)}
 if verifyReceipt(r,a)==nil{t.Fatal("legacy client accepted mixed outcome")}
 for _,ids:=range [][]int64{nil,{3},{2,2},{2,1}}{bad:=a;bad.IsolatedUsers=ids;if verifyReceiptMode(r,bad,true)==nil{t.Fatal("accepted invalid isolated users",ids)}}
 bad:=a;bad.Charged=true;if verifyReceiptMode(r,bad,true)==nil{t.Fatal("mixed receipt claimed full charge")}
}

func TestM53EpochCountersKeepDistinctGrants(t *testing.T){
 c,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c.IsolatedBillingPreview(),dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 if e=a.Begin(context.Background());e!=nil{t.Fatal(e)}
 g1,g2,g3:=strings.Repeat("b",64),strings.Repeat("c",64),strings.Repeat("d",64)
 bindings:=map[int]AccountingBinding{1:{UserID:9,GrantID:g1},2:{UserID:10,GrantID:g2},3:{UserID:9,GrantID:g3}}
 totals:=map[int][2]int64{1:{3,5},2:{7,9},3:{11,13}}
 if e=a.CaptureEpochs(totals,bindings,false);e!=nil{t.Fatal(e)}
 if len(a.state.Pending)!=2{t.Fatal("two epochs for same user must use distinct report IDs")}
 first,second:=a.state.Pending[0],a.state.Pending[1]
 if first.ReportID==second.ReportID||len(first.Rows)!=2||len(second.Rows)!=1||first.Grants[9]!=g1||second.Grants[9]!=g3||
  first.Rows[0]!=(TrafficRow{9,3,5})||second.Rows[0]!=(TrafficRow{9,11,13}){t.Fatal("epoch identity or delta mismatch")}
 if e=a.CaptureEpochs(totals,bindings,false);e!=nil||len(a.state.Pending)!=2{t.Fatal("unchanged counters duplicated",e)}
 totals[1]=[2]int64{4,6};totals[3]=[2]int64{12,14}
 if e=a.CaptureEpochs(totals,bindings,false);e!=nil||len(a.state.Pending)!=4{t.Fatal("late old bytes were not independently staged",e)}
 if a.state.Pending[2].Grants[9]!=g1||a.state.Pending[3].Grants[9]!=g3{t.Fatal("late old traffic assigned to new grant")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 b,e:=OpenAccountingReporter(c.IsolatedBillingPreview(),dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if len(b.state.Pending)!=4||b.state.Pending[2].Grants[9]!=g1||b.state.Pending[3].Grants[9]!=g3{t.Fatal("epoch evidence lost on restart")}
}

func TestM53ResetDrainProofRecoveryAndUnknownGrantFailsClosed(t *testing.T){
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var req struct{TrafficReport;Isolate bool `json:"isolate"`}
  _=json.NewDecoder(r.Body).Decode(&req)
  digest,e:=ReceiptDigest(req.TrafficReport);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:req.NodeID,ReportID:req.ReportID,Digest:digest,Status:"recorded",Charged:true})
 }))
 c=c.ResetDrainPreview();dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer a.Close();ctx:=context.Background();if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 g:=strings.Repeat("b",64)
 if a.CanConfirmResetDrain(1,g){t.Fatal("unblocked grant confirmed")}
 if e=a.BlockGrant(1,g);e!=nil{t.Fatal(e)}
 if e=a.CaptureEpochs(map[int][2]int64{1:{4,5}},map[int]AccountingBinding{1:{UserID:1,GrantID:g}},false);e!=nil{t.Fatal(e)}
 if a.CanConfirmResetDrain(1,g){t.Fatal("pending traffic confirmed")}
 if e=a.RecordResetDrainProof(1,g);e!=nil{t.Fatal(e)}
 if a.CanConfirmResetDrain(1,g){t.Fatal("proof with pending report confirmed")}
 unknown:=strings.Repeat("c",64)
 if e=a.BlockGrant(2,unknown);e!=nil{t.Fatal(e)}
 if e=a.Close();e!=nil{t.Fatal(e)}
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 if !b.HasResetDrainProof(1,g)||!b.CanConfirmResetDrain(1,g){t.Fatal("persisted proof did not recover after pending settlement")}
 if b.CanConfirmResetDrain(2,unknown)||b.CanConfirmResetDrain(2,g){t.Fatal("unproven or wrong user confirmed")}
 if e=b.RecordResetDrainProof(2,unknown);e==nil{t.Fatal("previous process uncheckpointed usage incorrectly treated as proven")}
 if e=b.Close();e!=nil{t.Fatal(e)}
 legacy:=*c;legacy.resetDrain=false
 if bad,e:=OpenAccountingReporter(&legacy,dir);e==nil{bad.Close();t.Fatal("proof state downgrade accepted")}
}

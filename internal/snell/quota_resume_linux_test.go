//go:build linux

package snell

import (
 "context"
 "encoding/json"
 "net/http"
 "os"
 "strings"
 "testing"
)

func TestM53QuotaCleanResumeConsumesMarkerAndPreservesUsage(t *testing.T){
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var req struct{TrafficReport;Isolate bool `json:"isolate"`}
  if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil{t.Error(e);w.WriteHeader(400);return}
  digest,e:=ReceiptDigest(req.TrafficReport);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:req.NodeID,ReportID:req.ReportID,Digest:digest,Status:"recorded",Charged:true})
 }))
 c=c.QuotaReservationPreview();ctx:=context.Background()
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 g,h:=strings.Repeat("b",64),strings.Repeat("c",64)
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer a.Close()
 if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 bound,e:=a.QuotaControlForRun();if e!=nil{t.Fatal(e)}
 for _,grant:=range []string{g,h}{if e=a.PrepareQuotaAdmission(1,grant,100);e!=nil{t.Fatal(e)}}
 bindings:=map[int]AccountingBinding{1:{UserID:1,GrantID:g},2:{UserID:1,GrantID:h}}
 if e=a.CaptureEpochs(map[int][2]int64{1:{12,8},2:{3,2}},bindings,true);e!=nil{t.Fatal(e)}
 final:=map[string]QuotaFinalUsage{g:{Slot:1,UserID:1,RawDelta:20},h:{Slot:2,UserID:1,RawDelta:5}}
 if e=a.MarkQuotaClean(final);e==nil{t.Fatal("pending reports marked clean")}
 if e=a.Drain(ctx);e!=nil{t.Fatal(e)}
 if e=a.MarkQuotaClean(map[string]QuotaFinalUsage{g:final[g]});e==nil{t.Fatal("missing grant marked clean")}
 if e=a.MarkQuotaClean(final);e!=nil{t.Fatal(e)}
 if e=a.PrepareQuotaAdmission(1,g,120);e==nil{t.Fatal("admitted after terminal checkpoint")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer b.Close()
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 if b.state.QuotaClean||!b.resumedQuota{t.Fatal("clean flag not consumed")}
 next,e:=b.QuotaControlForRun();if e!=nil||next.quotaInstance!=bound.quotaInstance{t.Fatal("clean owner not retained",e)}
 if e=b.PrepareQuotaAdmission(1,g,100);e!=nil{t.Fatal(e)}
 used,e:=b.QuotaAdmissionBase(1,g);if e!=nil||used!=20{t.Fatal("wrong baseline",used,e)}
 budget,e:=NewQuotaBudgetAt(100,used);if e!=nil||budget.Remaining()!=80{t.Fatal("wrong resumed budget")}
 p,e:=budget.Reserve(80,true);if e!=nil{t.Fatal(e)}
 if e=p.Finish(80);e!=nil||!budget.ProvenUsage(80)||budget.Remaining()!=0{t.Fatal("wrong resumed usage")}
 if e=b.ProvePausedQuotaGrant(1,h);e!=nil||!b.CanConfirmResetDrain(1,h){t.Fatal("clean paused grant proof missing",e)}
 if e=b.ProvePausedQuotaGrant(1,g);e!=nil||b.HasResetDrainProof(1,g){t.Fatal("active grant falsely proven")}
 // An abrupt exit after consuming the marker cannot reuse it.
 if e=b.Close();e!=nil{t.Fatal(e)}
 d,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer d.Close()
 if e=d.Begin(ctx);e!=nil{t.Fatal(e)}
 dirty,e:=d.QuotaControlForRun();if e!=nil||dirty.quotaInstance==bound.quotaInstance{t.Fatal("dirty restart reused owner",e)}
 if e=d.PrepareQuotaAdmission(1,g,100);e==nil{t.Fatal("dirty restart recreated prior quota")}
 if !d.HasResetDrainProof(1,h){t.Fatal("durable paused proof lost")}
}

//go:build linux

package snell

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "strings"
 "testing"
)

func TestM53QuotaCleanResumeConsumesMarkerAndPreservesUsage(t *testing.T){
 var handoffs int
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/api/v2/server/snell/native/quota/handoff"{
   var req struct{From string `json:"from_instance"`;To string `json:"to_instance"`;Proofs []struct{GrantID string `json:"grant_id"`;UserID int64 `json:"user_id"`;RawUsed int64 `json:"raw_used"`} `json:"proofs"`}
   if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||req.From==req.To||len(req.Proofs)!=2||req.Proofs[0].RawUsed!=20||req.Proofs[1].RawUsed!=5{t.Error("incorrect quota handoff proof");w.WriteHeader(400);return}
   handoffs++
   if handoffs==1{w.WriteHeader(503);return}
   _=json.NewEncoder(w).Encode(map[string]any{"from_instance":req.From,"to_instance":req.To,"accepted":true})
   return
  }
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
 if _,e=b.QuotaControlForRun();e==nil{t.Fatal("handoff bypassed")}
 if e=b.PrepareQuotaAdmission(1,g,100);e==nil{t.Fatal("admission before handoff")}
 next,e:=b.ResumeQuotaControl(ctx);if e!=nil||next.quotaInstance==bound.quotaInstance||handoffs!=2{t.Fatal("one-time owner handoff not accepted",e)}
 if e=b.PrepareQuotaAdmission(1,g,100);e!=nil{t.Fatal(e)}
 used,e:=b.QuotaAdmissionBase(1,g);if e!=nil||used!=20{t.Fatal("wrong baseline",used,e)}
 budget,e:=NewQuotaBudgetAt(100,used);if e!=nil||budget.Remaining()!=80{t.Fatal("wrong resumed budget")}
 p,e:=budget.Reserve(80,true);if e!=nil{t.Fatal(e)}
 if e=p.Finish(80);e!=nil||!budget.ProvenUsage(80)||budget.Remaining()!=0{t.Fatal("wrong resumed usage")}
 if e=b.ProvePausedQuotaGrant(1,h);e!=nil||!b.CanConfirmResetDrain(1,h){t.Fatal("clean paused grant proof missing",e)}
 if e=b.ProvePausedQuotaGrant(1,g);e!=nil||b.HasResetDrainProof(1,g){t.Fatal("active grant falsely proven")}
 // An abrupt exit after an accepted handoff but before a clean final checkpoint
 // is ambiguous. The next process must not rotate or reuse that owner.
 if e=b.Close();e!=nil{t.Fatal(e)}
 d,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer d.Close()
 if e=d.Begin(ctx);!errors.Is(e,ErrQuotaRecoveryRequired){t.Fatal("accepted but unclean owner was not blocked",e)}
 if d.state.QuotaInstance!=next.quotaInstance||d.state.QuotaHandoff==nil||!d.state.QuotaHandoff.Accepted{
  t.Fatal("accepted handoff evidence changed after dirty restart")
 }
 if _,e=d.QuotaControlForRun();e==nil{t.Fatal("dirty restart reused accepted quota owner")}
 if e=d.PrepareQuotaAdmission(1,g,100);e==nil{t.Fatal("dirty restart recreated prior quota")}
 if d.state.Blocked[h]!=1||d.state.DrainProofs[h]!=1{t.Fatal("durable paused proof lost from persisted state")}
}
func TestM69QuotaHandoffLostAckReplaysPersistedIntentAfterRestart(t *testing.T){
 var attempts int
 var firstBody []byte
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/api/v2/server/snell/native/quota/handoff"{
   body,e:=io.ReadAll(r.Body)
   if e!=nil{t.Error(e);w.WriteHeader(400);return}
   attempts++
   if attempts==1{firstBody=append([]byte(nil),body...)}
   if !bytes.Equal(body,firstBody){t.Error("handoff retry changed immutable request body");w.WriteHeader(409);return}
   // Simulate a committed panel transaction whose HTTP ACK is lost.
   if attempts<=3{w.WriteHeader(503);return}
   var req struct{From string `json:"from_instance"`;To string `json:"to_instance"`}
   if e:=json.Unmarshal(body,&req);e!=nil{t.Error(e);w.WriteHeader(400);return}
   _=json.NewEncoder(w).Encode(map[string]any{"from_instance":req.From,"to_instance":req.To,"accepted":true})
   return
  }
  var req struct{TrafficReport;Isolate bool `json:"isolate"`}
  if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil{t.Error(e);w.WriteHeader(400);return}
  digest,e:=ReceiptDigest(req.TrafficReport);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:req.NodeID,ReportID:req.ReportID,Digest:digest,Status:"recorded",Charged:true})
 }))
 c=c.QuotaReservationPreview()
 ctx:=context.Background()
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 g,h:=strings.Repeat("b",64),strings.Repeat("c",64)
 first,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 if e=first.Begin(ctx);e!=nil{t.Fatal(e)}
 if _,e=first.QuotaControlForRun();e!=nil{t.Fatal(e)}
 for _,grant:=range []string{g,h}{if e=first.PrepareQuotaAdmission(1,grant,100);e!=nil{t.Fatal(e)}}
 bindings:=map[int]AccountingBinding{1:{UserID:1,GrantID:g},2:{UserID:1,GrantID:h}}
 if e=first.CaptureEpochs(map[int][2]int64{1:{12,8},2:{3,2}},bindings,true);e!=nil{t.Fatal(e)}
 final:=map[string]QuotaFinalUsage{g:{Slot:1,UserID:1,RawDelta:20},h:{Slot:2,UserID:1,RawDelta:5}}
 if e=first.Drain(ctx);e!=nil{t.Fatal(e)}
 if e=first.MarkQuotaClean(final);e!=nil{t.Fatal(e)}
 if e=first.Close();e!=nil{t.Fatal(e)}

 // Process B fsyncs the handoff intent. The panel commits, but every retry
 // response is lost, so the process exits with an unresolved intent.
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 pendingOwner:=b.state.QuotaInstance
 if b.state.QuotaHandoff==nil||b.state.QuotaHandoff.Accepted{t.Fatal("missing pending handoff intent")}
 pendingDigest:=b.state.QuotaHandoff.Digest
 if _,e=b.ResumeQuotaControl(ctx);e==nil{t.Fatal("lost handoff ACK unexpectedly accepted")}
 if attempts!=3||b.state.QuotaHandoff==nil||b.state.QuotaHandoff.Accepted{t.Fatal("failed retries did not retain pending intent")}
 if e=b.Close();e!=nil{t.Fatal(e)}

 // Process C must reuse the exact target owner and proof set, not create a
 // new owner. The panel recognizes the committed duplicate and ACKs it.
 reopened,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer reopened.Close()
 oldGeneration:=reopened.state.Generation
 if e=reopened.Begin(ctx);e!=nil{t.Fatal(e)}
 if reopened.state.Generation==oldGeneration||reopened.state.QuotaInstance!=pendingOwner||
  reopened.state.QuotaHandoff==nil||reopened.state.QuotaHandoff.Digest!=pendingDigest{
  t.Fatal("restart did not preserve exact pending owner and proof intent")
 }
 next,e:=reopened.ResumeQuotaControl(ctx)
 if e!=nil||attempts!=4||next.quotaInstance!=pendingOwner{t.Fatal("persisted lost-ACK handoff was not replayed",e)}
 if !reopened.state.QuotaHandoff.Accepted{t.Fatal("accepted handoff ACK was not fsynced")}
 if e=reopened.PrepareQuotaAdmission(1,g,100);e!=nil{t.Fatal("replayed handoff did not enable quota admission",e)}
 used,e:=reopened.QuotaAdmissionBase(1,g)
 if e!=nil||used!=20{t.Fatal("replayed handoff lost proven raw baseline",used,e)}
}

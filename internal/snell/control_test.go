package snell

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

func testControl(t *testing.T,h http.Handler)(*ControlClient,*httptest.Server){
 t.Helper()
 server:=httptest.NewTLSServer(h);t.Cleanup(server.Close)
 c,e:=NewControlClient(server.URL,strings.Repeat("a",64),1,11)
 if e!=nil{t.Fatal(e)}
 c.http.Transport=server.Client().Transport // local fixture CA only
 return c,server
}
func snapshotFixture(r *http.Request,w http.ResponseWriter,valid bool){
 var req struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`}
 _=json.NewDecoder(r.Body).Decode(&req)
 if !valid{w.WriteHeader(503);return}
 _=json.NewEncoder(w).Encode(Snapshot{ScopeID:1,NodeID:req.NodeID,Nonce:req.Nonce,LeaseSeconds:1,Version:6,Mode:"default",Port:42302,DerivationKey:strings.Repeat("ab",32),Users:[]SnapshotUser{{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444",SpeedLimit:300,DeviceLimit:3}}})
}
func TestM5LeaseExpiresAfterFailedSync(t *testing.T){
 var valid atomic.Bool;valid.Store(true)
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){t.Error("missing scoped bearer")}
  snapshotFixture(r,w,valid.Load())
 }))
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 var active atomic.Bool
 applied:=make(chan time.Time,1);revoked:=make(chan time.Time,1)
 done:=make(chan error,1)
 go func(){done<-c.RunLease(ctx,100*time.Millisecond,func(s Snapshot)error{
  active.Store(true);valid.Store(false);applied<-s.Deadline;return nil
 },func()error{if active.Swap(false){revoked<-time.Now()};return nil})}()
 var deadline time.Time
 select{case deadline=<-applied:case <-ctx.Done():t.Fatal("snapshot not applied")}
 select{case at:=<-revoked:if at.Before(deadline)||at.After(deadline.Add(300*time.Millisecond)){t.Fatal("lease revocation timing",at,deadline)}
 case <-ctx.Done():t.Fatal("stale ACL was not revoked")}
 cancel();<-done
}
func TestM5RejectWrongScopeAndRedirect(t *testing.T){
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  _=json.NewEncoder(w).Encode(Snapshot{ScopeID:2,NodeID:11,Nonce:"wrong",LeaseSeconds:60,Version:6,Mode:"default",Port:42302,DerivationKey:strings.Repeat("ab",32),Users:[]SnapshotUser{}})
 }))
 if _,e:=c.Fetch(context.Background());e==nil{t.Fatal("wrong scope or nonce accepted")}
 var followed atomic.Bool
 c,_=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/redirected"{followed.Store(true);return}
  http.Redirect(w,r,"/redirected",307)
 }))
 if _,e:=c.Fetch(context.Background());e==nil||followed.Load(){t.Fatal("redirect followed")}
 if _,e:=NewControlClient("http://example.test",strings.Repeat("a",64),1,11);e==nil{t.Fatal("plaintext accepted")}
}
func TestM5ReceiptLostACKAndOutbox(t *testing.T){
 var stored TrafficReport
 var attempts atomic.Int32
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var got TrafficReport
  if e:=json.NewDecoder(r.Body).Decode(&got);e!=nil{t.Error(e);w.WriteHeader(400);return}
  digest,e:=reportDigest(got);if e!=nil{t.Error(e);w.WriteHeader(400);return}
  if attempts.Add(1)==1{
   stored=got
   // Model commit succeeded, but the response was lost.
   w.WriteHeader(503);return
  }
  old,_:=reportDigest(stored)
  if old!=digest||stored.ReportID!=got.ReportID{t.Error("retry changed report");w.WriteHeader(409);return}
  _=json.NewEncoder(w).Encode(Receipt{NodeID:got.NodeID,ReportID:got.ReportID,Digest:digest,Status:"duplicate",Charged:false})
 }))
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 o,e:=OpenOutbox(dir);if e!=nil{t.Fatal(e)}
 r,e:=NewTrafficReport(11,[]TrafficRow{{2,7,19},{1,3,9}});if e!=nil{t.Fatal(e)}
 if e=o.Stage(r);e!=nil{t.Fatal(e)}
 if e=o.Stage(r);e==nil{t.Fatal("overwrote pending report")}
 if _,e=c.Report(context.Background(),r);e==nil{t.Fatal("lost ACK accepted")}
 restarted,e:=OpenOutbox(dir);if e!=nil{t.Fatal(e)}
 pending,e:=restarted.Load();if e!=nil||pending.ReportID!=r.ReportID{t.Fatal("pending report lost",e)}
 if e=restarted.Acknowledge(Receipt{NodeID:11,ReportID:r.ReportID,Charged:true});e==nil{t.Fatal("invalid ACK accepted")}
 a,e:=c.Report(context.Background(),pending);if e!=nil{t.Fatal(e)}
 if e=restarted.Acknowledge(a);e!=nil{t.Fatal(e)}
 if _,e=restarted.Load();!os.IsNotExist(e){t.Fatal("pending report not cleared")}
}

//go:build linux

package snell

import (
 "context"
 "encoding/json"
 "net/http"
 "os"
 "strings"
 "sync/atomic"
 "testing"
)

func TestM53QuotaControlRequiresExactInstanceAndLimit(t *testing.T){
 var mode atomic.Int32
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var req struct{Nonce string `json:"nonce"`;QuotaInstance string `json:"quota_instance"`;Billing bool `json:"billing"`;ResetDrain bool `json:"reset_drain"`;QuotaReservation bool `json:"quota_reservation"`}
  if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||!req.Billing||!req.ResetDrain||!req.QuotaReservation||!reportIDPattern.MatchString(req.QuotaInstance){t.Error("invalid quota request");w.WriteHeader(400);return}
  targets:=[]DrainTarget{}
  snap:=Snapshot{ScopeID:1,NodeID:11,Nonce:req.Nonce,LeaseSeconds:10,Version:6,Mode:"default",Port:42302,DerivationKey:strings.Repeat("ab",32),QuotaInstance:req.QuotaInstance,DrainTargets:&targets,
   Users:[]SnapshotUser{{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444",GrantID:strings.Repeat("b",64),QuotaRawLimit:100}}}
  switch mode.Load(){case 1:snap.QuotaInstance=strings.Repeat("f",32);case 2:snap.Users[0].QuotaRawLimit=0;case 3:snap.Users[0].QuotaRawLimit=-1;case 4:snap.QuotaInstance=""}
  _=json.NewEncoder(w).Encode(snap)
 }))
 c=c.QuotaReservationPreview();ctx:=context.Background()
 if _,e:=c.Fetch(ctx);e==nil{t.Fatal("unbound request accepted")}
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)};defer a.Close()
 if _,e=a.QuotaControlForRun();e==nil{t.Fatal("generation not yet durable")}
 if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 c,e=a.QuotaControlForRun();if e!=nil{t.Fatal(e)}
 s,e:=c.Fetch(ctx);if e!=nil||s.Users[0].QuotaRawLimit!=100{t.Fatal("valid quota snapshot",e)}
 for _,v:=range []int32{1,2,3,4}{mode.Store(v);if _,e=c.Fetch(ctx);e==nil{t.Fatal("invalid quota response accepted",v)}}
}

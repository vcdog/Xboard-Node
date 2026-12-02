package snell

import (
 "context"
 "encoding/json"
 "net/http"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/gorilla/websocket"
)

func TestM53WatchHintUsesAuthoritativeSnapshotAndExplicitDenial(t *testing.T){
 var mode atomic.Int32
 events:=make(chan string,4)
 connected:=make(chan struct{},1)
 upgrader:=websocket.Upgrader{}
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){t.Error("missing header bearer");w.WriteHeader(401);return}
  if r.URL.Path=="/api/v2/server/snell/native/watch"{
   if r.URL.RawQuery!="node_id=11"{t.Error("unexpected WS query");w.WriteHeader(400);return}
   conn,e:=upgrader.Upgrade(w,r,nil);if e!=nil{return};defer conn.Close()
   frame:=func(event string)error{return conn.WriteJSON(map[string]any{"event":event,"scope_id":1,"node_id":11})}
   if e=frame("ready");e!=nil{return}
   select{case connected<-struct{}{}:default:}
   for{
    select{
    case event:=<-events:if e=frame(event);e!=nil{return}
    case <-time.After(500*time.Millisecond):if e=frame("heartbeat");e!=nil{return}
    }
   }
  }
  var req struct{Nonce string `json:"nonce"`}
  _=json.NewDecoder(r.Body).Decode(&req)
  if mode.Load()==2{w.WriteHeader(403);return}
  users:=[]SnapshotUser{}
  if mode.Load()==0{users=append(users,SnapshotUser{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444",GrantID:strings.Repeat("b",64)})}
  _=json.NewEncoder(w).Encode(Snapshot{ScopeID:1,NodeID:11,Nonce:req.Nonce,LeaseSeconds:60,Version:6,Mode:"default",Port:42302,DerivationKey:strings.Repeat("ab",32),Users:users})
 }))
 c=c.BillingPreview().WatchPreview()
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second);defer cancel()
 applied:=make(chan int,8);revoked:=make(chan struct{},2);done:=make(chan error,1)
 var active atomic.Bool
 go func(){done<-c.RunLease(ctx,15*time.Second,func(s Snapshot)error{active.Store(true);applied<-len(s.Users);return nil},func()error{if active.Swap(false){revoked<-struct{}{}};return nil})}()
 select{case <-connected:case <-ctx.Done():t.Fatal("watch did not connect")}
 select{case n:=<-applied:if n!=1{t.Fatal("initial snapshot")};case <-ctx.Done():t.Fatal("initial snapshot missing")}
 mode.Store(1);events<-"changed"
 timer:=time.NewTimer(3*time.Second)
 for{
  select{
  case n:=<-applied:if n==0{goto updated}
  case <-timer.C:t.Fatal("watch did not accelerate authoritative snapshot")
  }
 }
 updated:
 timer.Stop()
 mode.Store(2);events<-"changed"
 select{case <-revoked:case <-time.After(3*time.Second):t.Fatal("explicit denial waited for full lease")}
 cancel();<-done
}

func TestM53WatchRejectsForeignOrInjectedFrame(t *testing.T){
 var mode atomic.Int32
 up:=websocket.Upgrader{}
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  conn,e:=up.Upgrade(w,r,nil);if e!=nil{return};defer conn.Close()
  frame:=map[string]any{"event":"ready","scope_id":1,"node_id":11}
  if mode.Load()==0{frame["scope_id"]=2}else{frame["users"]=[]int{1}}
  _=conn.WriteJSON(frame)
 }))
 c=c.BillingPreview().WatchPreview()
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 wake:=make(chan struct{},1)
 for _,i:=range []int32{0,1}{
  mode.Store(i)
  if c.watchOnce(ctx,wake){t.Fatal("invalid watch accepted")}
  select{case <-wake:t.Fatal("invalid message caused refresh");default:}
 }
}

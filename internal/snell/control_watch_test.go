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

func TestRuntimeWatchStatusOptInAndLegacyFallback(t *testing.T){
 up:=websocket.Upgrader{}
 received:=make(chan RuntimeSample,1)
 ready:=make(chan struct{},1)
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path!="/api/v2/server/snell/native/watch"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(403);return}
  if r.URL.RawQuery!="node_id=11&runtime=2"{w.WriteHeader(400);return}
  conn,e:=up.Upgrade(w,r,nil);if e!=nil{return};defer conn.Close()
  if e=conn.WriteJSON(map[string]any{"event":"ready","scope_id":1,"node_id":11});e!=nil{return}
  ready<-struct{}{}
  var q struct{Event string `json:"event"`;Data RuntimeSample `json:"data"`}
  if conn.ReadJSON(&q)==nil&&q.Event=="node.status"{received<-q.Data}
 }))
 c=c.IsolatedBillingPreview().WatchPreview().WithRuntimeWatch()
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 wake:=make(chan struct{},1);done:=make(chan bool,1)
 go func(){done<-c.watchOnceMode(ctx,wake,true)}()
 select{case <-ready:case <-ctx.Done():t.Fatal("runtime watch did not connect")}
 select{case <-wake:case <-ctx.Done():t.Fatal("ready missing")}
 ticker:=time.NewTicker(10*time.Millisecond);defer ticker.Stop()
 for{
  select{
  case v:=<-received:
   if v.NodeID!=11||v.OnlineUsers!=2||v.Connections!=3||v.MetricsVersion!=2||v.Metrics.TotalUsers!=10{t.Fatal(v)}
   cancel();if !<-done{t.Fatal("valid ready not retained")};return
  case <-ticker.C:c.QueueRuntimeMetrics(2,RuntimeMetrics{ActiveUsers:1,ActiveConnections:3,TotalUsers:10,KernelStatus:true})
  case <-ctx.Done():t.Fatal("no live status frame")
  }
 }
}
func TestRuntimeWatchFallsBackToLegacyReadOnly(t *testing.T){
 up:=websocket.Upgrader{};seen:=make(chan string,2)
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  seen<-r.URL.RawQuery
  if r.URL.RawQuery!="node_id=11"{w.WriteHeader(404);return}
  conn,e:=up.Upgrade(w,r,nil);if e!=nil{return};defer conn.Close()
  _=conn.WriteJSON(map[string]any{"event":"ready","scope_id":1,"node_id":11})
  _,_,_=conn.ReadMessage()
 }))
 c=c.IsolatedBillingPreview().WatchPreview().WithRuntimeWatch()
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 wake:=make(chan struct{},1);done:=make(chan struct{})
 go func(){defer close(done);c.runWatch(ctx,wake)}()
 select{case <-wake:case <-ctx.Done():t.Fatal("no legacy fallback")}
 if <-seen!="node_id=11&runtime=2"||<-seen!="node_id=11"{t.Fatal("incorrect fallback order")}
 cancel();<-done
}

func TestWatchAutomaticSnapshotHeaderToggleAndLegacyPolicy(t *testing.T){
 var header atomic.Int32;header.Store(1)
 var snapshots atomic.Int32
 var connections atomic.Int32
 var active atomic.Int32
 connected:=make(chan struct{},2);disconnected:=make(chan struct{},2)
 up:=websocket.Upgrader{}
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(401);return}
  if r.URL.Path=="/api/v2/server/snell/native/watch"{
   if n:=active.Add(1);n!=1{t.Errorf("duplicate watch workers: %d",n)}
   connections.Add(1);defer active.Add(-1)
   conn,e:=up.Upgrade(w,r,nil);if e!=nil{return};defer conn.Close()
   if e=conn.WriteJSON(map[string]any{"event":"ready","scope_id":1,"node_id":11});e!=nil{return}
   connected<-struct{}{}
   _,_,_=conn.ReadMessage();disconnected<-struct{}{}
   return
  }
  var req struct{Nonce string `json:"nonce"`}
  _=json.NewDecoder(r.Body).Decode(&req)
  switch header.Load(){case 0:w.Header().Set("X-Snell-Watch","0");case 1:w.Header().Set("X-Snell-Watch","1")}
  snapshots.Add(1)
  _=json.NewEncoder(w).Encode(Snapshot{ScopeID:1,NodeID:11,Nonce:req.Nonce,LeaseSeconds:60,Version:6,Mode:"default",Port:42302,DerivationKey:strings.Repeat("ab",32),Users:[]SnapshotUser{}})
 }))
 c=c.IsolatedBillingPreview().WithRuntimeWatch()
 if c.runtimeWatch==nil{t.Fatal("automatic watch dropped runtime samples")}
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second);defer cancel()
 done:=make(chan error,1)
 go func(){done<-c.RunLease(ctx,time.Second,func(Snapshot)error{return nil},func()error{return nil})}()
 select{case <-connected:case <-ctx.Done():t.Fatal("automatic watch did not connect")}
 header.Store(0)
 select{case <-disconnected:case <-time.After(3*time.Second):t.Fatal("header 0 did not disable watch")}
 disabledAt:=snapshots.Load();header.Store(2)
 deadline:=time.Now().Add(2500*time.Millisecond)
 for snapshots.Load()<disabledAt+2&&time.Now().Before(deadline){time.Sleep(20*time.Millisecond)}
 if snapshots.Load()<disabledAt+2{t.Fatal("legacy snapshots did not refresh")}
 select{case <-connected:t.Fatal("missing header enabled automatic watch");default:}
 if connections.Load()!=1||active.Load()!=0{t.Fatal("watch worker not singular or stopped",connections.Load(),active.Load())}
 header.Store(1)
 select{case <-connected:case <-ctx.Done():t.Fatal("watch did not resume after re-enable")}
 if connections.Load()!=2||active.Load()!=1{t.Fatal("expected a single reconnected watch")}
 cancel();<-done

 explicit:=c.WatchPreview()
 if !explicit.watchDesired(watchUnspecified)||explicit.watchDesired(watchDenied)||!explicit.watchDesired(watchEnabled){t.Fatal("explicit legacy fallback policy")}
 disabled:=explicit.WithoutWatchPreview()
 if disabled.watchDesired(watchEnabled)||disabled.watchDesired(watchUnspecified){t.Fatal("explicit local disable overridden")}
 for _,values:=range [][]string{{"1","1"},{"1","0"},{"true"},{""},{"1, 0"}}{
  if parseWatchDirective(http.Header{"X-Snell-Watch":values})!=watchDenied{t.Fatal("ambiguous directive accepted")}
 }
}

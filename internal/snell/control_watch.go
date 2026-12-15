package snell

import (
 "bytes"
 "context"
 "crypto/tls"
 "encoding/json"
 "io"
 "net/http"
 "net/url"
 "strconv"
 "time"

 "github.com/gorilla/websocket"
)

type watchPreference uint8
const(
 watchAutomatic watchPreference=iota
 watchExplicit
 watchDisabled
)
type watchDirective uint8
const(
 watchUnspecified watchDirective=iota
 watchEnabled
 watchDenied
)

func parseWatchDirective(headers http.Header)watchDirective{
 values:=headers.Values("X-Snell-Watch")
 if len(values)==0{return watchUnspecified}
 if len(values)==1&&values[0]=="1"{return watchEnabled}
 return watchDenied
}

// WatchPreview is an optional invalidation hint channel. It cannot publish
// users, extend a lease, grant quota, or replace the authoritative HTTPS
// snapshot. Existing observational and billing clients remain unchanged.
func(c *ControlClient)WatchPreview()*ControlClient{
 next:=*c;next.watch=watchExplicit;return &next
}
// WithoutWatchPreview is an explicit local opt-out. A panel response cannot
// override it, including for Machine-generated child configurations.
func(c *ControlClient)WithoutWatchPreview()*ControlClient{
 next:=*c;next.watch=watchDisabled;next.runtimeWatch=nil;return &next
}
func(c *ControlClient)watchDesired(d watchDirective)bool{
 if c.watch==watchDisabled{return false}
 if d==watchEnabled{return true}
 if d==watchDenied{return false}
 return c.watch==watchExplicit
}
func notifyWatch(wake chan<- struct{}){select{case wake<-struct{}{}:default:}}

func setWatchDesired(ch chan bool,enabled bool){
 if ch==nil{return}
 select{case ch<-enabled:return;default:}
 select{case <-ch:default:}
 select{case ch<-enabled:default:}
}

// Keep policy changes off the lease refresh path. There is never more than
// one reconnect loop, and a stuck cancellation disables further watch starts.
func(c *ControlClient)runWatchSupervisor(ctx context.Context,wake chan<- struct{},changes <-chan bool){
 var enabled bool
 var stop context.CancelFunc
 var done chan struct{}
 start:=func(){
  if done!=nil{return}
  watchCtx,cancel:=context.WithCancel(ctx);stop=cancel;done=make(chan struct{})
  go func(finished chan struct{}){defer close(finished);c.runWatch(watchCtx,wake)}(done)
 }
 stopCurrent:=func()bool{
  if done==nil{return true}
  stop()
  timer:=time.NewTimer(6*time.Second);defer timer.Stop()
  select{case <-done:stop=nil;done=nil;return true;case <-timer.C:return false}
 }
 for{
  if enabled{start()}
  select{
  case <-ctx.Done():stopCurrent();return
  case enabled=<-changes:
   if !enabled&&!stopCurrent(){return}
  }
 }
}

func(c *ControlClient)runWatch(ctx context.Context,wake chan<- struct{}){
 for ctx.Err()==nil{
  ready:=false
  if c.runtimeWatch!=nil{ready=c.watchOnceMode(ctx,wake,true)}
  // An older panel rejects the opt-in handshake. Retain its legacy hint path.
  if !ready&&ctx.Err()==nil{ready=c.watchOnce(ctx,wake)}
  if ready&&ctx.Err()==nil{notifyWatch(wake)}
  timer:=time.NewTimer(2*time.Second)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}

// Return whether a valid ready frame was received. A disconnected or
// malformed channel is only a reason to refresh over HTTPS, never a
// permission to change the active ACL directly.
func(c *ControlClient)watchOnce(ctx context.Context,wake chan<- struct{})(ready bool){
 return c.watchOnceMode(ctx,wake,false)
}
func(c *ControlClient)watchOnceMode(ctx context.Context,wake chan<- struct{},runtime bool)(ready bool){
 transport,ok:=c.http.Transport.(*http.Transport)
 if !ok{return false}
 // Clone the transport after net/http initializes its protocol defaults.
 // Gorilla sends HTTP/1.1 Upgrade even when the HTTPS client negotiated h2.
 cfg:=transport.Clone().TLSClientConfig
 if cfg==nil||cfg.InsecureSkipVerify{return false}
 cfg.MinVersion=tls.VersionTLS12
 cfg.NextProtos=[]string{"http/1.1"}
 u,e:=url.Parse(c.origin);if e!=nil||u.Scheme!="https"{return false}
 u.Scheme="wss";u.Path="/api/v2/server/snell/native/watch"
 q:=url.Values{"node_id":[]string{strconv.FormatInt(c.nodeID,10)}}
 if runtime{q.Set("runtime","2")}
 u.RawQuery=q.Encode()
 headers:=http.Header{"Authorization":[]string{"Bearer "+c.token}}
 d:=websocket.Dialer{Proxy:nil,TLSClientConfig:cfg,HandshakeTimeout:5*time.Second}
 conn,res,e:=d.DialContext(ctx,u.String(),headers)
 if e!=nil{if res!=nil&&res.Body!=nil{_ = res.Body.Close()};return false}
 defer conn.Close()
 stop:=context.AfterFunc(ctx,func(){_ = conn.Close()});defer stop()
 conn.SetReadLimit(1024)
 writerCtx,stopWriter:=context.WithCancel(ctx)
 var writerDone chan struct{}
 defer func(){stopWriter();if writerDone!=nil{<-writerDone}}()
 for ctx.Err()==nil{
  if e=conn.SetReadDeadline(time.Now().Add(12*time.Second));e!=nil{return ready}
  typ,raw,e:=conn.ReadMessage();if e!=nil||typ!=websocket.TextMessage{return ready}
  var m struct{Event string `json:"event"`;ScopeID int64 `json:"scope_id"`;NodeID int64 `json:"node_id"`}
  dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
  if dec.Decode(&m)!=nil||m.ScopeID!=c.scopeID||m.NodeID!=c.nodeID{return ready}
  var extra any;if dec.Decode(&extra)!=io.EOF{return ready}
  if !ready{
   if m.Event!="ready"{return false}
   ready=true;notifyWatch(wake)
   if runtime{
    writerDone=make(chan struct{})
    go func(){
     defer close(writerDone)
     for{
      select{
      case <-writerCtx.Done():return
      case v:=<-c.runtimeWatch:
       if writerCtx.Err()!=nil{return}
       // Gorilla supports one reader + one writer. No queued retry,
       // credentials or user IDs in these diagnostic frames.
       if conn.SetWriteDeadline(time.Now().Add(2*time.Second))!=nil||
        conn.WriteJSON(struct{Event string `json:"event"`;Data RuntimeSample `json:"data"`}{"node.status",v})!=nil{
         _=conn.Close();return
        }
      }
     }
    }()
   }
   continue
  }
  switch m.Event{
  case "heartbeat":
  case "changed","native.changed":notifyWatch(wake)
  default:return ready
  }
 }
 return ready
}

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

// WatchPreview is an optional invalidation hint channel. It cannot publish
// users, extend a lease, grant quota, or replace the authoritative HTTPS
// snapshot. Existing observational and billing clients remain unchanged.
func(c *ControlClient)WatchPreview()*ControlClient{
 next:=*c;next.watch=true;return &next
}
func notifyWatch(wake chan<- struct{}){select{case wake<-struct{}{}:default:}}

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

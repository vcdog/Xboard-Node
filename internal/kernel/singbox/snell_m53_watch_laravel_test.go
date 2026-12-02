//go:build xboard_snell_preview && linux

package singbox

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/gorilla/websocket"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewM53LaravelWatchUAT(t *testing.T){
 if os.Getenv("XSE_WATCH_HTTP_CI")!="1"{t.Skip("requires isolated Workerman fixture")}
 path:=os.Getenv("XSE_HTTP_FIXTURE")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||!filepath.IsAbs(path)||filepath.Dir(path)!=os.Getenv("RUNNER_TEMP"){t.Fatal("not an isolated CI fixture")}
 st,e:=os.Lstat(path);if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>4096{t.Fatal("unsafe fixture")}
 raw,e:=os.ReadFile(path);if e!=nil{t.Fatal("fixture read")}
 var f struct{ScopeToken string `json:"scope_token"`;AdminToken string `json:"admin_token"`}
 if json.Unmarshal(raw,&f)!=nil||len(f.ScopeToken)!=64||f.AdminToken==""{t.Fatal("invalid fixture")}
 origin,_:=url.Parse("http://127.0.0.1:18084");watchOrigin,_:=url.Parse("http://127.0.0.1:18083")
 httpProxy,watchProxy:=httputil.NewSingleHostReverseProxy(origin),httputil.NewSingleHostReverseProxy(watchOrigin)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 httpProxy.Transport=transport;watchProxy.Transport=transport;defer transport.CloseIdleConnections()
 var watches atomic.Int32
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/api/v2/server/snell/native/watch"{watches.Add(1);watchProxy.ServeHTTP(w,r);return}
  httpProxy.ServeHTTP(w,r)
 }));defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 // Verify the actual Workerman authentication boundary first. The
 // reverse proxy adds TLS only, not any fabricated notification frames.
 dialer:=websocket.Dialer{TLSClientConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS12},HandshakeTimeout:3*time.Second}
 checkWatch:=func(token,node string,valid bool){
  t.Helper()
  addr:="wss"+strings.TrimPrefix(server.URL,"https")+"/api/v2/server/snell/native/watch?node_id="+node
  c,res,e:=dialer.DialContext(ctx,addr,http.Header{"Authorization":[]string{"Bearer "+token}})
  if e!=nil{if res!=nil&&res.Body!=nil{res.Body.Close()};if valid{t.Fatal("valid Workerman handshake failed")};return}
  defer c.Close()
  _=c.SetReadDeadline(time.Now().Add(3*time.Second))
  var frame struct{Event string `json:"event"`;ScopeID int64 `json:"scope_id"`;NodeID int64 `json:"node_id"`}
  e=c.ReadJSON(&frame)
  if valid{if e!=nil||frame.Event!="ready"||frame.ScopeID!=6||frame.NodeID!=16{t.Fatal("valid scoped ready missing",e)}}else if e==nil&&frame.Event=="ready"{t.Fatal("unauthorized watcher got ready")}
 }
 checkWatch(strings.Repeat("f",64),"16",false)
 checkWatch(f.ScopeToken,"14",false)
 checkWatch(f.ScopeToken,"16",true)
 // A real native admin mutation runs UserObserver -> NodeUserSyncJob ->
 // NodeSyncService -> original Redis node:push. The scoped watcher must
 // relay the native event as a hint, not merely its periodic fingerprint.
 if os.Getenv("XSE_NATIVE_WATCH_EVENTS")=="true"{
  addr:="wss"+strings.TrimPrefix(server.URL,"https")+"/api/v2/server/snell/native/watch?node_id=16"
  probe,res,err:=dialer.DialContext(ctx,addr,http.Header{"Authorization":[]string{"Bearer "+f.ScopeToken}})
  if err!=nil{if res!=nil&&res.Body!=nil{res.Body.Close()};t.Fatal("native event probe",err)}
  defer probe.Close()
  _=probe.SetReadDeadline(time.Now().Add(5*time.Second))
  var frame struct{Event string `json:"event"`;ScopeID int64 `json:"scope_id"`;NodeID int64 `json:"node_id"`}
  if err=probe.ReadJSON(&frame);err!=nil||frame.Event!="ready"{t.Fatal("native event probe not ready",err)}
  req,err:=http.NewRequestWithContext(ctx,http.MethodPost,server.URL+"/api/v2/xse-ci-admin/user/update",strings.NewReader(`{"id":8,"speed_limit":321}`))
  if err!=nil{t.Fatal(err)}
  req.Header.Set("Authorization","Bearer "+f.AdminToken);req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  reply,err:=server.Client().Do(req);if err!=nil{t.Fatal("native admin mutation",err)}
  _,_=io.Copy(io.Discard,io.LimitReader(reply.Body,1048576));reply.Body.Close()
  if reply.StatusCode!=200{t.Fatal("native admin mutation status",reply.StatusCode)}
  for{
   if err=probe.ReadJSON(&frame);err!=nil{t.Fatal("original native event did not reach scoped WSS",err)}
   if frame.ScopeID!=6||frame.NodeID!=16{t.Fatal("foreign event")}
   if frame.Event=="native.changed"{break}
  }
  t.Log("PASS native UserObserver/NodeUserSyncJob event reaches scoped WSS as hint")
  if os.Getenv("XSE_WATCH_QUOTA_CI")=="1" {
   // The CI fixture seeds an already-exhausted, non-admitted user in
   // this group and puts it in the original traffic:pending_check set.
   // Its entitlement fingerprint cannot change at this point. Only the
   // actual native quota command can generate this notification.
   workspace:=os.Getenv("GITHUB_WORKSPACE")
   panel:=filepath.Join(workspace,"upstream-panel")
   if !filepath.IsAbs(workspace)||os.Getenv("DB_HOST")!="127.0.0.1"||
    os.Getenv("DB_DATABASE")!="xse_http_ci"||os.Getenv("DB_USERNAME")!="xse_ci"||
    os.Getenv("DB_PASSWORD")!="ci-http-not-production"||os.Getenv("APP_ENV")!="testing"{t.Fatal("not an isolated quota command fixture")}
   if st,err:=os.Stat(filepath.Join(panel,"artisan"));err!=nil||!st.Mode().IsRegular(){t.Fatal("native quota command unavailable")}
   // Drain any pending hint from the preceding admin event; use a new
   // authenticated subscription, then wait for the original command.
   _=probe.Close()
   time.Sleep(1200*time.Millisecond)
   quotaProbe,resp,err:=dialer.DialContext(ctx,addr,http.Header{"Authorization":[]string{"Bearer "+f.ScopeToken}})
   if err!=nil{if resp!=nil&&resp.Body!=nil{resp.Body.Close()};t.Fatal("quota event probe handshake")}
   defer quotaProbe.Close()
   _=quotaProbe.SetReadDeadline(time.Now().Add(5*time.Second))
   if err=quotaProbe.ReadJSON(&frame);err!=nil||frame.Event!="ready"{t.Fatal("quota event probe not ready",err)}
   cmd:=exec.CommandContext(ctx,"php","artisan","check:traffic-exceeded")
   cmd.Dir=panel
   if err=cmd.Run();err!=nil{t.Fatal("native check:traffic-exceeded failed",err)}
   for {
    if err=quotaProbe.ReadJSON(&frame);err!=nil{t.Fatal("native quota command hint missing",err)}
    if frame.ScopeID!=6||frame.NodeID!=16{t.Fatal("foreign quota event")}
    if frame.Event=="native.changed"{break}
   }
   _=quotaProbe.Close()
   t.Log("PASS actual native check:traffic-exceeded delivers scoped WSS hint")
  }
  _=probe.Close()
 }
 client,e:=snellcfg.NewControlClientWithRoots(server.URL,f.ScopeToken,6,16,roots);if e!=nil{t.Fatal(e)}
 client=client.ResetDrainPreview().WatchPreview()
 initial,e:=client.Fetch(ctx);if e!=nil||len(initial.Users)!=2{t.Fatal("watch fixture snapshot",e)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 done:=make(chan error,1)
 go func(){done<-s.RunM5AccountingLocal(ctx,client,dir,15*time.Second,100*time.Millisecond,false)}()
 defer func(){cancel();select{case e:=<-done:if e==nil||e.Error()!=context.Canceled.Error(){t.Errorf("watch node shutdown: %v",e)};case <-time.After(8*time.Second):t.Error("watch node did not stop")}}()
 wait:=func(label string,limit time.Duration,f func()bool){
  t.Helper();until:=time.Now().Add(limit)
  for !f(){if time.Now().After(until){t.Fatal(label)};time.Sleep(25*time.Millisecond)}
 }
 slot:=func(uid int)int{
  s.mu.RLock();defer s.mu.RUnlock()
  for _,u:=range s.users{if u.ID==uid{return u.SnellAccountingSlot}}
  return 0
 }
 wait("watch runtime not active",5*time.Second,func()bool{return s.IsRunning()&&watches.Load()>=4&&slot(8)>0&&slot(9)>0})
 slotA,slotB:=slot(8),slot(9)
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 dial:=func(uid int64)net.Conn{
  var uuid string;for _,u:=range initial.Users{if u.ID==uid{uuid=u.UUID}}
  key,e:=snellcfg.IndependentPSK(16,uid,uuid,initial.DerivationKey);if e!=nil{t.Fatal(e)}
  c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
  raw,e:=net.DialTimeout("tcp4","127.0.0.1:24016",2*time.Second);if e!=nil{t.Fatal(e)}
  t.Cleanup(func(){_ = raw.Close()});_ = raw.SetDeadline(time.Now().Add(2*time.Second))
  conn,e:=c.DialConn(raw,singM.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal(e)}
  return conn
 }
 echo:=func(c net.Conn)error{
  _=c.SetDeadline(time.Now().Add(2*time.Second))
  if _,e:=c.Write([]byte("ping"));e!=nil{return e}
  var b [4]byte;if _,e:=io.ReadFull(c,b[:]);e!=nil{return e};if string(b[:])!="ping"{return errors.New("echo mismatch")};return nil
 }
 a,b:=dial(8),dial(9);defer a.Close();defer b.Close()
 if e=echo(a);e!=nil{t.Fatal(e)};if e=echo(b);e!=nil{t.Fatal(e)}
 // Let the initial ready-triggered refresh and first report complete.
 // The configured fallback interval is 15 seconds, much longer than the
 // expected watch-driven refresh below.
 time.Sleep(1500*time.Millisecond)
 admin:=server.Client();admin.Timeout=5*time.Second
 call:=func(route string,body []byte,expected int)map[string]any{
  t.Helper();verb:=http.MethodGet;if body!=nil{verb=http.MethodPost}
  req,e:=http.NewRequestWithContext(ctx,verb,server.URL+"/api/v2/xse-ci-admin/"+route,bytes.NewReader(body));if e!=nil{t.Fatal(e)}
  req.Header.Set("Authorization","Bearer "+f.AdminToken);req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  r,e:=admin.Do(req);if e!=nil{t.Fatal(e)};defer r.Body.Close()
  if r.StatusCode!=expected{t.Fatalf("admin %s returned %d expected %d",route,r.StatusCode,expected)}
  var out map[string]any;if e=json.NewDecoder(io.LimitReader(r.Body,1048576)).Decode(&out);e!=nil{t.Fatal(e)}
  return out
 }
 request:=[]byte("{\"user_id\":8,\"reason\":\"real watch fixture\"}")
 if call("traffic-reset/reset-user",request,409)["status"]!="reset_pending"{t.Fatal("native reset not deferred")}
 start:=time.Now()
 wait("watch did not revoke well before fallback poll",5*time.Second,func()bool{return slot(8)==0&&slot(9)==slotB})
 t.Logf("PASS actual Workerman hint revoked old ACL in %v (15s fallback)",time.Since(start))
 if e=echo(a);e==nil{t.Fatal("old transport survived watch refresh")}
 if e=echo(b);e!=nil{t.Fatal("healthy connection interrupted",e)}
 wait("watch-driven final drain ACK missing",5*time.Second,func()bool{
  status:=call("snell/native/reset/status?user_id=8",nil,200)
  return status["pending"]==true&&status["remaining"]==float64(0)
 })
 call("traffic-reset/reset-user",request,200)
 wait("watch did not admit fresh epoch",5*time.Second,func()bool{return slot(8)>0&&slot(8)!=slotA&&slot(9)==slotB})
 fresh:=dial(8);defer fresh.Close();if e=echo(fresh);e!=nil{t.Fatal(e)}
 t.Log("PASS actual WSS scope authentication, accelerated native reset and healthy existing connection")
}

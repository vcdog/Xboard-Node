//go:build xboard_snell_preview

package singbox

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "syscall"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewM5RuntimeLease(t *testing.T){
 target,err:=net.Listen("tcp4","127.0.0.1:0")
 if err!=nil{t.Fatal(err)}
 defer target.Close()
 go func(){
  for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}
 }()
 probe,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 port:=probe.Addr().(*net.TCPAddr).Port;_ = probe.Close()
 secret:=strings.Repeat("ab",32);token:=strings.Repeat("a",64)
 uuid:="aaaaaaaa-1111-2222-3333-444444444444"
 var available atomic.Bool;available.Store(true)
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+token||r.URL.Path!="/api/v2/server/snell/native/snapshot"{w.WriteHeader(403);return}
  var req struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`}
  if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||req.NodeID!=60{w.WriteHeader(400);return}
  if !available.Load(){w.WriteHeader(503);return}
  _=json.NewEncoder(w).Encode(snellcfg.Snapshot{ScopeID:7,NodeID:60,Nonce:req.Nonce,LeaseSeconds:2,Version:6,Mode:"default",Port:port,DerivationKey:secret,
   Users:[]snellcfg.SnapshotUser{{ID:1,UUID:uuid,SpeedLimit:300,DeviceLimit:3}}})
 }))
 defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 client,err:=snellcfg.NewControlClientWithRoots(server.URL,token,7,60,roots)
 if err!=nil{t.Fatal(err)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second)
 done:=make(chan error,1)
 go func(){done<-s.RunM5Local(ctx,client,50*time.Millisecond)}()
 defer func(){cancel();select{case e:=<-done:if !errors.Is(e,context.Canceled){t.Errorf("unexpected runner exit: %v",e)};case <-time.After(4*time.Second):t.Error("runner did not terminate")}}()
 waitRunning:=time.Now().Add(3*time.Second)
 for !s.IsRunning()&&time.Now().Before(waitRunning){time.Sleep(10*time.Millisecond)}
 if !s.IsRunning(){t.Fatal("local listener did not start")}
 key,err:=snellcfg.IndependentPSK(60,1,uuid,secret);if err!=nil{t.Fatal(err)}
 dial:=func()(net.Conn,error){
  c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault})
  if e!=nil{return nil,e}
  raw,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),time.Second)
  if e!=nil{return nil,e}
  t.Cleanup(func(){_ = raw.Close()})
  _=raw.SetDeadline(time.Now().Add(time.Second))
  return c.DialConn(raw,singM.ParseSocksaddr(target.Addr().String()))
 }
 echo:=func(c net.Conn)error{
  _=c.SetDeadline(time.Now().Add(time.Second))
  if _,e:=c.Write([]byte("ping"));e!=nil{return e}
  var b [4]byte
  if _,e:=io.ReadFull(c,b[:]);e!=nil{return e}
  if string(b[:])!="ping"{return errors.New("payload mismatch")}
  return nil
 }
 c,err:=dial();if err!=nil{t.Fatal(err)}
 if err=echo(c);err!=nil{t.Fatal(err)}
 available.Store(false)
 // No successful refresh can extend the current two-second lease.
 time.Sleep(2300*time.Millisecond)
 closed:=func(e error)bool{return errors.Is(e,io.EOF)||errors.Is(e,io.ErrUnexpectedEOF)||errors.Is(e,net.ErrClosed)||errors.Is(e,syscall.ECONNRESET)||errors.Is(e,syscall.EPIPE)}
 if e:=echo(c);!closed(e){t.Fatalf("existing connection survived lease: %v",e)}
 fresh,e:=dial();if e==nil{e=echo(fresh)}
 if !closed(e){t.Fatalf("new connection allowed after stale lease: %v",e)}
 available.Store(true)
 deadline:=time.Now().Add(3*time.Second)
 for{
  fresh,e=dial()
  if e==nil{e=echo(fresh);_ = fresh.Close()}
  if e==nil{break}
  if time.Now().After(deadline){t.Fatalf("valid refresh failed to restore ACL: %v",e)}
  time.Sleep(50*time.Millisecond)
 }
 if !s.IsRunning(){t.Fatal("listener restarted or stopped during ACL refresh")}
}

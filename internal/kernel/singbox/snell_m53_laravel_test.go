//go:build xboard_snell_preview && linux

package singbox

import (
 "bytes"
 "context"
 "crypto/x509"
 "encoding/json"
 "errors"
 "io"
 "log"
 "net"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

// Real pinned Laravel HTTP, MariaDB and Snell wire data. The TLS reverse
// proxy only provides a local CI trust root; no panel response is fabricated.
func TestSnellPreviewM53LaravelHTTPUAT(t *testing.T){
 path:=os.Getenv("XSE_HTTP_FIXTURE")
 if path==""{t.Skip("requires isolated real Laravel CI fixture")}
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||!filepath.IsAbs(path)||
  filepath.Dir(path)!=os.Getenv("RUNNER_TEMP"){t.Fatal("not an isolated CI fixture")}
 st,e:=os.Lstat(path);if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>4096{t.Fatal("unsafe fixture")}
 data,e:=os.ReadFile(path);if e!=nil{t.Fatal("read fixture")}
 var f struct{
  ScopeToken string `json:"scope_token"`
  AdminToken string `json:"admin_token"`
  Month string `json:"month"`
  ScopeID int64 `json:"scope_id"`
  NodeID int64 `json:"node_id"`
 }
 if json.Unmarshal(data,&f)!=nil||f.ScopeID!=1||f.NodeID!=11||len(f.ScopeToken)!=64||f.AdminToken==""||len(f.Month)!=7{t.Fatal("invalid fixture")}
 upstream,_:=url.Parse("http://127.0.0.1:18080")
 proxy:=httputil.NewSingleHostReverseProxy(upstream)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 proxy.Transport=transport;proxy.ErrorLog=log.New(io.Discard,"",0)
 defer transport.CloseIdleConnections()
 tlsServer:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if !strings.HasPrefix(r.URL.Path,"/api/v2/server/snell/native/")&&!strings.HasPrefix(r.URL.Path,"/api/v2/xse-ci-admin/"){
   w.WriteHeader(404);return
  }
  proxy.ServeHTTP(w,r)
 }))
 defer tlsServer.Close()
 roots:=x509.NewCertPool();roots.AddCert(tlsServer.Certificate())
 client,e:=snellcfg.NewControlClientWithRoots(tlsServer.URL,f.ScopeToken,f.ScopeID,f.NodeID,roots);if e!=nil{t.Fatal(e)}
 client=client.IsolatedBillingPreview()
 ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
 initial,e:=client.Fetch(ctx);if e!=nil{t.Fatal("real snapshot",e)}
 if initial.Port!=24011||initial.Version!=6||initial.Mode!="default"||len(initial.Users)!=2{t.Fatal("unexpected real panel snapshot")}
 users:=map[int64]snellcfg.SnapshotUser{}
 for _,u:=range initial.Users{users[u.ID]=u}
 if users[1].GrantID==""||users[2].GrantID==""{t.Fatal("missing grants")}
 admin:=tlsServer.Client();admin.Timeout=5*time.Second
 admin.CheckRedirect=func(*http.Request,[]*http.Request)error{return errors.New("forbid redirect")}
 adminCall:=func(route string,body []byte,out any)error{
  method:=http.MethodGet;if body!=nil{method=http.MethodPost}
  req,e:=http.NewRequestWithContext(ctx,method,tlsServer.URL+"/api/v2/xse-ci-admin/"+route,bytes.NewReader(body));if e!=nil{return e}
  req.Header.Set("Authorization","Bearer "+f.AdminToken);req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  res,e:=admin.Do(req);if e!=nil{return errors.New("real admin HTTP failed")}
  defer res.Body.Close()
  if res.StatusCode!=200{return errors.New("real admin HTTP rejected")}
  if out==nil{_,e=io.Copy(io.Discard,io.LimitReader(res.Body,1048576));return e}
  return json.NewDecoder(io.LimitReader(res.Body,1048576)).Decode(out)
 }
 monthly:=func(kind,id string)([2]int64,error){
  var r struct{Upload int64 `json:"upload"`;Download int64 `json:"download"`}
  e:=adminCall("snell/native/monthly?kind="+kind+"&id="+id+"&month="+url.QueryEscape(f.Month),nil,&r)
  return [2]int64{r.Upload,r.Download},e
 }
 assertMonthly:=func(a,b,node [2]int64)bool{
  x,e:=monthly("user","1");if e!=nil{t.Error(e);return false}
  y,e:=monthly("user","2");if e!=nil{t.Error(e);return false}
  z,e:=monthly("server","11");if e!=nil{t.Error(e);return false}
  return x==a&&y==b&&z==node
 }
 if !assertMonthly([2]int64{18,26},[2]int64{14,18},[2]int64{16,22}){t.Fatal("HTTP prerequisite totals not present")}
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 udpTarget,e:=net.ListenPacket("udp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer udpTarget.Close()
 go func(){b:=make([]byte,4096);for{n,addr,e:=udpTarget.ReadFrom(b);if e!=nil{return};_,_=udpTarget.WriteTo(append([]byte("reply:"),b[:n]...),addr)}}()
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 done:=make(chan error,1)
 go func(){done<-s.RunM5AccountingLocal(ctx,client,dir,500*time.Millisecond,100*time.Millisecond,true)}()
 defer func(){cancel();select{case e:=<-done:if !errors.Is(e,context.Canceled){t.Errorf("runner exit: %v",e)};case <-time.After(8*time.Second):t.Error("runner did not stop")}}()
 wait:=func(label string,condition func()bool){
  deadline:=time.Now().Add(8*time.Second)
  for !condition(){if time.Now().After(deadline){t.Fatal(label)};time.Sleep(100*time.Millisecond)}
 }
 wait("real node not running",s.IsRunning)
 slot:=func(id int)int{s.mu.RLock();defer s.mu.RUnlock();for _,u:=range s.users{if u.ID==id{return u.SnellAccountingSlot}};return 0}
 aSlot,bSlot:=slot(1),slot(2);if aSlot<=0||bSlot<=0||aSlot==bSlot{t.Fatal("initial counter slots")}
 makeClient:=func(uid int64)*snellv6.Client{
  key,e:=snellcfg.IndependentPSK(initial.NodeID,uid,users[uid].UUID,initial.DerivationKey);if e!=nil{t.Fatal(e)}
  c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
  return c
 }
 rawConn:=func()net.Conn{
  c,e:=net.DialTimeout("tcp4","127.0.0.1:24011",2*time.Second);if e!=nil{t.Fatal(e)}
  t.Cleanup(func(){_ = c.Close()});_ = c.SetDeadline(time.Now().Add(3*time.Second));return c
 }
 dial:=func(uid int64)net.Conn{
  c,e:=makeClient(uid).DialConn(rawConn(),singM.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal(e)};return c
 }
 echo:=func(c net.Conn)error{
  _=c.SetDeadline(time.Now().Add(2*time.Second))
  if _,e:=c.Write([]byte("ping"));e!=nil{return e}
  var b [4]byte;if _,e:=io.ReadFull(c,b[:]);e!=nil{return e};if string(b[:])!="ping"{return errors.New("wrong echo")};return nil
 }
 a,b:=dial(1),dial(2);defer a.Close();defer b.Close()
 if e=echo(a);e!=nil{t.Fatal("A traffic",e)}
 if e=echo(b);e!=nil{t.Fatal("B traffic",e)}
 wait("actual MariaDB initial TCP billing",func()bool{return assertMonthly([2]int64{26,34},[2]int64{22,26},[2]int64{24,30})})
 t.Log("PASS real Snell TCP through TLS control to Laravel/MariaDB")
 if e=adminCall("traffic-reset/reset-user",[]byte("{\"user_id\":1,\"reason\":\"real node fixture reset\"}"),nil);e!=nil{t.Fatal(e)}
 fresh,e:=client.Fetch(ctx);if e!=nil{t.Fatal(e)}
 latest:=map[int64]string{};for _,u:=range fresh.Users{latest[u.ID]=u.GrantID}
 if latest[1]==""||latest[1]==users[1].GrantID||latest[2]!=users[2].GrantID{t.Fatal("real grant transition failed")}
 wait("real node did not replace only A counter slot",func()bool{return slot(1)>0&&slot(1)!=aSlot&&slot(2)==bSlot})
 if e=echo(a);e==nil{t.Fatal("old A transport still accepted after reset")}
 if e=echo(b);e!=nil{t.Fatal("B established connection interrupted",e)}
 a2:=dial(1);defer a2.Close()
 if e=echo(a2);e!=nil{t.Fatal("new A transport",e)}
 packet,e:=makeClient(1).DialPacketConn(rawConn());if e!=nil{t.Fatal(e)};defer packet.Close()
 if n,e:=packet.WriteTo([]byte("abc"),udpTarget.LocalAddr());e!=nil||n!=3{t.Fatal("real UDP write",e)}
 var reply [64]byte;n,_,e:=packet.ReadFrom(reply[:]);if e!=nil||!bytes.Equal(reply[:n],[]byte("reply:abc")){t.Fatal("real UDP reply",e)}
 wait("actual MariaDB after reset TCP/UDP totals",func()bool{return assertMonthly([2]int64{40,60},[2]int64{30,34},[2]int64{35,47})})
 time.Sleep(350*time.Millisecond)
 if !assertMonthly([2]int64{40,60},[2]int64{30,34},[2]int64{35,47})||!s.IsRunning(){t.Fatal("duplicate billing or node stopped")}
 t.Log("PASS real reset replaces A only, B stays connected, TCP/UDP new epoch charges once")
}

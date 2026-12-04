//go:build xboard_snell_preview && linux

package singbox

import (
 "bytes"
 "context"
 "crypto/x509"
 "crypto/tls"
 "strings"
 shadowtls "github.com/sagernet/sing-shadowtls"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "path/filepath"
 "reflect"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 "github.com/cedar2025/xboard-node/internal/kernel"
 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 "github.com/sagernet/sing-vmess/vless"
 "github.com/sagernet/sing/common/logger"
 singM "github.com/sagernet/sing/common/metadata"
)

// Actual VLESS and Snell TCP listeners on loopback, native tracker
// reports and original panel endpoint. No public service or fabricated
// traffic deltas. The fixture drives the original VLESS report/refresh
// manually; it is not the full production Node service scheduler.
func TestSnellPreviewM53LaravelMixedWireUAT(t *testing.T){
 if os.Getenv("XSE_COMPAT_HTTP_CI")!="1"{t.Skip("requires isolated mixed protocol fixture")}
 path:=os.Getenv("XSE_HTTP_FIXTURE")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||!filepath.IsAbs(path)||filepath.Dir(path)!=os.Getenv("RUNNER_TEMP"){t.Fatal("not isolated mixed fixture")}
 st,e:=os.Lstat(path);if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>4096{t.Fatal("unsafe fixture")}
 raw,e:=os.ReadFile(path);if e!=nil{t.Fatal("fixture read")}
 var f struct{ScopeToken string `json:"scope_token"`;NativeToken string `json:"native_token"`;AdminToken string `json:"admin_token"`}
 if json.Unmarshal(raw,&f)!=nil||len(f.ScopeToken)!=64||len(f.NativeToken)!=64||f.AdminToken==""{t.Fatal("invalid mixed fixture")}
 origin,_:=url.Parse("http://127.0.0.1:18086")
 proxy:=httputil.NewSingleHostReverseProxy(origin)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 proxy.Transport=transport;defer transport.CloseIdleConnections()
 tlsServer:=httptest.NewTLSServer(proxy);defer tlsServer.Close()
 roots:=x509.NewCertPool();roots.AddCert(tlsServer.Certificate())
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 httpClient:=tlsServer.Client();httpClient.Timeout=5*time.Second
 httpClient.CheckRedirect=func(*http.Request,[]*http.Request)error{return errors.New("forbid redirect")}
 nativeCall:=func(route string,body any,out any){
  t.Helper();method:=http.MethodGet;var data []byte
  if body!=nil{method=http.MethodPost;data,e=json.Marshal(body);if e!=nil{t.Fatal(e)}}
  q:=url.Values{"node_id":{"20"},"token":{f.NativeToken}}
  req,err:=http.NewRequestWithContext(ctx,method,tlsServer.URL+"/api/v2/server/"+route+"?"+q.Encode(),bytes.NewReader(data));if err!=nil{t.Fatal("native request")}
  req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  res,err:=httpClient.Do(req);if err!=nil{t.Fatal("native HTTP",route)};defer res.Body.Close()
  if res.StatusCode!=200{t.Fatalf("native %s status %d",route,res.StatusCode)}
  if err=json.NewDecoder(io.LimitReader(res.Body,1048576)).Decode(out);err!=nil{t.Fatal("native response",route)}
 }
 fetchNative:=func()[]model.UserSpec{
  var reply struct{Users []struct{ID int `json:"id"`;UUID string `json:"uuid"`;DeviceLimit int `json:"device_limit"`} `json:"users"`}
  nativeCall("user",nil,&reply);out:=[]model.UserSpec{}
  for _,u:=range reply.Users{out=append(out,model.UserSpec{ID:u.ID,UUID:u.UUID,DeviceLimit:u.DeviceLimit})}
  return out
 }
 client,e:=snellcfg.NewControlClientWithRoots(tlsServer.URL,f.ScopeToken,8,19,roots);if e!=nil{t.Fatal(e)}
 client=client.NativeCompatibleDevicesPreview()
 snapshot,e:=client.Fetch(ctx)
 if e!=nil||len(snapshot.Users)!=1||snapshot.Users[0].ID!=11||snapshot.Users[0].DeviceLimit!=2||snapshot.Users[0].QuotaRawLimit!=0{t.Fatal("mixed snapshot",e)}
 nativeUsers:=fetchNative()
 if len(nativeUsers)!=1||nativeUsers[0].ID!=11||nativeUsers[0].UUID!=snapshot.Users[0].UUID||nativeUsers[0].DeviceLimit!=2{t.Fatal("native user policy mismatch")}
 cfg:=func()config.KernelConfig{return config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"}}
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 v:=New(cfg())
 v.SetDeviceLimitFunc(func(uuid string)(int,bool){return 2,uuid==nativeUsers[0].UUID})
 // Only the isolated CI echo endpoint is exempt from the native private
 // address block. Keep the default production routing protections intact.
 if e=v.Start(&model.NodeSpec{Protocol:"vless",ListenIP:"127.0.0.1",ServerPort:24020,Network:"tcp",CustomRoutes:[]map[string]any{{"ip_cidr":[]string{"127.0.0.1/32"},"port":[]int{target.Addr().(*net.TCPAddr).Port},"outbound":"direct"}}},nativeUsers,kernel.TLSCert{});e!=nil{t.Fatal("original VLESS start",e)}
 defer v.Stop()
 s:=New(cfg());dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 done:=make(chan error,1)
 useShadow:=os.Getenv("XSE_R5_SHADOWTLS_CI")=="1"
 var wrapper *shadowtls.Client
 if useShadow{
  decoy:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(204)}))
  decoy.TLS=&tls.Config{MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13}
  decoy.StartTLS();defer decoy.Close()
  cert:=decoy.Certificate();if len(cert.DNSNames)==0{t.Fatal("no fixture DNS SAN")}
  trust:=x509.NewCertPool();trust.AddCert(cert)
  outer:=strings.Repeat("bc",32)
  tlsConfig:=&tls.Config{RootCAs:trust,ServerName:cert.DNSNames[0],MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13}
  wrapper,e=shadowtls.NewClient(shadowtls.ClientConfig{Version:3,Password:outer,StrictMode:true,
    TLSHandshake:shadowtls.DefaultTLSHandshakeFunc(outer,tlsConfig),Logger:logger.NOP()})
  if e!=nil{t.Fatal(e)}
  cfg:=snellcfg.ShadowTLSConfig{Password:outer,HandshakePort:decoy.Listener.Addr().(*net.TCPAddr).Port,TargetPort:target.Addr().(*net.TCPAddr).Port}
  go func(){done<-s.RunR5AccountingShadowTLS(ctx,client,dir,2*time.Second,100*time.Millisecond,cfg)}()
 }else{
  go func(){done<-s.RunM5AccountingLocal(ctx,client,dir,2*time.Second,100*time.Millisecond,false)}()
 }
 defer func(){cancel();select{case e:=<-done:if e==nil||e.Error()!=context.Canceled.Error(){t.Errorf("Snell shutdown: %v",e)};case <-time.After(8*time.Second):t.Error("Snell shutdown timeout")}}()
 wait:=func(label string,f func()bool){t.Helper();until:=time.Now().Add(12*time.Second);for !f(){if time.Now().After(until){t.Fatal(label)};time.Sleep(100*time.Millisecond)}}
 wait("Snell not running",s.IsRunning)
 destination:=singM.ParseSocksaddr(target.Addr().String())
 open:=func(ip,addr string)net.Conn{
  t.Helper();d:=net.Dialer{Timeout:2*time.Second,LocalAddr:&net.TCPAddr{IP:net.ParseIP(ip)}}
  c,e:=d.DialContext(ctx,"tcp4",addr);if e!=nil{t.Fatal(e)}
  _=c.SetDeadline(time.Now().Add(3*time.Second));t.Cleanup(func(){_ = c.Close()});return c
 }
 vc,e:=vless.NewClient(nativeUsers[0].UUID,"",logger.NOP());if e!=nil{t.Fatal(e)}
 a,e:=vc.DialConn(open("127.0.0.2","127.0.0.1:24020"),destination);if e!=nil{t.Fatal(e)};defer a.Close()
 psk,e:=snellcfg.IndependentPSK(19,11,snapshot.Users[0].UUID,snapshot.DerivationKey);if e!=nil{t.Fatal(e)}
 sc,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
 dialSnell:=func(ip string)(net.Conn,error){
  raw:=open(ip,"127.0.0.1:24019")
  if wrapper!=nil{
   c,e:=wrapper.DialContextConn(ctx,raw);if e!=nil{raw.Close();return nil,e};raw=c
  }
  return sc.DialConn(raw,destination)
 }
 echo:=func(c net.Conn,payload string)error{
  _=c.SetDeadline(time.Now().Add(2*time.Second));if _,e:=c.Write([]byte(payload));e!=nil{return e}
  b:=make([]byte,len(payload));if _,e:=io.ReadFull(c,b);e!=nil{return e}
  if string(b)!=payload{return errors.New("echo mismatch")};return nil
 }
 if e=echo(a,"ping");e!=nil{t.Fatal("native real VLESS",e)}
 reportNative:=func(prior,want [2]int64){
  t.Helper();var totals map[int][2]int64;var alive map[int]map[string]bool
  wait("native VLESS tracker counters",func()bool{
   var err error;totals,alive,_,err=v.GetUserTraffic(ctx);return err==nil&&totals[11]==want&&alive[11]["127.0.0.2"]
  })
  ips:=[]string{};for ip:=range alive[11]{ips=append(ips,ip)}
  delta:=[2]int64{totals[11][0]-prior[0],totals[11][1]-prior[1]}
  var reply map[string]any
  nativeCall("report",map[string]any{"traffic":map[int][2]int64{11:delta},"alive":map[int][]string{11:ips}},&reply)
 }
 reportNative([2]int64{},[2]int64{4,4})
 b,e:=dialSnell("127.0.0.1");if e!=nil{t.Fatal(e)};defer b.Close()
 if e=echo(b,"ping");e!=nil{t.Fatal("real Snell",e)}
 slot:=func()int{s.mu.RLock();defer s.mu.RUnlock();for _,u:=range s.users{if u.ID==11{return u.SnellAccountingSlot}};return 0}
 wait("real Snell device sync did not receive native peer IP",func()bool{
  id:=slot();ct:=s.connTrackerSafe();if id==0||ct==nil{return false}
  ct.globalMu.RLock();defer ct.globalMu.RUnlock()
  return reflect.DeepEqual(ct.globalDevices[id],map[string]bool{"127.0.0.1":true,"127.0.0.2":true})
 })
 var counts struct{Alive map[string]int `json:"alive"`}
 nativeCall("alivelist",nil,&counts)
 if counts.Alive["11"]!=2{t.Fatal("native device count does not include actual Snell connection")}
 same,e:=dialSnell("127.0.0.2");if e!=nil{t.Fatal(e)};defer same.Close()
 if e=echo(same,"ping");e!=nil{t.Fatal("same native IP should not consume a third device",e)}
 denied,e:=dialSnell("127.0.0.3")
 if e==nil{defer denied.Close();if e=echo(denied,"ping");e==nil{t.Fatal("third distinct IP bypassed device policy")}}
 t.Log("PASS real VLESS and Snell share native device state; known IP admitted, third IP denied")
 monthly:=func()([2]int64,error){
  req,e:=http.NewRequestWithContext(ctx,http.MethodGet,tlsServer.URL+"/api/v2/xse-ci-admin/snell/native/monthly?kind=user&id=11&month="+time.Now().Format("2006-01"),nil)
  if e!=nil{return [2]int64{},e}
  req.Header.Set("Authorization","Bearer "+f.AdminToken);req.Header.Set("Accept","application/json")
  r,e:=httpClient.Do(req);if e!=nil{return [2]int64{},e};defer r.Body.Close()
  if r.StatusCode!=200{return [2]int64{},errors.New("monthly request rejected")}
  var out struct{Upload int64 `json:"upload"`;Download int64 `json:"download"`}
  e=json.NewDecoder(io.LimitReader(r.Body,1048576)).Decode(&out)
  return [2]int64{out.Upload,out.Download},e
 }
 wait("native and Snell initial shared billing",func()bool{x,e:=monthly();return e==nil&&x==[2]int64{24,24}})
 // Native VLESS consumes the remaining quota through its unchanged
 // original report endpoint. Snell must revoke from shared native state.
 if e=echo(a,"0123456789abc");e!=nil{t.Fatal(e)}
 reportNative([2]int64{4,4},[2]int64{17,17})
 wait("shared native quota not exhausted",func()bool{x,e:=monthly();return e==nil&&x==[2]int64{50,50}})
 wait("native debit did not revoke Snell",func()bool{return slot()==0})
 if e=echo(b,"ping");e==nil{t.Fatal("revoked Snell transport remained usable")}
 if users:=fetchNative();len(users)!=0{t.Fatal("native authorization still includes exhausted user")}
 t.Log("PASS actual mixed wire payloads share one weighted balance; native debit revokes Snell")
 if useShadow{t.Log("PASS ShadowTLS v3 real tracked payloads, native shared device identity, durable MariaDB billing and native quota revocation")}
}

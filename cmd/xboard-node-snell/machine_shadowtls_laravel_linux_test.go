//go:build linux && xboard_snell_preview

package main

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "strings"
 "testing"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 shadowtls "github.com/sagernet/sing-shadowtls"
 "github.com/sagernet/sing-snell/snellv6"
 "github.com/sagernet/sing/common/logger"
 M "github.com/sagernet/sing/common/metadata"
)

func TestR5RealLaravelMachineTransport(t *testing.T){
 if os.Getenv("XSE_R5_MACHINE_CI")!="1"{t.Skip("isolated R5 Machine test")}
 path:=os.Getenv("XSE_HTTP_FIXTURE");binary:=os.Getenv("XSE_M6_TEST_BINARY")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||
  os.Getenv("DB_HOST")!="127.0.0.1"||os.Getenv("DB_DATABASE")!="xse_http_ci"||os.Getenv("APP_ENV")!="testing"||
  !filepath.IsAbs(path)||filepath.Dir(path)!=os.Getenv("RUNNER_TEMP")||!filepath.IsAbs(binary){t.Fatal("not isolated R5 fixture")}
 raw,e:=readPrivate(path,4096);if e!=nil{t.Fatal("fixture unavailable")}
 var f struct{AdminToken string `json:"admin_token"`;OrdinaryToken string `json:"ordinary_token"`;SubscriptionToken string `json:"subscription_token"`;OrdinarySubscriptionToken string `json:"ordinary_subscription_token"`}
 if json.Unmarshal(raw,&f)!=nil||f.AdminToken==""||f.OrdinaryToken==""{t.Fatal("fixture identity")}
 origin,_:=url.Parse("http://127.0.0.1:18088")
 proxy:=httputil.NewSingleHostReverseProxy(origin)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil;proxy.Transport=transport;defer transport.CloseIdleConnections()
 server:=httptest.NewTLSServer(proxy);defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 ctx,cancel:=context.WithTimeout(context.Background(),180*time.Second);defer cancel()
 httpClient:=server.Client();httpClient.Timeout=5*time.Second
 call:=func(route,token string,body any,expected int)map[string]any{
  t.Helper();method:="GET";var raw []byte
  if body!=nil{method="POST";raw,_=json.Marshal(body)}
  req,e:=http.NewRequestWithContext(ctx,method,server.URL+"/api/v2"+route,bytes.NewReader(raw));if e!=nil{t.Fatal(e)}
  req.Header.Set("Authorization","Bearer "+token);req.Header.Set("Content-Type","application/json");req.Header.Set("Accept","application/json")
  r,e:=httpClient.Do(req);if e!=nil{t.Fatal("request failed",route,e)};defer r.Body.Close()
  if r.StatusCode!=expected{t.Fatalf("%s status %d wanted %d",route,r.StatusCode,expected)}
  var out map[string]any;if json.NewDecoder(io.LimitReader(r.Body,1048576)).Decode(&out)!=nil{t.Fatal("invalid response",route)};return out
 }
 admin:="/xse-ci-admin";prod:=admin+"/snell/product";node:="/server/snell/native"
 aCall:=func(route string,body any,expected int)map[string]any{return call(prod+route,f.AdminToken,body,expected)}
 machine:=call(admin+"/server/machine/save",f.AdminToken,map[string]any{"name":"R5 isolated mixed transport Machine"},200)["data"].(map[string]any)["id"]
 scope:=aCall("/scope/create",map[string]any{"name":"R5 isolated mixed transport scope","kind":"machine","native_machine_id":machine},200)
 sid:=int64(scope["scope_id"].(float64));mid:=int64(machine.(float64));token:=scope["token"].(string)
 decoy:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(204)}))
 decoy.TLS=&tls.Config{MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13};decoy.StartTLS();defer decoy.Close()
 cert:=decoy.Certificate();if len(cert.DNSNames)==0{t.Fatal("fixture certificate SAN required")}
 trust:=x509.NewCertPool();trust.AddCert(cert)
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 lab:=snell.ShadowTLSLab{HandshakePort:decoy.Listener.Addr().(*net.TCPAddr).Port,TargetPort:target.Addr().(*net.TCPAddr).Port}
 reserved:=[]net.Listener{};defer func(){for _,l:=range reserved{l.Close()}}()
 draft:=func(name string,port int,expected int)map[string]any{
  return aCall("/create",map[string]any{"scope_id":sid,"name":name,"host":"127.0.0.1","port":port,"version":6,"mode":"default","group_ids":[]int{16},"rate":"1.00"},expected)
 }
 newNode:=func(name string)(int64,int){
  l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};reserved=append(reserved,l)
  port:=l.Addr().(*net.TCPAddr).Port;r:=draft(name,port,200);return int64(r["node_id"].(float64)),port
 }
 a,ap:=newNode("R5 plain");b,bp:=newNode("R5 wrapped")
 payload:=func(id int64,rev int,enabled bool)map[string]any{
  v:=map[string]any{"scope_id":sid,"node_id":id,"revision":rev,"shadowtls_enabled":enabled}
  if enabled{v["sni"]=cert.DNSNames[0];v["handshake_port"]=lab.HandshakePort;v["target_port"]=lab.TargetPort}
  return v
 }
 call(prod+"/transport/draft",f.OrdinaryToken,payload(b,1,true),403)
 bad:=payload(b,1,true);bad["handshake_port"]=ap;aCall("/transport/draft",bad,409)
 bad=payload(b,1,true);bad["password"]="not-accepted";aCall("/transport/draft",bad,422)
 d:=aCall("/transport/draft",payload(b,1,true),200)
 if d["revision"]!=float64(2)||d["shadowtls"].(map[string]any)["generation"]!=float64(1){t.Fatal("draft transport revision")}
 if bytes.Contains(mustJSON(d),[]byte("password")){t.Fatal("secret in administrator response")}
 aCall("/transport/draft",payload(b,1,true),409)
 draft("forbidden fixture port",lab.HandshakePort,409);draft("forbidden echo port",lab.TargetPort,409)
 activate:=func(id int64,rev int){aCall("/state",map[string]any{"scope_id":sid,"node_id":id,"revision":rev,"action":"enable"},200)}
 activate(a,1);activate(b,2)
 aCall("/transport/draft",payload(a,2,true),409)
 legacy,e:=snell.NewMachineControlClientWithRoots(server.URL,token,sid,roots);if e!=nil{t.Fatal(e)}
 ids,e:=legacy.MachineInventory(ctx,mid);if e!=nil||len(ids)!=1||ids[0]!=a{t.Fatal("old inventory exposes wrapped node")}
 client,e:=legacy.WithShadowTLSLab(lab);if e!=nil{t.Fatal(e)}
 ids,e=client.MachineInventory(ctx,mid);if e!=nil||len(ids)!=2{t.Fatal("capable inventory",e)}
 call(node+"/snapshot",token,map[string]any{"node_id":b,"nonce":"0123456789abcdef0123456789abcdef","billing":true},409)
 badLab:=snell.ShadowTLSLab{HandshakePort:lab.HandshakePort,TargetPort:ap}
 wrong,e:=legacy.WithShadowTLSLab(badLab);if e!=nil{t.Fatal(e)}
 ids,e=wrong.MachineInventory(ctx,mid);if e!=nil||len(ids)!=0{t.Fatal("mismatched local fixture policy",ids,e)}
 get:=func(id int64)snell.Snapshot{
  c,e:=snell.NewControlClientWithRoots(server.URL,token,sid,id,roots);if e!=nil{t.Fatal(e)}
  c,e=c.IsolatedBillingPreview().WithShadowTLSLab(lab);if e!=nil{t.Fatal(e)}
  s,e:=c.Fetch(ctx);if e!=nil||len(s.Users)!=1||s.Users[0].ID!=14{t.Fatal("managed snapshot",e)}
  return s
 }
 oldA,oldB:=get(a),get(b);if oldA.ShadowTLS!=nil||oldB.ShadowTLS==nil{t.Fatal("wrong transport selection")}
 // Only the explicitly isolated subscription CI enables this contract.
 // Requests use native user tokens, not administrator or scope credentials.
 subEnabled:=os.Getenv("XSE_R5_SUBSCRIPTION_CI")=="1"
 sub:=func(token,flag string,optIn bool)string{
  t.Helper();if token==""{t.Fatal("missing subscription fixture")}
  args:=url.Values{"flag":{flag},"snell":{"1"},"snell_preview":{"1"}}
  if optIn{args.Set("snell_shadowtls_preview","1")}
  req,e:=http.NewRequestWithContext(ctx,"GET",server.URL+"/s/"+url.PathEscape(token)+"?"+args.Encode(),nil);if e!=nil{t.Fatal("subscription request")}
  r,e:=httpClient.Do(req);if e!=nil{t.Fatal("subscription transport failed")};defer r.Body.Close()
  if r.StatusCode!=200||!strings.Contains(r.Header.Get("Cache-Control"),"no-store"){t.Fatal("subscription status/cache policy",r.StatusCode)}
  body,e:=io.ReadAll(io.LimitReader(r.Body,1048577));if e!=nil||len(body)>1048576{t.Fatal("subscription response bounds")};return string(body)
 }
 publication:=func(rev,seq int,action string,expected int)map[string]any{
  return aCall("/transport/publication",map[string]any{"scope_id":sid,"node_id":b,"revision":rev,"expected_sequence":seq,"action":action},expected)
 }
 if subEnabled{
  if !oldB.ShadowTLSSubscriptionReady||oldA.ShadowTLSSubscriptionReady{t.Fatal("wrong readiness contract")}
  publication(3,0,"publish",409)
  if strings.Contains(sub(f.SubscriptionToken,"meta",true),oldB.ShadowTLS.Password){t.Fatal("unapplied credential exposed")}
 }
 cfgPath,c:=localSettings(t);c.PanelURL=server.URL;c.ScopeID=sid;c.NodeID=0;c.NativeMachineID=mid
 c.RefreshSeconds=15;c.SampleMilliseconds=5000;c.ShadowLab=&lab
 c.CAFile=filepath.Join(filepath.Dir(cfgPath),"r5-ca.pem")
 privateFile(t,c.TokenFile,[]byte(token));privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:server.Certificate().Raw}))
 writeSettings(t,cfgPath,c)
 for _,l:=range reserved{l.Close()}
 cmd:=exec.CommandContext(ctx,binary,"machine-run","--config",cfgPath);var output synchronizedBuffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false;defer func(){if !stopped{cmd.Process.Kill();<-done}}()
 wait:=func(label string,f func()bool,seconds int){
  t.Helper();until:=time.Now().Add(time.Duration(seconds)*time.Second)
  for !f(){if time.Now().After(until){t.Fatal(label,output.String())};select{case <-ctx.Done():t.Fatal("fixture deadline");case <-time.After(200*time.Millisecond):}}
 }
 portOpen:=func(p int)bool{c,e:=net.DialTimeout("tcp4",fmt.Sprintf("127.0.0.1:%d",p),150*time.Millisecond);if c!=nil{c.Close()};return e==nil}
 wait("mixed listeners not running",func()bool{return portOpen(ap)&&portOpen(bp)},30)
 echo:=func(s snell.Snapshot,port int,wrap bool)error{
  key,e:=snell.IndependentPSK(s.NodeID,s.Users[0].ID,s.Users[0].UUID,s.DerivationKey);if e!=nil{return e}
  raw,e:=net.DialTimeout("tcp4",fmt.Sprintf("127.0.0.1:%d",port),2*time.Second);if e!=nil{return e}
  defer raw.Close();raw.SetDeadline(time.Now().Add(4*time.Second));var conn net.Conn=raw
  if wrap{
   password:=s.ShadowTLS.Password
   cl,e:=shadowtls.NewClient(shadowtls.ClientConfig{Version:3,Password:password,StrictMode:true,
    TLSHandshake:shadowtls.DefaultTLSHandshakeFunc(password,&tls.Config{RootCAs:trust,ServerName:cert.DNSNames[0],MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13}),Logger:logger.NOP()})
   if e!=nil{return e};conn,e=cl.DialContextConn(ctx,raw);if e!=nil{return e}
  }
  cl,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{return e}
  stream,e:=cl.DialConn(conn,M.ParseSocksaddr(target.Addr().String()));if e!=nil{return e};defer stream.Close()
  if _,e=stream.Write([]byte("ping"));e!=nil{return e}
  var out [4]byte;if _,e=io.ReadFull(stream,out[:]);e!=nil{return e};if string(out[:])!="ping"{return fmt.Errorf("echo mismatch")};return nil
 }
 if e=echo(oldA,ap,false);e!=nil{t.Fatal("plain child",e)}
 if e=echo(oldB,bp,true);e!=nil{t.Fatal("wrapped child",e)}
 if echo(oldB,bp,false)==nil{t.Fatal("raw bypass accepted")}
 billing:=func(aa,bb int64)bool{
  r,e:=client.BillingMonth(ctx,[]int64{a,b},"");return e==nil&&len(r.Nodes)==2&&r.Nodes[0].Upload==aa&&r.Nodes[0].Download==aa&&r.Nodes[1].Upload==bb&&r.Nodes[1].Download==bb
 }
 wait("mixed raw billing",func()bool{return billing(4,4)},15)
 wait("wrapped status not reported",func()bool{
  rows:=aCall("/index?limit=100",nil,200)["nodes"].([]any)
  for _,v:=range rows{r:=v.(map[string]any);if r["node_id"]==float64(b){
   rt,ok:=r["runtime"].(map[string]any);if !ok{return false};m,ok:=rt["metrics"].(map[string]any);if !ok{return false}
   obs,ok:=m["applied_transport"].(map[string]any);if !ok||obs["mode"]!="shadowtls-v3"||obs["generation"]!=float64(1){return false}
   o,ok:=obs["outer"].(map[string]any);if !ok{return false}
   completed,ok:=o["handshake_completed_total"].(float64);if !ok||completed<1{return false}
   accepted,ok:=o["accepted_total"].(float64);if !ok||accepted<completed{return false}
   return true
  }};return false
 },20)
 t.Log("PASS real Machine plain and wrapped children, local port policy, encrypted configuration and generation-scoped runtime status")
 if subEnabled{
  psk,e:=snell.IndependentPSK(b,14,oldB.Users[0].UUID,oldB.DerivationKey);if e!=nil{t.Fatal(e)}
  wait("actual applied subscription readiness not available",func()bool{
   rows:=aCall("/index?limit=100",nil,200)["nodes"].([]any)
   for _,v:=range rows{r:=v.(map[string]any);if r["node_id"]==float64(b){p,ok:=r["shadowtls_publication"].(map[string]any);return ok&&p["ready"]==true}};return false
  },20)
  publication(3,0,"publish",200)
  body:=sub(f.SubscriptionToken,"meta",true)
  if !strings.Contains(body,psk)||!strings.Contains(body,oldB.ShadowTLS.Password)||
   strings.Contains(body,oldB.DerivationKey)||strings.Contains(body,oldB.Users[0].UUID)||strings.Contains(body,token){t.Fatal("wrong subscription credential boundary")}
  for _,response:=range []string{sub(f.OrdinarySubscriptionToken,"meta",true),sub(f.SubscriptionToken,"meta",false),sub(f.SubscriptionToken,"surge",true)}{
   if strings.Contains(response,psk)||strings.Contains(response,oldB.ShadowTLS.Password){t.Fatal("credential exposed to excluded subscription")}
  }
  publication(3,0,"unpublish",409)
  publication(3,1,"unpublish",200)
  if strings.Contains(sub(f.SubscriptionToken,"meta",true),psk){t.Fatal("unpublish ineffective")}
  publication(3,2,"publish",200)
  t.Log("PASS real native subscription authenticated user, exact grant readiness, default-off/unsupported client exclusion, no-store and explicit publication CAS")
 }
 // Scope-wide real drain, no manufactured ACK. Switch A after it has
 // charged payload. Require fresh grant and preserved prior raw counts.
 switchMode:=func(id int64,rev int,enabled bool)map[string]any{
  v:=payload(id,rev,enabled);delete(v,"node_id");delete(v,"revision")
  v["source_node_id"]=id;v["source_revision"]=rev;v["action"]="transport"
  op:=aCall("/maintenance/begin",v,200);finish:=map[string]any{"scope_id":sid,"id":op["id"]}
  aCall("/maintenance/finish",finish,409)
  wait("listeners not drained",func()bool{return !portOpen(ap)&&!portOpen(bp)},30)
  wait("real maintenance proof missing",func()bool{
   state:=aCall("/maintenance/status?scope_id="+fmt.Sprint(sid),nil,200)
   p,ok:=state["maintenance"].(map[string]any);return ok&&p["state"]=="ready"&&p["proof_fresh"]==true
  },35)
  r:=aCall("/maintenance/finish",finish,200)
  wait("listeners not resumed",func()bool{return portOpen(ap)&&portOpen(bp)},30)
  return r
 }
 switched:=switchMode(a,2,true);if switched["policy_generation"]!=float64(1)||switched["revision"]!=float64(3)||!billing(4,4){t.Fatal("transport transition altered ledger")}
 if subEnabled&&strings.Contains(sub(f.SubscriptionToken,"meta",true),oldB.ShadowTLS.Password){t.Fatal("maintenance scope generation did not invalidate prior publication")}
 nowA,nowB:=get(a),get(b)
 if nowA.ShadowTLS==nil||nowA.Users[0].GrantID==oldA.Users[0].GrantID||nowB.Users[0].GrantID!=oldB.Users[0].GrantID{t.Fatal("wrong grant fence")}
 if echo(nowA,ap,false)==nil{t.Fatal("raw access after switch")}
 if e=echo(nowA,ap,true);e!=nil{t.Fatal("switched wrapped payload",e)}
 wait("post-switch billing",func()bool{return billing(8,4)},15)
 switched=switchMode(b,3,false);if switched["policy_generation"]!=float64(1)||switched["revision"]!=float64(4)||!billing(8,4){t.Fatal("disable altered ledger")}
 nowB=get(b);if nowB.ShadowTLS!=nil||nowB.Users[0].GrantID==oldB.Users[0].GrantID{t.Fatal("plain transition did not fence")}
 if e=echo(nowB,bp,false);e!=nil{t.Fatal("switched plain payload",e)}
 wait("post-disable billing",func()bool{return billing(8,8)},15)
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{case e=<-done:stopped=true;if e!=nil{t.Fatal("supervisor stop",e,output.String())};case <-ctx.Done():t.Fatal("stop deadline")}
 if _,e=os.Stat(filepath.Join(c.StateDir,machineMarker));!os.IsNotExist(e){t.Fatal("unclean Machine stop")}
 t.Log("PASS actual Machine drain ACK, enable and disable ShadowTLS on used nodes, grant fencing and unchanged historical billing")
}
func mustJSON(v any)[]byte{b,_:=json.Marshal(v);return b}

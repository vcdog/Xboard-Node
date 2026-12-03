//go:build linux && xboard_snell_preview

package main

import (
 "bytes"
 "context"
 "encoding/json"
 "encoding/pem"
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
 "sync"
 "syscall"
 "testing"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellctl"
 "github.com/sagernet/sing-snell/snellv6"
 M "github.com/sagernet/sing/common/metadata"
)

// This runs against actual pinned Laravel and MariaDB only in a disposable
// GitHub Actions fixture. All network listeners are local.
func TestM6RealLaravelManagedNode(t *testing.T){
 if os.Getenv("XSE_PRODUCT_HTTP_CI")!="1"{t.Skip("isolated product fixture only")}
 fpath:=os.Getenv("XSE_HTTP_FIXTURE")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||
    os.Getenv("DB_HOST")!="127.0.0.1"||os.Getenv("DB_DATABASE")!="xse_http_ci"||
    os.Getenv("DB_USERNAME")!="xse_ci"||os.Getenv("APP_ENV")!="testing"||
    !filepath.IsAbs(fpath)||filepath.Dir(fpath)!=os.Getenv("RUNNER_TEMP"){t.Fatal("not isolated Laravel fixture")}
 raw,e:=readPrivate(fpath,4096);if e!=nil{t.Fatal("invalid fixture")}
 var f struct{AdminToken string `json:"admin_token"`;OrdinaryToken string `json:"ordinary_token"`}
 if json.Unmarshal(raw,&f)!=nil||f.AdminToken==""||f.OrdinaryToken==""{t.Fatal("missing fixture credentials")}
 binary:=os.Getenv("XSE_M6_TEST_BINARY");if !filepath.IsAbs(binary){t.Fatal("built executable missing")}
 cli:=os.Getenv("XSE_M6_CLI_BINARY");if !filepath.IsAbs(cli){t.Fatal("compiled CLI missing")}
 origin,_:=url.Parse("http://127.0.0.1:18088")
 proxy:=httputil.NewSingleHostReverseProxy(origin)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 proxy.Transport=transport;defer transport.CloseIdleConnections()
 var reportMu sync.Mutex
 var reports [][]byte
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/api/v2/server/snell/native/settle"{
   b,e:=io.ReadAll(io.LimitReader(r.Body,524289))
   if e!=nil||len(b)>524288{w.WriteHeader(400);return}
   r.Body.Close();r.Body=io.NopCloser(bytes.NewReader(b))
   reportMu.Lock();reports=append(reports,b);reportMu.Unlock()
  }
  proxy.ServeHTTP(w,r)
 }));defer server.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
 httpClient:=server.Client();httpClient.Timeout=5*time.Second
 httpClient.CheckRedirect=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
 call:=func(route,token string,body any,expected int)map[string]any{
  t.Helper()
  method:=http.MethodGet;var data []byte
  if body!=nil{method=http.MethodPost;data,e=json.Marshal(body);if e!=nil{t.Fatal("encode request")}}
  req,err:=http.NewRequestWithContext(ctx,method,server.URL+"/api/v2"+route,bytes.NewReader(data))
  if err!=nil{t.Fatal("invalid fixture request")}
  req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  if token!=""{req.Header.Set("Authorization","Bearer "+token)}
  resp,err:=httpClient.Do(req);if err!=nil{t.Fatal("actual Laravel request",route,err)}
  defer resp.Body.Close()
  if resp.StatusCode!=expected{t.Fatalf("%s status %d expected %d",route,resp.StatusCode,expected)}
  var out map[string]any
  if err=json.NewDecoder(io.LimitReader(resp.Body,1048577)).Decode(&out);err!=nil{t.Fatal("invalid Laravel reply",route)}
  return out
 }
 admin:="/xse-ci-admin"
 product:=admin+"/snell/product"
 call(product+"/index",f.OrdinaryToken,nil,403)
 scope:=call(admin+"/snell/native/scope/create",f.AdminToken,map[string]any{"name":"m6 process fixture","kind":"node"},200)
 sid,ok:=scope["scope_id"].(float64);if !ok||sid<1{t.Fatal("scope not created")}
 token,ok:=scope["token"].(string);if !ok||len(token)!=64{t.Fatal("scope token unavailable")}
 l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
 port:=l.Addr().(*net.TCPAddr).Port;l.Close()
 req:=map[string]any{"scope_id":sid,"name":"m6 product fixture","host":"127.0.0.1","port":port,"version":5,"mode":"unshaped","group_ids":[]int{17},"rate":"2.00"}
 call(product+"/create",f.AdminToken,req,422)
 req["version"]=6;req["mode"]="default";req["rate"]="1.001"
 call(product+"/create",f.AdminToken,req,422)
 req["rate"]="2.00"
 draft:=call(product+"/create",f.AdminToken,req,200)
 nid,ok:=draft["node_id"].(float64);if !ok||draft["revision"]!=float64(1)||draft["state"]!="draft"{t.Fatal("draft unavailable")}
 // The generic M5 preview endpoint must not bypass product lifecycle.
 call(admin+"/snell/native/enable",f.AdminToken,map[string]any{"scope_id":sid,"enabled":true},409)
 call("/server/snell/native/inventory",token,map[string]any{},403)
 edit:=map[string]any{"scope_id":sid,"node_id":nid,"revision":1,"name":"m6 product fixture edited","group_ids":[]int{16},"version":6,"mode":"default","rate":"2.00"}
 if call(product+"/edit",f.AdminToken,edit,200)["revision"]!=float64(2){t.Fatal("draft revision not advanced")}
 call(product+"/edit",f.AdminToken,edit,409)
 state:=func(action string,rev int,expected int)map[string]any{
  return call(product+"/state",f.AdminToken,map[string]any{"scope_id":sid,"node_id":nid,"revision":rev,"action":action},expected)
 }
 if state("enable",2,200)["state"]!="enabled"{t.Fatal("activation failed")}
 edit["revision"]=3;call(product+"/edit",f.AdminToken,edit,409)
 listing:=call(product+"/index?limit=1",f.AdminToken,nil,200)
 b,_:=json.Marshal(listing)
 if bytes.Contains(b,[]byte(token))||bytes.Contains(b,[]byte("derivation_key"))||bytes.Contains(b,[]byte("token_hash")){t.Fatal("secret in admin listing")}
 items,ok:=listing["nodes"].([]any);if !ok||len(items)!=1{t.Fatal("managed node missing")}
 item,ok:=items[0].(map[string]any);if !ok||item["node_id"]!=nid||item["state"]!="enabled"||item["published"]!=false{t.Fatal("incorrect managed status")}
 call(admin+"/snell/native/enable",f.AdminToken,map[string]any{"scope_id":sid,"node_id":nid,"enabled":false},409)
 call("/server/snell/native/snapshot",strings.Repeat("f",64),map[string]any{"node_id":nid,"nonce":strings.Repeat("1",32),"billing":true},403)
 // Actual verified-TLS control, without providing any global server token.
 path,c:=localSettings(t);c.PanelURL=server.URL;c.ScopeID=int64(sid);c.NodeID=int64(nid);c.RefreshSeconds=2;c.SampleMilliseconds=5000
 c.CAFile=filepath.Join(filepath.Dir(path),"ca.pem")
 privateFile(t,c.TokenFile,[]byte(token))
 privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:server.Certificate().Raw}))
 writeSettings(t,path,c)
 _,control,e:=load(path);if e!=nil{t.Fatal("actual executable config rejected")}
 snapshot,e:=control.Fetch(ctx)
 if e!=nil||len(snapshot.Users)!=1||snapshot.Users[0].ID!=14||snapshot.Users[0].SpeedLimit!=100||snapshot.Users[0].DeviceLimit!=2{t.Fatal("native group/allowlist or limits mismatch",e)}
 if e=exec.CommandContext(ctx,binary,"check","--config",path).Run();e!=nil{t.Fatal("binary configuration check failed")}
 cmd:=exec.CommandContext(ctx,binary,"run","--config",path)
 var output bytes.Buffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false
 defer func(){if !stopped{_ = cmd.Process.Kill();<-done}}()
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 var rawConn net.Conn
 for{
  rawConn,e=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),200*time.Millisecond)
  if e==nil{break}
  select{case <-ctx.Done():t.Fatal("actual managed binary never listened");case <-time.After(100*time.Millisecond):}
 }
 defer rawConn.Close()
 psk,e:=snell.IndependentPSK(int64(nid),14,snapshot.Users[0].UUID,snapshot.DerivationKey);if e!=nil{t.Fatal(e)}
 client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
 _=rawConn.SetDeadline(time.Now().Add(5*time.Second))
 wire,e:=client.DialConn(rawConn,M.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal(e)}
 defer wire.Close()
 if _,e=wire.Write([]byte("ping"));e!=nil{t.Fatal(e)}
 data:=make([]byte,4);if _,e=io.ReadFull(wire,data);e!=nil||string(data)!="ping"{t.Fatal("managed wire echo failed",e)}
 inspectCLI:=func(extra ...string)snellctl.LocalView{
  t.Helper()
  args:=append([]string{"_inspect","--config",path,"--mode","node","--remote"},extra...)
  raw,e:=exec.CommandContext(ctx,cli,args...).Output()
  if e!=nil{t.Fatal("compiled CLI inspection failed",e)}
  for _,secret:=range []string{token,snapshot.DerivationKey,psk,snapshot.Users[0].GrantID}{
   if secret!=""&&bytes.Contains(raw,[]byte(secret)){t.Fatal("CLI disclosed credential or grant")}
  }
  var v snellctl.LocalView
  if json.Unmarshal(raw,&v)!=nil||v.Config.ScopeID!=int64(sid)||len(v.Nodes)!=1||v.Nodes[0].ID!=int64(nid){t.Fatal("invalid CLI diagnostic response")}
  return v
 }
 deadline:=time.Now().Add(3*time.Second)
 for{
  v:=inspectCLI("--probe")
  n:=v.Nodes[0]
  if v.Inventory=="authenticated"&&n.Admission=="admitted"&&n.Writer=="held"&&n.Runtime!=nil&&n.Runtime.Users==1&&
     n.Runtime.Listener&&n.ListenerProbe=="tcp_reachable"{break}
  if time.Now().After(deadline){t.Fatal("CLI did not observe the real applied listener")}
  time.Sleep(50*time.Millisecond)
 }
 // Disable admission before the process exits. The authorized scope
 // must still be able to settle traffic already served.
 if state("stop",3,200)["state"]!="stopped"{t.Fatal("stop failed")}
 if _,e=control.Fetch(ctx);e!=snell.ErrControlDenied{t.Fatal("stopped node still authorizes",e)}
 inv:=call("/server/snell/native/inventory",token,map[string]any{},200)
 if nodes,ok:=inv["nodes"].([]any);!ok||len(nodes)!=0{t.Fatal("stopped node in inventory")}
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{case e=<-done:stopped=true;if e!=nil{t.Fatal("managed process final settlement failed",e)}
 case <-ctx.Done():t.Fatal("managed process shutdown timeout")}
 if strings.Contains(output.String(),token)||strings.Contains(output.String(),snapshot.DerivationKey)||strings.Contains(output.String(),psk){t.Fatal("credential in process output")}
 if state("retire",4,200)["state"]!="retired"{t.Fatal("retirement failed")}
 state("enable",5,409)
 // Replay an actual captured wire report, not an invented report.
 reportMu.Lock()
 if len(reports)==0{reportMu.Unlock();t.Fatal("no real settlement report")}
 report:=append([]byte(nil),reports[0]...);reportMu.Unlock()
 var original map[string]any
 if json.Unmarshal(report,&original)!=nil{t.Fatal("captured report malformed")}
 if call("/server/snell/native/settle",token,original,200)["status"]!="duplicate"{t.Fatal("retired node receipt replay lost")}
 v:=inspectCLI("--billing")
 if v.Inventory!="authenticated"||v.Nodes[0].Admission!="not_admitted"||v.Nodes[0].Runtime!=nil||
    v.Nodes[0].Accounting==nil||v.Nodes[0].Accounting.PendingReports!=0||
    v.PanelBillingStatus!="available"||v.PanelBilling==nil||len(v.PanelBilling.Nodes)!=1||
    v.PanelBilling.Nodes[0].Upload!=4||v.PanelBilling.Nodes[0].Download!=4||
    v.PanelReconciliation==nil||v.PanelReconciliation.Status!="balanced"||len(v.PanelReconciliation.Nodes)!=1||
    v.PanelReconciliation.Nodes[0].ReceiptUpload!=4||v.PanelReconciliation.Nodes[0].ReceiptDownload!=4||
    !v.PanelReconciliation.Nodes[0].EvidenceComplete{
  t.Fatal("CLI stopped/retired state or raw native monthly statistics mismatch")
 }
 t.Log("PASS compiled CLI observes actual listener, retired accounting and raw monthly statistics; no credential/grant disclosure")
 t.Log("PASS native admin lifecycle, actual independent binary, native entitlement, wire payload, stopped settlement and retired receipt replay")
}

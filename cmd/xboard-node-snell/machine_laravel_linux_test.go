//go:build linux && xboard_snell_preview

package main

import (
 "bytes"
 "context"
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
 "strings"
 "sync"
 "syscall"
 "testing"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 M "github.com/sagernet/sing/common/metadata"
)

// Full product boundary: 16 real child processes, real Laravel admission,
// independent Snell wire and settlement, API rate budget, disable/re-enable,
// and graceful supervisor shutdown. Only the disposable CI fixture is used.
type synchronizedBuffer struct{mu sync.Mutex; buffer bytes.Buffer}
func(b *synchronizedBuffer) Write(p []byte)(int,error){b.mu.Lock();defer b.mu.Unlock();return b.buffer.Write(p)}
func(b *synchronizedBuffer) String()string{b.mu.Lock();defer b.mu.Unlock();return b.buffer.String()}

type machineReportNodeContextKey struct{}
type machineSnapshotNodeContextKey struct{}

func TestM6RealLaravelMachineSupervisor16Nodes(t *testing.T) {
 if os.Getenv("XSE_PRODUCT_HTTP_CI")!="1" { t.Skip("isolated product fixture only") }
 fpath:=os.Getenv("XSE_HTTP_FIXTURE")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||
  os.Getenv("DB_HOST")!="127.0.0.1"||os.Getenv("DB_DATABASE")!="xse_http_ci"||
  os.Getenv("DB_USERNAME")!="xse_ci"||os.Getenv("APP_ENV")!="testing"||
  !filepath.IsAbs(fpath)||filepath.Dir(fpath)!=os.Getenv("RUNNER_TEMP") { t.Fatal("not isolated Laravel fixture") }
 raw,e:=readPrivate(fpath,4096);if e!=nil{t.Fatal("invalid fixture")}
 var fixture struct{AdminToken string `json:"admin_token"`}
 if json.Unmarshal(raw,&fixture)!=nil||fixture.AdminToken==""{t.Fatal("missing fixture administrator")}
 binary:=os.Getenv("XSE_M6_TEST_BINARY");if !filepath.IsAbs(binary){t.Fatal("built Node binary missing")}
 origin,e:=url.Parse("http://127.0.0.1:18088");if e!=nil{t.Fatal(e)}
 proxy:=httputil.NewSingleHostReverseProxy(origin)
 backend:=http.DefaultTransport.(*http.Transport).Clone();backend.Proxy=nil
 proxy.Transport=backend;defer backend.CloseIdleConnections()
 var mu sync.Mutex
 var expectedScopeID int64
 reports:=map[int64]int{}
 settledReports:=map[int64]int{}
 snapshots:=map[int64]snell.Snapshot{}
 requests:=map[string]int{}
 statuses:=map[string]map[int]int{}
 rateLimitDetails:=[]string{}
 proxy.ModifyResponse=func(resp *http.Response)error{
  path:="";if resp.Request!=nil&&resp.Request.URL!=nil{path=resp.Request.URL.Path}
  mu.Lock();defer mu.Unlock()
  if statuses[path]==nil{statuses[path]=map[int]int{}};statuses[path][resp.StatusCode]++
  if resp.StatusCode==http.StatusTooManyRequests{
   body,_:=io.ReadAll(io.LimitReader(resp.Body,4097));_ = resp.Body.Close()
   resp.Body=io.NopCloser(bytes.NewReader(body))
   rateLimitDetails=append(rateLimitDetails,fmt.Sprintf("%s limit=%s remaining=%s retry-after=%s body=%q",path,resp.Header.Get("X-RateLimit-Limit"),resp.Header.Get("X-RateLimit-Remaining"),resp.Header.Get("Retry-After"),string(body)))
  }
  if path=="/api/v2/server/snell/native/snapshot"&&resp.StatusCode==http.StatusOK&&resp.Request!=nil{
   if nodeID,ok:=resp.Request.Context().Value(machineSnapshotNodeContextKey{}).(int64);ok{
    body,e:=io.ReadAll(io.LimitReader(resp.Body,1048577));if e!=nil||len(body)>1048576{return fmt.Errorf("invalid snapshot response body")};resp.Body.Close()
    var snapshot snell.Snapshot
    if json.Unmarshal(body,&snapshot)!=nil||snapshot.NodeID!=nodeID||snapshot.ScopeID!=expectedScopeID||expectedScopeID<=0||len(snapshot.Users)!=1{return fmt.Errorf("invalid child snapshot identity")}
    snapshots[nodeID]=snapshot
    resp.Body=io.NopCloser(bytes.NewReader(body))
   }
  }
  if path=="/api/v2/server/snell/native/settle"&&resp.StatusCode==http.StatusOK&&resp.Request!=nil{
   if nodeID,ok:=resp.Request.Context().Value(machineReportNodeContextKey{}).(int64);ok{settledReports[nodeID]++}
  }
  return nil
 }
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  path:=r.URL.Path
  mu.Lock();requests[path]++;mu.Unlock()
  if path=="/api/v2/server/snell/native/snapshot"{
   b,e:=io.ReadAll(r.Body);if e!=nil||len(b)>65536{w.WriteHeader(413);return};r.Body.Close()
   var request struct{NodeID int64 `json:"node_id"`}
   if json.Unmarshal(b,&request)!=nil||request.NodeID<=0{w.WriteHeader(400);return}
   r=r.WithContext(context.WithValue(r.Context(),machineSnapshotNodeContextKey{},request.NodeID))
   r.Body=io.NopCloser(bytes.NewReader(b))
  }
  if path=="/api/v2/server/snell/native/settle"{
   b,e:=io.ReadAll(io.LimitReader(r.Body,524289))
   if e!=nil||len(b)>524288{w.WriteHeader(413);return}
   r.Body.Close()
   var report struct{NodeID int64 `json:"node_id"`}
   if json.Unmarshal(b,&report)!=nil||report.NodeID<=0{w.WriteHeader(400);return}
   mu.Lock();reports[report.NodeID]++;mu.Unlock()
   r=r.WithContext(context.WithValue(r.Context(),machineReportNodeContextKey{},report.NodeID))
   r.Body=io.NopCloser(bytes.NewReader(b))
  }
  proxy.ServeHTTP(w,r)
 }))
 defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 httpClient:=server.Client();transport:=httpClient.Transport.(*http.Transport).Clone();transport.Proxy=nil
 httpClient.Transport=transport;httpClient.Timeout=5*time.Second;defer transport.CloseIdleConnections()
 ctx,cancel:=context.WithTimeout(context.Background(),240*time.Second);defer cancel()
 call:=func(route,token string,body any,expected int)map[string]any{
  t.Helper()
  method:=http.MethodGet;var data []byte
  if body!=nil{method=http.MethodPost;data,e=json.Marshal(body);if e!=nil{t.Fatal("encode request")}}
  req,err:=http.NewRequestWithContext(ctx,method,server.URL+"/api/v2"+route,bytes.NewReader(data))
  if err!=nil{t.Fatal("invalid fixture request")}
  req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  if token!=""{req.Header.Set("Authorization","Bearer "+token)}
  resp,err:=httpClient.Do(req);if err!=nil{t.Fatal("Laravel request",route,err)}
  defer resp.Body.Close()
  if resp.StatusCode!=expected{t.Fatalf("%s status %d expected %d",route,resp.StatusCode,expected)}
  var out map[string]any
  if err=json.NewDecoder(io.LimitReader(resp.Body,1048577)).Decode(&out);err!=nil{t.Fatal("invalid Laravel response",route)}
  return out
 }
 admin:="/xse-ci-admin"
 product:=admin+"/snell/product"
 machineReply:=call(admin+"/server/machine/save",fixture.AdminToken,map[string]any{"name":"M6.9 16-node supervisor CI"},200)
 machineData,ok:=machineReply["data"].(map[string]any);if !ok{t.Fatal("native Machine create response missing")}
 machine,ok:=machineData["id"].(float64);if !ok||machine<1{t.Fatal("native Machine ID missing")}
 scope:=call(product+"/scope/create",fixture.AdminToken,map[string]any{
  "name":"M6.9 real Machine supervisor 16-node","kind":"machine","native_machine_id":int64(machine),
 },200)
 sid,ok:=scope["scope_id"].(float64);if !ok||sid<1{t.Fatal("managed Machine scope missing")}
 expectedScopeID=int64(sid)
 token,ok:=scope["token"].(string);if !ok||len(token)!=64{t.Fatal("Machine scope credential missing")}
 const nodeCount=16
 ids:=make([]int64,0,nodeCount);ports:=make(map[int64]int,nodeCount)
 reservations:=make([]net.Listener,0,nodeCount+1)
 defer func(){for _,l:=range reservations{_ = l.Close()}}()
 for i:=0;i<nodeCount;i++{
  l,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
  port:=l.Addr().(*net.TCPAddr).Port;reservations=append(reservations,l)
  draft:=call(product+"/create",fixture.AdminToken,map[string]any{
   "scope_id":sid,"name":fmt.Sprintf("M6.9 machine child %02d",i+1),"host":"127.0.0.1","port":port,
   "version":6,"mode":"default","group_ids":[]int{16},"rate":"1.00",
  },200)
  id,ok:=draft["node_id"].(float64);if !ok||id<1||draft["state"]!="draft"{t.Fatal("Machine child draft missing",i)}
  nodeID:=int64(id)
  state:=call(product+"/state",fixture.AdminToken,map[string]any{
   "scope_id":sid,"node_id":nodeID,"revision":1,"action":"enable",
  },200)
  if state["state"]!="enabled"||state["revision"]!=float64(2){t.Fatal("Machine child activation failed",nodeID)}
  ids=append(ids,nodeID);ports[nodeID]=port
 }
 l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
 overflowPort:=l.Addr().(*net.TCPAddr).Port;reservations=append(reservations,l)
 call(product+"/create",fixture.AdminToken,map[string]any{
  "scope_id":sid,"name":"M6.9 forbidden 17th child","host":"127.0.0.1","port":overflowPort,
  "version":6,"mode":"default","group_ids":[]int{16},"rate":"1.00",
 },409)
 for _,reserved:=range reservations{_ = reserved.Close()}
 machineClient,e:=snell.NewMachineControlClientWithRoots(server.URL,token,int64(sid),roots);if e!=nil{t.Fatal("Machine control client",e)}
 inventory,e:=machineClient.MachineInventory(ctx,int64(machine))
 if e!=nil||len(inventory)!=nodeCount{t.Fatal("actual Laravel Machine inventory",len(inventory),e)}
 for i,id:=range ids{if inventory[i]!=id{t.Fatal("inventory order/identity mismatch",inventory)}}
 path,c:=localSettings(t)
 c.PanelURL=server.URL;c.ScopeID=int64(sid);c.NodeID=0;c.NativeMachineID=int64(machine)
 c.RefreshSeconds=15;c.SampleMilliseconds=5000
 c.CAFile=filepath.Join(filepath.Dir(path),"machine-ca.pem")
 privateFile(t,c.TokenFile,[]byte(token))
 privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:server.Certificate().Raw}))
 writeSettings(t,path,c)
 if _,_,e=loadMode(path,true);e!=nil{t.Fatal("Machine profile config rejected",e)}
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{conn,e:=target.Accept();if e!=nil{return};go func(){defer conn.Close();_,_=io.Copy(conn,conn)}()}}()
 cmd:=exec.CommandContext(ctx,binary,"machine-run","--config",path)
 var output synchronizedBuffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false
 defer func(){if !stopped{_ = cmd.Process.Kill();<-done}}()
 waitPort:=func(port int,wantOpen bool){
  t.Helper();deadline:=time.Now().Add(20*time.Second)
  for{
   conn,err:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),150*time.Millisecond)
   open:=err==nil
   if conn!=nil{conn.Close()}
   if open==wantOpen{return}
   if time.Now().After(deadline){t.Fatalf("listener state did not become %t for port %d",wantOpen,port)}
   select{case <-ctx.Done():t.Fatal("Machine test deadline");case <-time.After(100*time.Millisecond):}
  }
 }
 for _,id:=range ids{waitPort(ports[id],true)}
 detailRoute:=admin+"/snell/product/machine/status?machine_id="+fmt.Sprint(int64(machine))
 deadlineLoad:=time.Now().Add(10*time.Second)
 for{
  detail:=call(detailRoute,fixture.AdminToken,nil,200)
  if load,ok:=detail["snell_load"].(map[string]any);ok{
   mem,_:=load["mem_total"].(float64);disk,_:=load["disk_total"].(float64);rss,_:=load["component_rss_bytes"].(float64)
   if mem>0&&disk>0&&rss>0&&load["child_processes"]==float64(nodeCount){break}
  }
  if time.Now().After(deadlineLoad){t.Fatal("actual supervisor load not visible in native Machine detail")}
  select{case <-ctx.Done():t.Fatal("Machine test deadline");case <-time.After(100*time.Millisecond):}
 }
 t.Log("PASS real supervisor process load reaches native Machine detail")
 psks:=make(map[int64]string,nodeCount)
 mu.Lock()
 for _,id:=range ids{
  snapshot,ok:=snapshots[id]
  if !ok||snapshot.NodeID!=id||len(snapshot.Users)!=1||snapshot.Users[0].ID!=14{mu.Unlock();t.Fatalf("Machine child did not receive its own authorized snapshot: %d",id)}
  psk,e:=snell.IndependentPSK(id,14,snapshot.Users[0].UUID,snapshot.DerivationKey);if e!=nil{mu.Unlock();t.Fatal(e)}
  psks[id]=psk
 }
 mu.Unlock()
 wire:=func(id int64){
  t.Helper()
  psk:=psks[id]
  raw,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[id])),2*time.Second);if e!=nil{
   select{case supervisorErr:=<-done:stopped=true;t.Fatalf("Machine supervisor exited before node %d wire: %v; %s",id,supervisorErr,output.String());default:}
   mu.Lock()
   snapshotCount:=len(snapshots)
   settled:=make(map[int64]int,len(settledReports));for nodeID,count:=range settledReports{settled[nodeID]=count}
   requestCount:=make(map[string]int,len(requests));for route,count:=range requests{requestCount[route]=count}
   statusCount:=make(map[string]map[int]int,len(statuses));for route,codes:=range statuses{v:=map[int]int{};for code,count:=range codes{v[code]=count};statusCount[route]=v}
   mu.Unlock()
   stateDir:=filepath.Join(c.StateDir,"node-"+fmt.Sprint(id))
   _,runtimeErr:=os.Stat(filepath.Join(stateDir,"runtime-status.json"))
   _,accountingErr:=os.Stat(filepath.Join(stateDir,"traffic-state.json"))
   t.Fatalf("Machine listener unavailable for node %d port %d: %v; snapshots=%d settlements=%v requests=%v statuses=%v runtime=%t accounting=%t rate_limit_details=%v supervisor=%s",
    id,ports[id],e,snapshotCount,settled,requestCount,statusCount,runtimeErr==nil,accountingErr==nil,rateLimitDetails,output.String())
  }
  defer raw.Close();_ = raw.SetDeadline(time.Now().Add(5*time.Second))
  client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
  stream,e:=client.DialConn(raw,M.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal("real Snell handshake",id,e)}
  defer stream.Close()
  if _,e=stream.Write([]byte("ping"));e!=nil{t.Fatal(e)}
  data:=make([]byte,4);if _,e=io.ReadFull(stream,data);e!=nil||string(data)!="ping"{t.Fatal("real Machine echo",id,e)}
 }
 // Eight 5-second accounting rounds create a sustained 16-node settlement
 // workload (~192 reports/minute), above the previous 120/min route limit.
 for round:=1;round<=8;round++{
  for _,id:=range ids{wire(id)}
  deadline:=time.Now().Add(9*time.Second)
  for{
   mu.Lock();complete:=true
   for _,id:=range ids{if settledReports[id]<round{complete=false;break}}
   mu.Unlock()
   if complete{break}
   if time.Now().After(deadline){t.Fatalf("settlement round %d incomplete",round)}
   select{case <-ctx.Done():t.Fatal("settlement deadline");case <-time.After(100*time.Millisecond):}
  }
 }
 summary,e:=machineClient.BillingMonth(ctx,ids,"")
 if e!=nil||len(summary.Nodes)!=nodeCount{t.Fatal("native monthly Machine statistics",e)}
 for i,n:=range summary.Nodes{
  if n.NodeID!=ids[i]||n.Upload!=32||n.Download!=32{t.Fatalf("node %d accounting mismatch: %+v",ids[i],n)}
 }
 mu.Lock()
 for route,codes:=range statuses{if codes[429]>0{mu.Unlock();t.Fatalf("API rate limit exceeded on %s: %+v",route,codes)}}
 settleRequests:=requests["/api/v2/server/snell/native/settle"]
 mu.Unlock()
 if settleRequests<nodeCount*8{t.Fatalf("insufficient real settlement load: %d",settleRequests)}
 // Stop and re-admit one child without changing the shared Machine scope.
 first:=ids[0]
 call(product+"/state",fixture.AdminToken,map[string]any{"scope_id":sid,"node_id":first,"revision":2,"action":"stop"},200)
 waitPort(ports[first],false)
 inventory,e=machineClient.MachineInventory(ctx,int64(machine))
 if e!=nil||len(inventory)!=nodeCount-1{t.Fatal("node removal inventory",len(inventory),e)}
 call(product+"/state",fixture.AdminToken,map[string]any{"scope_id":sid,"node_id":first,"revision":3,"action":"enable"},200)
 waitPort(ports[first],true)
 inventory,e=machineClient.MachineInventory(ctx,int64(machine))
 if e!=nil||len(inventory)!=nodeCount{t.Fatal("node re-admission inventory",len(inventory),e)}
 // Native Machine disable must revoke all child listeners; re-enable must
 // restore the same authorized node set without losing per-node ledgers.
 call(admin+"/server/machine/save",fixture.AdminToken,map[string]any{
  "id":int64(machine),"name":"M6.9 16-node supervisor CI","is_active":false,
 },200)
 for _,id:=range ids{waitPort(ports[id],false)}
 inventory,e=machineClient.MachineInventory(ctx,int64(machine))
 if e!=nil||len(inventory)!=0{t.Fatal("disabled Machine retained admission",inventory,e)}
 call(admin+"/server/machine/save",fixture.AdminToken,map[string]any{
  "id":int64(machine),"name":"M6.9 16-node supervisor CI","is_active":true,
 },200)
 for _,id:=range ids{waitPort(ports[id],true)}
 inventory,e=machineClient.MachineInventory(ctx,int64(machine))
 if e!=nil||len(inventory)!=nodeCount{t.Fatal("reactivated Machine inventory",len(inventory),e)}
 // No test-generated maintenance ACK: the running supervisor must stop,
 // flush and reap all 16 real child ledgers and obtain their writer locks.
 mu.Lock();oldGrant:=snapshots[first].Users[0].GrantID;mu.Unlock()
 proposal:=call(product+"/maintenance/begin",fixture.AdminToken,map[string]any{
  "scope_id":sid,"action":"policy","source_node_id":first,"source_revision":4,
  "rate":"2.00","rate_time_enable":false,"rate_time_ranges":[]any{},"transfer_enable":"0",
 },200)
 opID,ok:=proposal["id"].(float64)
 if !ok||proposal["state"]!="draining"{t.Fatal("policy drain not started")}
 finish:=map[string]any{"scope_id":sid,"id":opID}
 call(product+"/maintenance/finish",fixture.AdminToken,finish,409)
 for _,id:=range ids{waitPort(ports[id],false)}
 deadlineProof:=time.Now().Add(35*time.Second)
 for{
  state:=call(product+"/maintenance/status?scope_id="+fmt.Sprint(int64(sid)),fixture.AdminToken,nil,200)
  if op,ok:=state["maintenance"].(map[string]any);ok&&op["state"]=="ready"&&op["proof_fresh"]==true{break}
  if time.Now().After(deadlineProof){t.Fatal("actual supervisor did not attest all drained ledgers",output.String())}
  select{case <-ctx.Done():t.Fatal("Machine test deadline");case <-time.After(300*time.Millisecond):}
 }
 changed:=call(product+"/maintenance/finish",fixture.AdminToken,finish,200)
 if changed["policy_generation"]!=float64(1)||changed["revision"]!=float64(5){t.Fatal("audited policy not applied")}
 for _,id:=range ids{waitPort(ports[id],true)}
 mu.Lock();newGrant:=snapshots[first].Users[0].GrantID;mu.Unlock()
 if oldGrant==newGrant{t.Fatal("new policy reused old grant")}
 after,e:=machineClient.BillingMonth(ctx,ids,"")
 if e!=nil||len(after.Nodes)!=nodeCount{t.Fatal("post-maintenance monthly accounting",e)}
 for i,n:=range after.Nodes{if n!=summary.Nodes[i]{t.Fatalf("policy edit changed historical counters: %+v",n)}}
 t.Log("PASS actual 16-child supervisor drain proof, audited policy application, fresh grant and unchanged historical counters")
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{
 case e=<-done:stopped=true;if e!=nil{t.Fatal("Machine supervisor graceful stop",e,output.String())}
 case <-ctx.Done():t.Fatal("Machine supervisor shutdown timeout")
 }
 if _,e=os.Stat(filepath.Join(c.StateDir,machineMarker));!os.IsNotExist(e){t.Fatal("Machine recovery marker retained after clean stop",e)}
 for _,id:=range ids{
  dir:=filepath.Join(c.StateDir,"node-"+fmt.Sprint(id))
  if _,e=os.Stat(filepath.Join(dir,"traffic-state.json"));e!=nil{t.Fatal("per-node accounting state missing",id,e)}
  if _,e=os.Stat(filepath.Join(dir,"runtime-status.json"));!os.IsNotExist(e){t.Fatal("stale runtime observation retained",id,e)}
 }
 mu.Lock()
 for route,codes:=range statuses{if codes[429]>0{mu.Unlock();t.Fatalf("API rate limit exceeded on %s: %+v",route,codes)}}
 mu.Unlock()
 t.Logf("PASS real Laravel Machine scope, 16 child processes, 17th-node refusal, %d settlement requests, per-node successful settlement acknowledgements, independent monthly counters, node remove/re-add, Machine disable/re-enable and graceful state-preserving shutdown",settleRequests)
}


// TestM6RealLaravelMachineRecoveryReplay exercises the recovery-only path
// against the disposable real Laravel/MariaDB fixture. The reverse proxy
// drops the first HTTP response after Laravel commits the receipt; replay
// must receive the exact duplicate receipt and must not debit twice.
func TestM6RealLaravelMachineRecoveryReplay(t *testing.T) {
	if os.Getenv("XSE_PRODUCT_HTTP_CI") != "1" {
		t.Skip("isolated product fixture only")
	}
	fpath := os.Getenv("XSE_HTTP_FIXTURE")
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("XSE_HTTP_CI") != "1" ||
		os.Getenv("DB_HOST") != "127.0.0.1" || os.Getenv("DB_DATABASE") != "xse_http_ci" ||
		os.Getenv("DB_USERNAME") != "xse_ci" || os.Getenv("APP_ENV") != "testing" ||
		!filepath.IsAbs(fpath) || filepath.Dir(fpath) != os.Getenv("RUNNER_TEMP") {
		t.Fatal("not isolated Laravel fixture")
	}
	raw, err := readPrivate(fpath, 4096)
	if err != nil {
		t.Fatal("invalid fixture")
	}
	var fixture map[string]any
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("invalid fixture JSON")
	}
	adminToken, ok := fixture["admin_token"].(string)
	if !ok || adminToken == "" {
		t.Fatal("missing fixture administrator")
	}

	origin, _ := url.Parse("http://127.0.0.1:18088")
	proxy := httputil.NewSingleHostReverseProxy(origin)
	backend := http.DefaultTransport.(*http.Transport).Clone()
	backend.Proxy = nil
	proxy.Transport = backend
	defer backend.CloseIdleConnections()

	var mu sync.Mutex
	dropNextSettle := false
	settleStatuses := []string{}
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request == nil || resp.Request.URL == nil ||
			resp.Request.URL.Path != "/api/v2/server/snell/native/settle" ||
			resp.StatusCode != http.StatusOK {
			return nil
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 524289))
		_ = resp.Body.Close()
		if readErr != nil || len(body) > 524288 {
			return io.ErrUnexpectedEOF
		}
		var receipt map[string]any
		if json.Unmarshal(body, &receipt) != nil {
			return io.ErrUnexpectedEOF
		}
		status, _ := receipt["status"].(string)
		mu.Lock()
		settleStatuses = append(settleStatuses, status)
		drop := dropNextSettle
		if drop {
			dropNextSettle = false
		}
		mu.Unlock()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		if drop {
			resp.StatusCode = http.StatusServiceUnavailable
			resp.Status = "503 Service Unavailable"
		}
		return nil
	}
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	httpClient := server.Client()
	httpClient.Timeout = 5 * time.Second
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	call := func(route string, body any, expected int) map[string]any {
		t.Helper()
		var data []byte
		if body != nil {
			var marshalErr error
			data, marshalErr = json.Marshal(body)
			if marshalErr != nil {
				t.Fatal("encode request")
			}
		}
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodPost,
			server.URL+"/api/v2"+route, bytes.NewReader(data))
		if requestErr != nil {
			t.Fatal("invalid Laravel request")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, requestErr := httpClient.Do(req)
		if requestErr != nil {
			t.Fatal("Laravel request", route, requestErr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatalf("%s status %d expected %d", route, resp.StatusCode, expected)
		}
		var out map[string]any
		if json.NewDecoder(io.LimitReader(resp.Body, 1048577)).Decode(&out) != nil {
			t.Fatal("invalid Laravel response", route)
		}
		return out
	}

	admin := "/xse-ci-admin"
	product := admin + "/snell/product"
	machineReply := call(admin+"/server/machine/save", map[string]any{
		"name": "M6.9 R2 receipt recovery CI",
	}, 200)
	machineData, ok := machineReply["data"].(map[string]any)
	if !ok {
		t.Fatal("native Machine create response missing")
	}
	machine, ok := machineData["id"].(float64)
	if !ok || machine < 1 {
		t.Fatal("native Machine ID missing")
	}
	scope := call(product+"/scope/create", map[string]any{
		"name": "M6.9 R2 real recovery scope", "kind": "machine", "native_machine_id": int64(machine),
	}, 200)
	sid, ok := scope["scope_id"].(float64)
	if !ok || sid < 1 {
		t.Fatal("Machine scope missing")
	}
	token, ok := scope["token"].(string)
	if !ok || len(token) != 64 {
		t.Fatal("Machine scope token missing")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	draft := call(product+"/create", map[string]any{
		"scope_id": sid, "name": "M6.9 R2 recovery child", "host": "127.0.0.1",
		"port": port, "version": 6, "mode": "default", "group_ids": []int{16}, "rate": "1.00",
	}, 200)
	nodeID, ok := draft["node_id"].(float64)
	if !ok || nodeID < 1 {
		t.Fatal("managed child draft missing")
	}
	call(product+"/state", map[string]any{
		"scope_id": sid, "node_id": int64(nodeID), "revision": 1, "action": "enable",
	}, 200)

	path, c := localSettings(t)
	c.PanelURL = server.URL
	c.ScopeID = int64(sid)
	c.NodeID = 0
	c.NativeMachineID = int64(machine)
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	c.CAFile = filepath.Join(filepath.Dir(path), "r2-recovery-ca.pem")
	privateFile(t, c.TokenFile, []byte(token))
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	writeSettings(t, path, c)

	childPath, err := childConfig(c, int64(nodeID))
	if err != nil {
		t.Fatal(err)
	}
	child, client, err := loadMode(childPath, false)
	if err != nil || child.NodeID != int64(nodeID) {
		t.Fatal("Machine child config rejected", err)
	}
	snapshot, err := client.Fetch(ctx)
	if err != nil || len(snapshot.Users) != 1 || snapshot.Users[0].ID != 14 ||
		snapshot.Users[0].GrantID == "" {
		t.Fatal("real Laravel billing snapshot missing", err)
	}

	reporter, err := snell.OpenAccountingReporter(client, child.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = reporter.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	if err = reporter.Capture(map[int][2]int64{14: {7, 13}},
		map[int64]string{14: snapshot.Users[0].GrantID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	dropNextSettle = true
	mu.Unlock()
	if err = reporter.Drain(ctx); err == nil {
		t.Fatal("simulated lost receipt ACK was accepted")
	}
	if err = reporter.Close(); err != nil {
		t.Fatal(err)
	}

	machineLock, err := claimMachine(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = machineLock.Close(); err != nil {
		t.Fatal(err)
	}
	// The committed receipt is already visible to the read-only audit even
	// though the Node has not received its ACK. The audit must leave the
	// pending report and the recovery marker intact.
	beforeAudit, err := machineRecoverySummary(child.StateDir, c.PanelURL, c.ScopeID, int64(nodeID))
	if err != nil || beforeAudit.PendingReports != 1 || len(beforeAudit.PendingDetails) != 1 {
		t.Fatal("lost ACK checkpoint missing", err)
	}
	p := beforeAudit.PendingDetails[0]
	ref := snell.BillingPendingReportRef{NodeID: int64(nodeID), ReportID: p.ReportID, Digest: p.Digest}
	refs := []snell.BillingPendingReportRef{ref}
	audit, err := client.BillingReconcile(ctx, []int64{int64(nodeID)}, "", refs)
	if err != nil || audit.Status != "balanced" || len(audit.PendingReports) != 1 ||
		audit.PendingReports[0].Status != "committed_charged" ||
		len(audit.Nodes) != 1 || audit.Nodes[0].ReceiptCounts.Total != 1 ||
		audit.Nodes[0].ExpectedUpload != 7 || audit.Nodes[0].ExpectedDownload != 13 {
		t.Fatal("real Laravel read-only reconciliation did not identify the committed lost ACK", audit, err)
	}
	stillPending, err := machineRecoverySummary(child.StateDir, c.PanelURL, c.ScopeID, int64(nodeID))
	if err != nil || stillPending.PendingReports != 1 || len(stillPending.PendingDetails) != 1 ||
		stillPending.PendingDetails[0] != p {
		t.Fatal("audit mutated the pending ledger", err)
	}
	var output strings.Builder
	if err = recoverMachinePending(c, &output); err != nil {
		t.Fatal("real Laravel receipt recovery failed", err)
	}
	if !strings.Contains(output.String(), "pending reports 1 -> 0") ||
		!strings.Contains(output.String(), "marker retained") {
		t.Fatal("recovery evidence missing", output.String())
	}

	month, err := client.BillingMonth(ctx, []int64{int64(nodeID)}, "")
	if err != nil || len(month.Nodes) != 1 ||
		month.Nodes[0].Upload != 7 || month.Nodes[0].Download != 13 {
		t.Fatal("native monthly totals do not match one committed receipt", month, err)
	}
	audit, err = client.BillingReconcile(ctx, []int64{int64(nodeID)}, month.Month, refs)
	if err != nil || audit.Status != "balanced" || len(audit.Nodes) != 1 ||
		audit.Nodes[0].ReceiptCounts.Total != 1 || audit.Nodes[0].ExpectedUpload != 7 ||
		audit.Nodes[0].ExpectedDownload != 13 || len(audit.PendingReports) != 1 ||
		audit.PendingReports[0].Status != "committed_charged" {
		t.Fatal("replayed receipt did not remain balanced after lost ACK recovery", audit, err)
	}
	t.Log("PASS R2.4 real Laravel lost ACK audit is read-only and remains balanced after replay")
	state, err := machineRecoverySummary(child.StateDir, c.PanelURL, c.ScopeID, int64(nodeID))
	if err != nil || state.PendingReports != 0 {
		t.Fatal("pending report remains after replay", state, err)
	}
	if _, err = os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("recovery marker was cleared", err)
	}
	if lock, err := claimMachine(c.StateDir); err == nil {
		_ = lock.Close()
		t.Fatal("Machine restarted before recovery review")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(settleStatuses) != 2 || settleStatuses[0] != "recorded" || settleStatuses[1] != "duplicate" {
		t.Fatal("Laravel did not return recorded then duplicate receipts", settleStatuses)
	}
	t.Log("PASS real Laravel lost-ACK replay keeps immutable report identity, one native debit and the Machine recovery marker")
}

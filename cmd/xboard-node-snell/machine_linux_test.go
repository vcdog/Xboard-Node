//go:build linux && xboard_snell_preview

package main

import (
 "bytes"
 "context"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "syscall"
 "testing"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
 "github.com/gorilla/websocket"
 "github.com/sagernet/sing-snell/snellv6"
 M "github.com/sagernet/sing/common/metadata"
)

func TestMachineRecoveryMarker(t *testing.T){
 path,c:=localSettings(t)
 c.NodeID=0;c.NativeMachineID=8
 writeSettings(t,path,c)
 if _,_,e:=loadMode(path,true);e!=nil{t.Fatal(e)}
 if _,_,e:=load(path);e==nil{t.Fatal("machine config accepted by node")}
 f,e:=claimMachine(c.StateDir);if e!=nil{t.Fatal(e)}
 if _,e=claimMachine(c.StateDir);e==nil{t.Fatal("concurrent supervisor accepted")}
 f.Close()
 if _,e=claimMachine(c.StateDir);e==nil{t.Fatal("unclean restart accepted")}
 if e=os.Remove(filepath.Join(c.StateDir,machineMarker));e!=nil{t.Fatal(e)}
 child,e:=childConfig(c,11);if e!=nil{t.Fatal(e)}
 n,_,e:=load(child);if e!=nil||n.NodeID!=11||n.NativeMachineID!=0||n.StateDir==c.StateDir{t.Fatal("child isolation",e)}
}

func TestMachineChildPreservesWatchPreference(t *testing.T){
 _,c:=localSettings(t);c.NodeID=0;c.NativeMachineID=8
 off,on:=false,true
 for i,want:=range []*bool{nil,&off,&on}{
  c.Watch=want
  path,e:=childConfig(c,int64(20+i));if e!=nil{t.Fatal(e)}
  raw,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
  var child settings
  if e=json.Unmarshal(raw,&child);e!=nil{t.Fatal(e)}
  same:=child.Watch==nil&&want==nil||child.Watch!=nil&&want!=nil&&*child.Watch==*want
  if !same{t.Fatalf("watch preference not propagated: want %v got %v",want,child.Watch)}
  if want==nil&&bytes.Contains(raw,[]byte(`"watch"`)){t.Fatal("automatic preference was serialized as explicit")}
 }
}

func TestM6MachineSupervisorWire(t *testing.T){runMachineWire(t,false)}
func TestMachineSettlementIsolationWire(t *testing.T){runMachineWire(t,true)}

func runMachineWire(t *testing.T, inject bool){runMachineScenario(t,inject,0,2,false)}
func TestHAWatchOutageWire(t *testing.T){
 if os.Getenv("XSE_HA_LONG")!="1"{t.Skip("dedicated watch outage fixture")}
 runMachineScenario(t,false,70*time.Second,2,false)
}
func TestHAOutageWire(t *testing.T){
 if os.Getenv("XSE_HA_LONG")!="1"{t.Skip("dedicated long-run fixture")}
 runMachineScenario(t,false,5*time.Minute,2,false)
}
func TestHAFiveNodeWire(t *testing.T){runMachineScenario(t,true,0,5,false)}
func TestHASixteenNodeWire(t *testing.T){
 if os.Getenv("XSE_HA_LONG")!="1"{t.Skip("dedicated scale fixture")}
 runMachineScenario(t,true,0,16,false)
}
func TestHAWithdrawnReplayWire(t *testing.T){runMachineScenario(t,true,0,2,true)}
func runMachineScenario(t *testing.T, inject bool,outage time.Duration,count int,withdraw bool){
 runSupervisorScenario(t,inject,outage,count,withdraw,false)
}
func TestHASupervisorKillWire(t *testing.T){runSupervisorScenario(t,false,0,2,false,true)}
func TestCapacityRecoveryWire(t *testing.T){
 if os.Getenv("XSE_HA_LONG")!="1"{t.Skip("dedicated 507 fixture")}
 runSupervisorScenario(t,true,0,2,false,false,true)
}
func TestHALeaseUpgradeWire(t *testing.T){
 if os.Getenv("XSE_HA_LONG")!="1"{t.Skip("dedicated lease upgrade fixture")}
 runSupervisorScenario(t,false,0,2,false,false,false,true)
}
func runSupervisorScenario(t *testing.T, inject bool,outage time.Duration,count int,withdraw,crash bool,capacityTest ...bool){
 capacity:=len(capacityTest)>0&&capacityTest[0]
 leaseUpgrade:=len(capacityTest)>1&&capacityTest[1]
 var rejected string
 var restored time.Time
 expanded:=count>2||crash
 members:=make([]int64,count)
 for i:=range members{members[i]=11+int64(i)}
 binary:=os.Getenv("XSE_M6_TEST_BINARY")
 if binary==""{t.Skip("requires built executable")}
 path,c:=localSettings(t);c.NodeID=0;c.NativeMachineID=8;c.RefreshSeconds=15;c.SampleMilliseconds=5000
 const uuid="123e4567-e89b-42d3-a456-000000000001"
 key:=strings.Repeat("b",64);grant:=strings.Repeat("c",64)
 listeners:=map[int64]net.Listener{};ports:=map[int64]int{}
 for _,id:=range members{
  l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
  listeners[id]=l;ports[id]=l.Addr().(*net.TCPAddr).Port
 }
 for _,l:=range listeners{l.Close()}
 var mu sync.Mutex
 inventory:=members
 watchFault:=outage==70*time.Second
 dropped:=map[int64]bool{};refreshed:=map[int64]bool{}
 var unavailable bool
 attempts:=0;inventoryCalls:=0;snapshotCalls:=map[int64]int{}
 leaseFaultStart:=time.Time{};leaseFaultUntil:=time.Time{};inventoryRejected:=0;snapshotRejected:=map[int64]int{}
 inventoryRecovered:=false;snapshotRecovered:=map[int64]bool{}
 maintenance:=false;acknowledged:=false;loadSeen:=false
 totals:=map[int64][2]int64{};seen:=map[string]string{}
 panel:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(401);return}
  mu.Lock();defer mu.Unlock()
  if unavailable{w.WriteHeader(503);return}
  if leaseUpgrade&&(r.URL.Path=="/api/v2/server/snell/native/inventory"||r.URL.Path=="/api/v2/server/snell/native/snapshot")&&
   !leaseFaultStart.IsZero()&&!time.Now().Before(leaseFaultStart)&&time.Now().Before(leaseFaultUntil){
   if strings.HasSuffix(r.URL.Path,"/inventory"){inventoryRejected++}else{
    var q struct{NodeID int64 `json:"node_id"`}
    if json.NewDecoder(r.Body).Decode(&q)!=nil{t.Error("bad fault fixture snapshot")}
    snapshotRejected[q.NodeID]++
   }
   w.Header().Set("Retry-After","60");w.WriteHeader(503);return
  }
  switch r.URL.Path{
  case "/api/v2/server/snell/native/inventory":
   inventoryCalls++
   if leaseUpgrade&&!leaseFaultStart.IsZero()&&time.Now().After(leaseFaultUntil){inventoryRecovered=true}
   response:=map[string]any{"scope_id":1,"kind":"machine","native_machine_id":8,"nodes":inventory}
   if outage>0||withdraw&&attempts>=3||leaseUpgrade{response["lease_seconds"]=60}
   _=json.NewEncoder(w).Encode(response)
  case "/api/v2/server/snell/native/machine/runtime":
   var q struct{MachineID int64 `json:"machine_id"`;Runtime snell.MachineRuntime `json:"runtime"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||q.MachineID!=8||q.Runtime.MemoryTotal<=0||q.Runtime.DiskTotal<=0||q.Runtime.Children<0||q.Runtime.Children>len(members){w.WriteHeader(422);return}
   loadSeen=true
   _=json.NewEncoder(w).Encode(map[string]any{"scope_id":1,"machine_id":8,"observed_at":time.Now().Unix(),"report_interval":10,"cache_ttl":300})
  case "/api/v2/server/snell/native/maintenance/check":
   if !maintenance{_ = json.NewEncoder(w).Encode(map[string]any{"scope_id":1,"challenge":nil,"node_ids":[]int64{}});return}
   _ = json.NewEncoder(w).Encode(map[string]any{"scope_id":1,"challenge":strings.Repeat("d",32),"node_ids":[]int64{11,12}})
  case "/api/v2/server/snell/native/maintenance/ack":
   var q struct{Challenge string `json:"challenge"`;Nodes []snell.MaintenanceNodeProof `json:"nodes"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||q.Challenge!=strings.Repeat("d",32)||len(q.Nodes)!=2||
    q.Nodes[0].NodeID!=11||q.Nodes[1].NodeID!=12||totals[11]!=[2]int64{4,4}||totals[12]!=[2]int64{8,8}{
    w.WriteHeader(409);return
   }
   for _,n:=range q.Nodes{if n.PendingReports!=0||n.BlockedGrants!=0||n.CaptureSequence==0||len(n.Digest)!=64{w.WriteHeader(409);return}}
   acknowledged=true
   _=json.NewEncoder(w).Encode(map[string]any{"scope_id":1,"challenge":q.Challenge,"accepted":true})
  case "/api/v2/server/snell/native/watch":
   var id int64
   if _,err:=fmt.Sscan(r.URL.Query().Get("node_id"),&id);err!=nil||!watchFault||dropped[id]{w.WriteHeader(503);return}
   up:=websocket.Upgrader{}
   ws,err:=up.Upgrade(w,r,nil);if err!=nil{t.Error(err);return}
   defer ws.Close()
   if err=ws.WriteJSON(map[string]any{"event":"ready","scope_id":1,"node_id":id});err!=nil{t.Error(err);return}
   dropped[id]=true
  case "/api/v2/server/snell/native/snapshot":
   var q struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||!q.Billing{w.WriteHeader(400);return}
   snapshotCalls[q.NodeID]++
   if leaseUpgrade&&snapshotCalls[11]>=1&&snapshotCalls[12]>=1&&leaseFaultStart.IsZero(){
    leaseFaultStart=time.Now().Add(11*time.Second);leaseFaultUntil=leaseFaultStart.Add(8*time.Second)
   }
   if leaseUpgrade&&!leaseFaultStart.IsZero()&&time.Now().After(leaseFaultUntil){snapshotRecovered[q.NodeID]=true}
   allowed:=false;for _,id:=range inventory{if id==q.NodeID{allowed=true}}
   if !allowed{w.WriteHeader(404);return}
   if watchFault{w.Header().Set("X-Snell-Watch","1");if dropped[q.NodeID]{refreshed[q.NodeID]=true}}
   _=json.NewEncoder(w).Encode(snell.Snapshot{ScopeID:1,NodeID:q.NodeID,Nonce:q.Nonce,LeaseSeconds:60,
    Version:6,Mode:"default",Port:ports[q.NodeID],DerivationKey:key,Users:[]snell.SnapshotUser{{ID:1,UUID:uuid,GrantID:grant}}})
  case "/api/v2/server/snell/native/settle":
   var q struct{snell.TrafficReport;Isolate bool `json:"isolate"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||!q.Isolate||ports[q.NodeID]==0||q.Grants[1]!=grant{w.WriteHeader(400);return}
   digest,e:=snell.ReceiptDigest(q.TrafficReport);if e!=nil{w.WriteHeader(400);return}
   k:=fmt.Sprintf("%d/%s",q.NodeID,q.ReportID);status:="recorded"
   if capacity&&q.NodeID==11{
    attempts++
    if attempts==1{rejected=k+digest;restored=time.Now();w.WriteHeader(507);return}
    if attempts==2&&rejected!=k+digest{t.Error("507 changed report identity")}
   }
   if old,ok:=seen[k];ok{if old!=digest{w.WriteHeader(409);return};status="duplicate"}else{
    seen[k]=digest;n:=totals[q.NodeID]
    for _,row:=range q.Rows{n[0]+=row.Upload;n[1]+=row.Download}
    totals[q.NodeID]=n
   }
   if inject&&!capacity&&q.NodeID==11{
    attempts++
    // Commit once, then lose the initial ACK and both in-process retries.
    if withdraw&&attempts==3{inventory=[]int64{12}}
    if attempts<=3{w.WriteHeader(503);return}
    if withdraw&&attempts==4{
     mu.Unlock()
     assertReplayOwnership(t,c)
     mu.Lock()
    }
    if attempts==4&&status!="duplicate"{t.Error("restart changed report identity")}
    if attempts>4{digest=strings.Repeat("0",64)} // authenticated but invalid ACK
   }
   _=json.NewEncoder(w).Encode(snell.Receipt{NodeID:q.NodeID,ReportID:q.ReportID,Digest:digest,Status:status,Charged:true})
  default:w.WriteHeader(404)
  }
 }));defer panel.Close()
 c.PanelURL=panel.URL;c.CAFile=filepath.Join(filepath.Dir(path),"ca.pem")
 privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:panel.Certificate().Raw}))
 writeSettings(t,path,c)
 if expanded{
  if _,e:=childConfig(c,10);e!=nil{t.Fatal(e)}
 }
 ctx,cancel:=context.WithTimeout(context.Background(),outage+150*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,binary,"machine-run","--config",path)
 var output bytes.Buffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e:=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false
 defer func(){if !stopped{_ = cmd.Process.Kill();<-done}}()
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{conn,e:=target.Accept();if e!=nil{return};go func(){defer conn.Close();_,_=io.Copy(conn,conn)}()}}()
 firstPID:=map[int64]int{}
 wire:=func(id int64){
  t.Helper();var conn net.Conn
  for{
   if expanded{
    dir:=filepath.Join(c.StateDir,fmt.Sprintf("node-%d",id))
    obs,err:=snellconfig.ReadObservation(dir,c.ScopeID,id,time.Now())
    if err!=nil||!obs.Listener||obs.Users!=1||obs.Port!=ports[id]{
     select{case <-ctx.Done():t.Fatal("node never became ready",id);case <-time.After(20*time.Millisecond):continue}
    }
    if prior:=firstPID[id];prior!=0&&id!=11&&prior!=obs.PID{t.Fatal("healthy PID changed",id)}
    firstPID[id]=obs.PID
   }
   conn,e=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[id])),200*time.Millisecond)
   if e==nil{break}
   select{case <-ctx.Done():t.Fatal("machine listener unavailable",id);case <-time.After(100*time.Millisecond):}
  }
  defer conn.Close();_ = conn.SetDeadline(time.Now().Add(5*time.Second))
  psk,e:=snell.IndependentPSK(id,1,uuid,key);if e!=nil{t.Fatal(e)}
  client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
  stream,e:=client.DialConn(conn,M.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal(e)};defer stream.Close()
  if _,e=stream.Write([]byte("ping"));e!=nil{t.Fatal(e)}
  b:=make([]byte,4);if _,e=io.ReadFull(stream,b);e!=nil||string(b)!="ping"{t.Fatal("wire echo",id,e)}
 }
 healthy:=func(){for _,id:=range members[1:]{wire(id)}}
 wire(11);healthy()
 if crash{
  if err:=cmd.Process.Kill();err!=nil{t.Fatal(err)}
  err:=<-done;stopped=true
  if err==nil||cmd.ProcessState.Sys().(syscall.WaitStatus).Signal()!=syscall.SIGKILL{t.Fatal("supervisor survived")}
  deadline:=time.Now().Add(30*time.Second)
  for _,id:=range members{
   dir:=filepath.Join(c.StateDir,fmt.Sprintf("node-%d",id))
   lock,err:=os.OpenFile(filepath.Join(dir,".accounting.lock"),os.O_RDWR,0)
   if err!=nil{t.Fatal(err)}
   defer lock.Close()
   for {
    data,err:=os.ReadFile(fmt.Sprintf("/proc/%d/status",firstPID[id]))
    dead:=os.IsNotExist(err)||bytes.Contains(data,[]byte("State:\tZ"))
    if dead&&syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB)==nil{break}
    if time.Now().After(deadline){t.Fatal("orphan process or accounting writer",id)}
    time.Sleep(50*time.Millisecond)
   }
   if conn,err:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[id])),time.Second);err==nil{conn.Close();t.Fatal("orphan listener",id)}
   summary,err:=machineRecoverySummary(dir,c.PanelURL,c.ScopeID,id)
   if err!=nil||summary.Phase!="clean"||summary.PendingReports!=0{t.Fatal("missing final proof",id,err)}
   if err=lock.Close();err!=nil{t.Fatal(err)}
  }
  marker:=filepath.Join(c.StateDir,machineMarker)
  before,err:=os.ReadFile(marker);if err!=nil{t.Fatal(err)}
  retryCtx,stop:=context.WithTimeout(ctx,5*time.Second);defer stop()
  retry:=exec.CommandContext(retryCtx,binary,"machine-run","--config",path)
  if err=retry.Run();err==nil||retryCtx.Err()!=nil{t.Fatal("restart not promptly rejected")}
  after,err:=os.ReadFile(marker)
  if err!=nil||!bytes.Equal(before,after){t.Fatal("global evidence changed")}
  mu.Lock();defer mu.Unlock()
  for _,id:=range members{if totals[id]!=[2]int64{4,4}{t.Fatal("final debit mismatch",id)}}
  t.Log("SIGKILL: both children exited, writers released, listeners closed, final debits exact, global marker blocked restart")
  return
 }
 if outage>0{
  if watchFault{
   until:=time.Now().Add(50*time.Second)
   for{
    mu.Lock();ok:=refreshed[11]&&refreshed[12]&&totals[11]==[2]int64{4,4}&&totals[12]==[2]int64{4,4};mu.Unlock()
    if ok{break}
    if time.Now().After(until){t.Fatal("missing HTTPS refresh and debit after WSS disconnect")}
    time.Sleep(100*time.Millisecond)
   }
   t.Log("both WSS streams dropped, subsequent HTTPS snapshots and initial debits verified")
  }
  mu.Lock();unavailable=true;mu.Unlock()
  started:=time.Now()
  for _,sec:=range []int{10,30}{
   time.Sleep(time.Until(started.Add(time.Duration(sec)*time.Second)))
   for _,id:=range []int64{11,12}{
    conn,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[id])),time.Second)
    if e!=nil{t.Fatal("short outage dropped listener",id,sec)};conn.Close();wire(id)
   }
   t.Log("authenticated echo during outage",sec)
  }
  time.Sleep(time.Until(started.Add(62*time.Second)))
  for _,port:=range ports{
   if conn,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),time.Second);e==nil{conn.Close();t.Fatal("expired listener")}
  }
  time.Sleep(time.Until(started.Add(outage)))
  mu.Lock();unavailable=false;mu.Unlock()
  restored:=time.Now();wire(11);wire(12)
  t.Log("both resumed after",time.Since(restored))
  if time.Since(restored)>120*time.Second{t.Fatal("slow recovery")}
  if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
  e=<-done;stopped=true
  if e!=nil{t.Fatal("shutdown",e)}
  mu.Lock();defer mu.Unlock()
  for _,id:=range []int64{11,12}{
   if totals[id]!=[2]int64{16,16}{t.Fatal("debit mismatch",id,totals[id])}
   summary,e:=machineRecoverySummary(filepath.Join(c.StateDir,fmt.Sprintf("node-%d",id)),c.PanelURL,c.ScopeID,id)
   if e!=nil||summary.PendingReports!=0||summary.Phase!="clean"{t.Fatal("not clean",id,e)}
  }
  return
 }
 if leaseUpgrade{
  deadline:=time.Now().Add(31*time.Second)
  for{
   mu.Lock();ok:=inventoryRecovered&&snapshotRecovered[11]&&snapshotRecovered[12]&&totals[11]==[2]int64{4,4}&&totals[12]==[2]int64{4,4};mu.Unlock()
   if ok{break}
   if time.Now().After(deadline){t.Fatal("lease refresh did not recover inventory and snapshots")}
   time.Sleep(100*time.Millisecond)
  }
  wire(11);healthy()
  if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
  e=<-done;stopped=true
  if e!=nil{t.Fatal("shutdown",e,output.String())}
  mu.Lock();defer mu.Unlock()
  if totals[11]!=[2]int64{8,8}||totals[12]!=[2]int64{8,8}{t.Fatal("healthy debit mismatch",totals)}
  if inventoryRejected==0||snapshotRejected[11]==0||snapshotRejected[12]==0{t.Fatal("missing fault injection",inventoryRejected,snapshotRejected)}
  for _,id:=range members{if strings.Count(output.String(),fmt.Sprintf("node %d started",id))!=1{t.Fatal("child restarted",id)}}
  if _,e=os.Stat(filepath.Join(c.StateDir,machineMarker));!os.IsNotExist(e){t.Fatal("clean marker retained",e)}
  t.Log("PASS 60-second lease survived Retry-After 60 inventory/snapshot outage; both refreshed and sibling stayed healthy")
  return
 }
 if inject{
  waitFor:=func(label string,ok func()bool){
   t.Helper()
   for{
    mu.Lock();ready:=ok();mu.Unlock()
    if ready{return}
    select{case <-ctx.Done():t.Fatal(label);case <-time.After(100*time.Millisecond):}
   }
  }
  if capacity{
   waitFor("no 507",func()bool{return attempts==1})
   healthy()
   waitFor("no 507 replay",func()bool{return attempts>=2})
   wire(11);healthy()
   elapsed:=time.Since(restored)
   if elapsed>120*time.Second{t.Fatal("capacity recovery too slow",elapsed)}
   waitFor("accounting after capacity",func()bool{return totals[11]==[2]int64{8,8}&&totals[12]==[2]int64{12,12}})
   // Do not race TempDir cleanup with orphaned writers after a forced kill.
   if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
   e=<-done;stopped=true
   if e!=nil{t.Fatal("capacity shutdown",e)}
   for _,id:=range members{
    summary,err:=machineRecoverySummary(filepath.Join(c.StateDir,fmt.Sprintf("node-%d",id)),c.PanelURL,c.ScopeID,id)
    if err!=nil||summary.PendingReports!=0||summary.Phase!="clean"{t.Fatal("capacity checkpoint",id,err)}
   }
   t.Log("507 original replay and authenticated traffic recovered",elapsed)
   return
  }
  waitFor("retry budget",func()bool{return attempts>=3})
  down:=func()bool{
   conn,err:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[11])),200*time.Millisecond)
   if err!=nil{return true};conn.Close();return false
  }
  waitFor("failed child still serving",down)
  healthy()
  waitFor("no durable replay",func()bool{return attempts>=4})
  if withdraw{
   waitFor("no subsequent inventory",func()bool{return inventoryCalls>=3})
   if !down(){t.Fatal("withdrawn listener resumed")}
   healthy()
   if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
   e=<-done;stopped=true
   if e!=nil{t.Fatal("shutdown",e)}
   state,e:=machineRecoverySummary(filepath.Join(c.StateDir,"node-11"),c.PanelURL,c.ScopeID,11)
   if e!=nil||state.PendingReports!=0||state.Phase!="clean"{t.Fatal("withdrawn checkpoint",e,state.Phase)}
   mu.Lock();defer mu.Unlock()
   if attempts!=4||totals[11]!=[2]int64{4,4}||totals[12]!=[2]int64{12,12}||strings.Count(output.String(),"node 11 started")!=1{t.Fatal("duplicate debit or re-admission")}
   t.Log("PASS withdrawn ledger replayed once without listener or sibling interruption")
   return
  }
  wire(11)
  waitFor("no invalid ACK",func()bool{return attempts>=5})
  waitFor("rejected child still serving",down)
  healthy()
  waitFor("fresh inventory after rejection",func()bool{return inventoryCalls>=3})
  time.Sleep(time.Second)
  if !down(){t.Fatal("permanent failure restarted")}
  healthy()
  if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
  e=<-done;stopped=true
  if e==nil||ctx.Err()!=nil{t.Fatal("unsafe shutdown reported clean or timed out")}
  if _,e=os.Stat(filepath.Join(c.StateDir,machineMarker));e!=nil{t.Fatal("lost recovery marker")}
  state,e:=machineRecoverySummary(filepath.Join(c.StateDir,"node-11"),c.PanelURL,c.ScopeID,11)
  if e!=nil||state.PendingReports!=1{t.Fatal("lost disputed report",e)}
  mu.Lock();defer mu.Unlock()
  if attempts!=5||totals[11]!=[2]int64{8,8}||totals[12]!=[2]int64{16,16}{t.Fatal("retry or debit count",attempts,totals)}
  for _,event:=range []string{"settlement retry_http","settlement exhausted","settlement deferred","settlement rejected","isolated reason=settlement_rejected"}{
   if !strings.Contains(output.String(),event){t.Fatal("missing diagnostic",event,output.String())}
  }
  if strings.Count(output.String(),"node 12 started")!=1||strings.Contains(output.String(),grant)||strings.Contains(output.String(),key){t.Fatal("sibling restarted or secret logged")}
  if expanded{
   for _,id:=range members[1:]{
    if totals[id]!=[2]int64{16,16}||strings.Count(output.String(),fmt.Sprintf("node %d started",id))!=1{t.Fatal("sibling interrupted",id)}
   }
   if strings.Contains(output.String(),"node 10 started"){t.Fatal("historical node admitted")}
   t.Logf("PASS %d healthy siblings each served 4 echoes and settled 16/16, historical node excluded",len(members)-1)
  }
  t.Log("PASS lost ACK x3, original FIFO replay, uninterrupted sibling, bad receipt quarantine and retained marker")
  return
 }
 mu.Lock();inventory=[]int64{12};mu.Unlock()
 for{
  conn,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(ports[11])),200*time.Millisecond)
  if e!=nil{break};conn.Close()
  select{case <-ctx.Done():t.Fatal("removed listener retained");case <-time.After(100*time.Millisecond):}
 }
 wire(12)
 mu.Lock();inventory=[]int64{};maintenance=true;mu.Unlock()
 for{
  mu.Lock();ok:=acknowledged;mu.Unlock()
  if ok{break}
  select{case <-ctx.Done():t.Fatal("clean maintenance proof not acknowledged");case <-time.After(100*time.Millisecond):}
 }
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{case e=<-done:stopped=true;if e!=nil{t.Fatal("machine stop",e,output.String())};case <-ctx.Done():t.Fatal("machine stop timeout")}
 mu.Lock();defer mu.Unlock()
 if !loadSeen{t.Fatal("Machine load was never reported")}
 if totals[11]!=[2]int64{4,4}||totals[12]!=[2]int64{8,8}{t.Fatal("separate node accounting",totals)}
 if _,e=os.Stat(filepath.Join(c.StateDir,machineMarker));!os.IsNotExist(e){t.Fatal("clean marker retained",e)}
 for _,id:=range []int64{11,12}{
  if _,e=os.Stat(filepath.Join(c.StateDir,fmt.Sprintf("node-%d",id),"traffic-state.json"));e!=nil{t.Fatal("accounting not retained",e)}
 }
 if strings.Contains(output.String(),key)||strings.Contains(output.String(),strings.Repeat("a",64)){t.Fatal("credential leaked")}
 t.Log("PASS real two-node supervisor wire, independent settlement, removal and clean stop")
}

func TestMachineModeEnforcesBoundedControlProfile(t *testing.T){
 path,c:=localSettings(t);c.NodeID=0;c.NativeMachineID=8
 c.RefreshSeconds=2;c.SampleMilliseconds=100
 writeSettings(t,path,c)
 if _,_,e:=loadMode(path,true);e==nil{t.Fatal("unsafe high-frequency Machine profile accepted")}
 c.RefreshSeconds=15;c.SampleMilliseconds=5000;writeSettings(t,path,c)
 if _,_,e:=loadMode(path,true);e!=nil{t.Fatal("bounded Machine profile rejected",e)}
 c.RefreshSeconds=15;c.SampleMilliseconds=4999;writeSettings(t,path,c)
 if _,_,e:=loadMode(path,true);e==nil{t.Fatal("sub-five-second Machine accounting accepted")}
}

// Called by the TLS fixture before delivering the replay ACK. The writer is
// in another process and must remain exclusive throughout this interval.
func assertReplayOwnership(t *testing.T, c settings) {
 t.Helper()
 lock,err:=os.OpenFile(filepath.Join(c.StateDir,"node-11",".accounting.lock"),os.O_RDWR,0)
 if err!=nil{t.Error(err);return}
 defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=syscall.EWOULDBLOCK{
  t.Error("replay writer lock not held",err);return
 }
 if os.Geteuid()!=0{return} // the control socket accepts root clients only
 results:=make(chan string,8)
 for i:=0;i<8;i++{
  go func(){
   conn,err:=net.DialTimeout("unix",filepath.Join(c.StateDir,".recovery.sock"),time.Second)
   if err!=nil{results<-"";return}
   defer conn.Close()
   conn.SetDeadline(time.Now().Add(3*time.Second))
   var rows []recoveryRow
   if json.NewEncoder(conn).Encode(recoveryRequest{Scope:c.ScopeID,Machine:c.NativeMachineID,Node:11,Action:"replay"})!=nil||
    json.NewDecoder(conn).Decode(&rows)!=nil||len(rows)!=1||rows[0].Node!=11||rows[0].Pending!=1||rows[0].Status!="running"{
    results<-"";return
   }
   results<-rows[0].Task
  }()
 }
 task:=<-results
 if task==""{t.Error("no active replay task");return}
 for i:=1;i<8;i++{if <-results!=task{t.Error("duplicate replay task");return}}
 t.Log("8 concurrent socket requests shared one active replay task; second writer excluded")
}

//go:build xboard_snell_preview && linux

package singbox

import (
 "bytes"
 "context"
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/http/httputil"
 "net/url"
 "os"
 "path/filepath"
 "sync/atomic"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

// Only an isolated CI fixture may invoke this test. Two actual local
// Snell runtimes use independent accounting directories and the real
// Laravel reservation service; the TLS reverse proxy adds no fake data.
func TestSnellPreviewM53LaravelQuotaUAT(t *testing.T){
 if os.Getenv("XSE_QUOTA_HTTP_CI")!="1"{t.Skip("requires isolated Laravel quota fixture")}
 path:=os.Getenv("XSE_HTTP_FIXTURE")
 if os.Getenv("GITHUB_ACTIONS")!="true"||os.Getenv("XSE_HTTP_CI")!="1"||!filepath.IsAbs(path)||filepath.Dir(path)!=os.Getenv("RUNNER_TEMP"){t.Fatal("not an isolated CI fixture")}
 st,e:=os.Lstat(path);if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>4096{t.Fatal("unsafe fixture")}
 raw,e:=os.ReadFile(path);if e!=nil{t.Fatal("fixture read")}
 var f struct{ScopeTokens []string `json:"scope_tokens"`;AdminToken string `json:"admin_token"`}
 if json.Unmarshal(raw,&f)!=nil||len(f.ScopeTokens)!=2||len(f.ScopeTokens[0])!=64||len(f.ScopeTokens[1])!=64||f.ScopeTokens[0]==f.ScopeTokens[1]||f.AdminToken==""{t.Fatal("invalid fixture")}
 upstream,_:=url.Parse("http://127.0.0.1:18082")
 proxy:=httputil.NewSingleHostReverseProxy(upstream)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 proxy.Transport=transport;defer transport.CloseIdleConnections()
 var holdSecond,withheld,dropHandoffACK atomic.Bool
 var handoffResponses atomic.Int32
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  // Let the real Laravel transaction commit, then deliberately lose the
  // first three successful handoff ACKs. A later process must replay the
  // same durable intent and receive the panel's idempotent duplicate ACK.
  if dropHandoffACK.Load()&&r.URL.Path=="/api/v2/server/snell/native/quota/handoff"&&
   r.Header.Get("Authorization")=="Bearer "+f.ScopeTokens[0]{
   recorder:=httptest.NewRecorder()
   proxy.ServeHTTP(recorder,r)
   if recorder.Code>=200&&recorder.Code<300&&handoffResponses.Add(1)<=3{
    w.WriteHeader(http.StatusServiceUnavailable);return
   }
   for key,values:=range recorder.Header(){for _,value:=range values{w.Header().Add(key,value)}}
   w.WriteHeader(recorder.Code)
   _,_=w.Write(recorder.Body.Bytes())
   return
  }
  // Fault injection applies only to the disposable CI second scope's
  // drain ACK; the actual Laravel accounting responses are untouched.
  if holdSecond.Load()&&r.URL.Path=="/api/v2/server/snell/native/drain/ack"&&r.Header.Get("Authorization")=="Bearer "+f.ScopeTokens[1]{
   withheld.Store(true);w.WriteHeader(http.StatusServiceUnavailable);return
  }
  proxy.ServeHTTP(w,r)
 }));defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
 boxes:=make([]*SingBox,2)
 clients:=make([]*snellcfg.ControlClient,2)
 done:=make([]chan error,2)
 dirs:=make([]string,2)
 stops:=make([]context.CancelFunc,2)
 startNode:=func(i int){
  t.Helper()
  boxes[i]=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
  run,stop:=context.WithCancel(ctx);stops[i]=stop
  ch:=make(chan error,1);done[i]=ch
  box,client,dir:=boxes[i],clients[i],dirs[i]
  go func(){ch<-box.RunM5AccountingLocal(run,client,dir,time.Second,100*time.Millisecond,true)}()
 }
 stopNode:=func(i int)error{
  if stops[i]==nil{return nil}
  stops[i]();stops[i]=nil
  select{
  case e:=<-done[i]:
   // Do not accept a joined accounting/flush failure merely because it
   // also contains context.Canceled.
   if e==nil||e.Error()!=context.Canceled.Error(){return errors.New("node stop did not prove a clean shutdown: "+fmt.Sprint(e))}
   return nil
  case <-time.After(8*time.Second):return errors.New("node did not stop")
  }
 }
 for i:=range boxes{
  c,e:=snellcfg.NewControlClientWithRoots(server.URL,f.ScopeTokens[i],int64(4+i),int64(14+i),roots);if e!=nil{t.Fatal(e)}
  clients[i]=c.QuotaReservationPreview()
  dirs[i]=t.TempDir();if e=os.Chmod(dirs[i],0700);e!=nil{t.Fatal(e)}
  startNode(i)
  defer func(i int){if e:=stopNode(i);e!=nil{t.Errorf("node %d: %v",i,e)}}(i)
  if i==0{deadline:=time.Now().Add(8*time.Second);for !boxes[0].IsRunning(){if time.Now().After(deadline){t.Fatal("first node not started")};time.Sleep(50*time.Millisecond)}}
 }
 wait:=func(label string,f func()bool){t.Helper();deadline:=time.Now().Add(8*time.Second);for !f(){if time.Now().After(deadline){t.Fatal(label)};time.Sleep(50*time.Millisecond)}}
 user:=func(i,id int)(string,string,int64,int){
  s:=boxes[i];s.mu.RLock();defer s.mu.RUnlock()
  for _,u:=range s.users{if u.ID==id&&s.nodeConfig!=nil{return u.UUID,s.nodeConfig.SnellPreview.DerivationKey,u.SnellQuotaRawLimit,u.SnellAccountingSlot}}
  return "","",0,0
 }
 // Start order determines which rate gets the first 40-byte allocation.
 // A deterministic fixture requires node 14 to reserve before node 15.
 wait("two real quota nodes not started",func()bool{return boxes[0].IsRunning()&&boxes[1].IsRunning()})
 _,_,limA,slotA:=user(0,6);_,_,limB,slotB:=user(1,6)
 if limA!=40||limB!=25||slotA==0||slotB==0{t.Fatalf("unexpected weighted quotas: %d %d",limA,limB)}
 _,_,otherLimit,slotOther:=user(0,7);if otherLimit!=40||slotOther==0{t.Fatal("missing unaffected user")}
 // A separately opened accounting directory gets a distinct instance
 // and must not acquire either already-owned ceiling on this node.
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 duplicate,e:=snellcfg.OpenAccountingReporter(clients[0],dir);if e!=nil{t.Fatal(e)}
 defer duplicate.Close()
 if e=duplicate.Begin(ctx);e!=nil{t.Fatal(e)}
 second,e:=duplicate.QuotaControlForRun();if e!=nil{t.Fatal(e)}
 snapshot,e:=second.Fetch(ctx);if e!=nil||len(snapshot.Users)!=0{t.Fatal("duplicate process received original reservation",e)}
 legacy,e:=snellcfg.NewControlClientWithRoots(server.URL,f.ScopeTokens[0],4,14,roots);if e!=nil{t.Fatal(e)}
 old,e:=legacy.ResetDrainPreview().Fetch(ctx);if e!=nil||len(old.Users)!=0{t.Fatal("legacy client received reserved users",e)}
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 packet,e:=net.ListenPacket("udp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer packet.Close()
 go func(){b:=make([]byte,4096);for{n,a,e:=packet.ReadFrom(b);if e!=nil{return};_,_=packet.WriteTo(append([]byte("reply:"),b[:n]...),a)}}()
 sink,e:=net.ListenPacket("udp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer sink.Close()
 // Cache the original credentials so exhaustion tests really attempt a
 // reconnect after the server no longer advertises the exhausted grant.
 type identity struct{uuid,key string}
 ids:=map[[2]int]identity{}
 for i:=range boxes{for _,uid:=range []int{6,7}{u,k,_,_:=user(i,uid);if u==""||k==""{t.Fatal("missing credentials")};ids[[2]int{i,uid}]=identity{u,k}}}
 method:=func(i,uid int)*snellv6.Client{
  v:=ids[[2]int{i,uid}]
  key,e:=snellcfg.IndependentPSK(int64(14+i),int64(uid),v.uuid,v.key);if e!=nil{t.Fatal(e)}
  c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)};return c
 }
 dialRaw:=func(i int)net.Conn{
  c,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(24014+i)),2*time.Second);if e!=nil{t.Fatal(e)}
  _=c.SetDeadline(time.Now().Add(2*time.Second));t.Cleanup(func(){_ = c.Close()});return c
 }
 echo:=func(i,uid int,payload string)error{
  c,e:=method(i,uid).DialConn(dialRaw(i),singM.ParseSocksaddr(target.Addr().String()));if e!=nil{return e};defer c.Close()
  if _,e=c.Write([]byte(payload));e!=nil{return e}
  out:=make([]byte,len(payload));if _,e=io.ReadFull(c,out);e!=nil{return e}
  if string(out)!=payload{return errors.New("echo mismatch")};return nil
 }
 udpEcho:=func(i int){
  c,e:=method(i,6).DialPacketConn(dialRaw(i));if e!=nil{t.Fatal(e)};defer c.Close()
  if n,e:=c.WriteTo([]byte("abc"),packet.LocalAddr());e!=nil||n!=3{t.Fatal("UDP upload",e)}
  var out [32]byte;n,_,e:=c.ReadFrom(out[:]);if e!=nil||string(out[:n])!="reply:abc"{t.Fatal("UDP echo",e)}
 }
 if e=echo(0,6,"ping");e!=nil{t.Fatal(e)}
 // Perform a real orderly restart after eight accepted bytes. Retain a
 // copy of the clean checkpoint to test single-use SQL ownership.
 if e=stopNode(0);e!=nil{t.Fatal(e)}
 clean,e:=os.ReadFile(filepath.Join(dirs[0],"traffic-state.json"));if e!=nil{t.Fatal("clean checkpoint read")}
 copiedDir:=t.TempDir();if e=os.Chmod(copiedDir,0700);e!=nil{t.Fatal(e)}
 if e=os.WriteFile(filepath.Join(copiedDir,"traffic-state.json"),clean,0600);e!=nil{t.Fatal(e)}
 dropHandoffACK.Store(true)
 startNode(0)
 // The panel commits the first handoff and returns 200, but the proxy hides
 // all three retry ACKs. The node must stop with the original intent intact.
 select{
 case runErr:=<-done[0]:
  if runErr==nil||runErr.Error()==context.Canceled.Error(){t.Fatal("lost-ACK restart unexpectedly stayed healthy")}
  stops[0]=nil
 case <-time.After(12*time.Second):
  t.Fatal("lost-ACK node did not stop after bounded retries")
 }
 if handoffResponses.Load()!=3{t.Fatalf("expected three committed-but-unacknowledged handoffs, got %d",handoffResponses.Load())}
 rawIntent,e:=os.ReadFile(filepath.Join(dirs[0],"traffic-state.json"));if e!=nil{t.Fatal(e)}
 var pending struct{
  QuotaInstance string `json:"quota_instance"`
  Handoff *struct{From string `json:"from_instance"`;To string `json:"to_instance"`;Digest string `json:"digest"`;Accepted bool `json:"accepted"`} `json:"quota_handoff"`
 }
 if json.Unmarshal(rawIntent,&pending)!=nil||pending.Handoff==nil||pending.Handoff.Accepted||
  pending.Handoff.To!=pending.QuotaInstance||pending.Handoff.From==pending.Handoff.To||len(pending.Handoff.Digest)!=64{
  t.Fatal("lost-ACK restart did not retain exact durable handoff intent")
 }
 dropHandoffACK.Store(false)
 startNode(0)
 wait("real Laravel lost-ACK replay did not restore allowance",func()bool{
  if !boxes[0].IsRunning(){return false}
  s:=boxes[0];s.mu.RLock();defer s.mu.RUnlock()
  for _,u:=range s.users{if u.ID==6{return u.SnellQuotaRawLimit==40&&u.SnellQuotaBaseUsed==8}}
  return false
 })
 rawAccepted,e:=os.ReadFile(filepath.Join(dirs[0],"traffic-state.json"));if e!=nil{t.Fatal(e)}
 var accepted struct{QuotaInstance string `json:"quota_instance"`;Handoff *struct{To string `json:"to_instance"`;Accepted bool `json:"accepted"`} `json:"quota_handoff"`}
 if json.Unmarshal(rawAccepted,&accepted)!=nil||accepted.Handoff==nil||!accepted.Handoff.Accepted||
  accepted.Handoff.To!=pending.Handoff.To||accepted.QuotaInstance!=pending.QuotaInstance{
  t.Fatal("real Laravel duplicate ACK did not persist the same accepted handoff")
 }
 _,_,_,slotA=user(0,6);_,_,_,slotOther=user(0,7)
 if !boxes[1].IsRunning(){t.Fatal("healthy second node stopped")}
 copied,e:=snellcfg.OpenAccountingReporter(clients[0],copiedDir);if e!=nil{t.Fatal(e)}
 defer copied.Close()
 if e=copied.Begin(ctx);e!=nil{t.Fatal(e)}
 if _,e=copied.ResumeQuotaControl(ctx);e==nil{t.Fatal("copied clean checkpoint reused SQL owner")}
 _=copied.Close()
 t.Log("PASS real orderly restart retains spent allowance; copied checkpoint cannot take ownership twice")
 udpEcho(0)
 if e=echo(0,6,"0123456789");e!=nil{t.Fatal(e)} // node A 17 up + 23 down
 if e=echo(1,6,"ping");e!=nil{t.Fatal(e)};udpEcho(1)
 if e=echo(1,6,"ok");e!=nil{t.Fatal(e)}
 last,e:=method(1,6).DialPacketConn(dialRaw(1));if e!=nil{t.Fatal(e)};defer last.Close()
 if n,e:=last.WriteTo([]byte("x"),sink.LocalAddr());n!=1||e!=nil{t.Fatal("final UDP byte",e)}
 _=sink.SetReadDeadline(time.Now().Add(2*time.Second));var lastByte [1]byte
 if n,_,e:=sink.ReadFrom(lastByte[:]);n!=1||e!=nil||lastByte[0]!='x'{t.Fatal("last permitted byte not forwarded",e)}
 wait("real wire usage did not reach exact ceilings",func()bool{
  a,_,_:=boxes[0].connTrackerSafe().GetUserTraffic()
  b,_,_:=boxes[1].connTrackerSafe().GetUserTraffic()
  return a[slotA]==[2]int64{13,19}&&b[slotB]==[2]int64{10,15}
 })
 if e=echo(0,6,"ping");e==nil{t.Fatal("node A exceeded reservation")}
 if e=echo(1,6,"ping");e==nil{t.Fatal("node B exceeded reservation")}
 if e=echo(0,7,"ping");e!=nil{t.Fatal("unrelated quota user interrupted",e)}
 wait("same grant did not receive a monotonic topup",func()bool{_,_,lim,slot:=user(0,7);return slot==slotOther&&lim==48})
 if !boxes[0].IsRunning()||!boxes[1].IsRunning(){t.Fatal("quota exhaustion stopped a node")}
 t.Log("PASS two real Snell TCP/UDP nodes honor globally weighted reservations")
 // Exercise the very same real runtimes through the native reset barrier.
 // Wait until final old reports are reflected in snapshots and both
 // exhausted grants have been removed from the authorization list.
 wait("exhausted grants not removed",func()bool{_,_,_,a:=user(0,6);_,_,_,b:=user(1,6);return a==0&&b==0})
 admin:=server.Client();admin.Timeout=5*time.Second
 admin.CheckRedirect=func(*http.Request,[]*http.Request)error{return errors.New("forbid redirects")}
 type resetState struct{Status string `json:"status"`;Pending bool `json:"pending"`;Remaining int `json:"remaining"`}
 callAdmin:=func(route string,body []byte,expected int)resetState{
  t.Helper()
  verb:=http.MethodGet;if body!=nil{verb=http.MethodPost}
  req,e:=http.NewRequestWithContext(ctx,verb,server.URL+"/api/v2/xse-ci-admin/"+route,bytes.NewReader(body));if e!=nil{t.Fatal(e)}
  req.Header.Set("Authorization","Bearer "+f.AdminToken);req.Header.Set("Accept","application/json");req.Header.Set("Content-Type","application/json")
  res,e:=admin.Do(req);if e!=nil{t.Fatal("admin request",e)};defer res.Body.Close()
  if res.StatusCode!=expected{t.Fatalf("admin route %s status %d expected %d",route,res.StatusCode,expected)}
  var out resetState
  if e=json.NewDecoder(io.LimitReader(res.Body,1048576)).Decode(&out);e!=nil{t.Fatal("invalid admin response",e)}
  return out
 }
 resetBody:=[]byte("{\"user_id\":6,\"reason\":\"real quota drain fixture\"}")
 status:=func()resetState{return callAdmin("snell/native/reset/status?user_id=6",nil,200)}
 holdSecond.Store(true)
 if callAdmin("traffic-reset/reset-user",resetBody,409).Status!="reset_pending"{t.Fatal("native reset did not defer")}
 wait("first actual runtime ACK or delayed second ACK missing",func()bool{x:=status();return x.Pending&&x.Remaining==1&&withheld.Load()})
 if callAdmin("traffic-reset/reset-user",resetBody,409).Status!="reset_pending"{t.Fatal("offline second runtime bypassed")}
 // The unaffected user can still use its topped-up allowance during drain.
 if e=echo(0,7,"ping");e!=nil{t.Fatal("topup user interrupted by reset",e)}
 // Stop the second process after its final drain proof is durable but its
 // ACK is still withheld. A clean shutdown must preserve the proof and the
 // blocked grant in the same checkpoint as the final quota usage.
 if e=stopNode(1);e!=nil{t.Fatal("second node clean stop during pending reset",e)}
 rawDrain,e:=os.ReadFile(filepath.Join(dirs[1],"traffic-state.json"));if e!=nil{t.Fatal("persisted drain checkpoint",e)}
 var drainCheckpoint struct{
  QuotaClean bool `json:"quota_clean"`
  Blocked map[string]int64 `json:"blocked_grants"`
  DrainProofs map[string]int64 `json:"drain_proofs"`
 }
 if json.Unmarshal(rawDrain,&drainCheckpoint)!=nil||!drainCheckpoint.QuotaClean{
  t.Fatal("reset drain checkpoint was not clean and durable")
 }
 durableProof:=false
 for grant,uid:=range drainCheckpoint.DrainProofs{
  if uid==6&&drainCheckpoint.Blocked[grant]==6{durableProof=true}
 }
 if !durableProof{t.Fatalf("reset drain proof was not preserved with its blocked grant: quota_clean=%t blocked=%v drain_proofs=%v", drainCheckpoint.QuotaClean, drainCheckpoint.Blocked, drainCheckpoint.DrainProofs)}
 if x:=status();!x.Pending||x.Remaining!=1{t.Fatal("withheld node unexpectedly ACKed before restart",x)}
 // Restart from the exact same state directory. The new process must finish
 // its quota owner handoff, retain the old blocked grant and reuse the
 // fsynced drain proof instead of requiring a live old counter slot.
 holdSecond.Store(false)
 startNode(1)
 wait("restarted second runtime did not recover its durable reset proof",func()bool{
  x:=status();_,_,limit,slot:=user(1,6)
  return boxes[1].IsRunning()&&x.Pending&&x.Remaining==0&&limit==0&&slot==0
 })
 if e=echo(0,7,"ping");e!=nil{t.Fatal("topup user interrupted by recovered reset",e)}
 callAdmin("traffic-reset/reset-user",resetBody,200)
 if status().Pending{t.Fatal("completed native reset still pending")}
 wait("new quota generation not authorized",func()bool{
  _,_,a,x:=user(0,6);_,_,b,y:=user(1,6)
  return x>0&&y>0&&x!=slotA&&y!=slotB&&a>=8&&b>=8
 })
 if e=echo(0,6,"ping");e!=nil{t.Fatal("new A quota",e)}
 if e=echo(1,6,"ping");e!=nil{t.Fatal("new B quota",e)}
 if !boxes[0].IsRunning()||!boxes[1].IsRunning(){t.Fatal("reset stopped a node")}
 // Ordered shutdown flushes any last counters to the actual Laravel
 // receipt transaction. PHP independently verifies both generations.
 t.Log("PASS real two-node reset waits for all ACKs, releases old quota and admits new generation")
}

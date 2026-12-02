//go:build xboard_snell_preview && linux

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
 "net/http/httputil"
 "net/url"
 "os"
 "path/filepath"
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
 var f struct{ScopeTokens []string `json:"scope_tokens"`}
 if json.Unmarshal(raw,&f)!=nil||len(f.ScopeTokens)!=2||len(f.ScopeTokens[0])!=64||len(f.ScopeTokens[1])!=64||f.ScopeTokens[0]==f.ScopeTokens[1]{t.Fatal("invalid fixture")}
 upstream,_:=url.Parse("http://127.0.0.1:18082")
 proxy:=httputil.NewSingleHostReverseProxy(upstream)
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 proxy.Transport=transport;defer transport.CloseIdleConnections()
 server:=httptest.NewTLSServer(proxy);defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 boxes:=make([]*SingBox,2)
 clients:=make([]*snellcfg.ControlClient,2)
 done:=make([]chan error,2)
 for i:=range boxes{
  c,e:=snellcfg.NewControlClientWithRoots(server.URL,f.ScopeTokens[i],int64(4+i),int64(14+i),roots);if e!=nil{t.Fatal(e)}
  clients[i]=c.QuotaReservationPreview()
  boxes[i]=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
  dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
  done[i]=make(chan error,1)
  go func(i int,dir string){done[i]<-boxes[i].RunM5AccountingLocal(ctx,clients[i],dir,time.Second,100*time.Millisecond,true)}(i,dir)
  defer func(i int){cancel();select{case e:=<-done[i]:if !errors.Is(e,context.Canceled){t.Errorf("node %d exit: %v",i,e)};case <-time.After(8*time.Second):t.Errorf("node %d did not stop",i)}}(i)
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
 if e=echo(0,6,"ping");e!=nil{t.Fatal(e)};udpEcho(0)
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
  return a[slotA]==[2]int64{17,23}&&b[slotB]==[2]int64{10,15}
 })
 if e=echo(0,6,"ping");e==nil{t.Fatal("node A exceeded reservation")}
 if e=echo(1,6,"ping");e==nil{t.Fatal("node B exceeded reservation")}
 if e=echo(0,7,"ping");e!=nil{t.Fatal("unrelated quota user interrupted",e)}
 wait("same grant did not receive a monotonic topup",func()bool{_,_,lim,slot:=user(0,7);return slot==slotOther&&lim==48})
 if e=echo(0,7,"ping");e!=nil{t.Fatal("topup user interrupted",e)}
 if !boxes[0].IsRunning()||!boxes[1].IsRunning(){t.Fatal("quota exhaustion stopped a node")}
 // Ordered shutdown flushes any last counters to the actual Laravel
 // receipt transaction. PHP independently verifies all ledger balances.
 t.Log("PASS two real Snell TCP/UDP nodes honor globally weighted reservations")
}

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
 "os"
 "strings"
 "sync"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewM53IsolatedUserContinuesOtherTCP(t *testing.T){
 target,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 probe,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 port:=probe.Addr().(*net.TCPAddr).Port;_ = probe.Close()
 secret,token:=strings.Repeat("ab",32),strings.Repeat("a",64)
 uuids:=map[int64]string{1:"aaaaaaaa-1111-2222-3333-444444444444",2:"bbbbbbbb-1111-2222-3333-444444444444"}
 grants:=map[int64]string{1:strings.Repeat("b",64),2:strings.Repeat("c",64)}
 var mu sync.Mutex
 stored:=map[string]snellcfg.Receipt{}
 var totalB,stagedA,chargedNewA [2]int64
 newGrantA:=strings.Repeat("d",64)
 currentGrantA:=grants[1]
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+token{w.WriteHeader(403);return}
  switch r.URL.Path{
  case "/api/v2/server/snell/native/snapshot":
   var req struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing"`}
   if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||req.NodeID!=60||!req.Billing{t.Error("invalid snapshot");w.WriteHeader(400);return}
   // Continue advertising the stale grant until the fixture explicitly
   // advances A's period. The local blocked grant must win meanwhile.
   mu.Lock();ga:=currentGrantA;mu.Unlock()
   _=json.NewEncoder(w).Encode(snellcfg.Snapshot{ScopeID:7,NodeID:60,Nonce:req.Nonce,LeaseSeconds:10,Version:6,Mode:"default",Port:port,DerivationKey:secret,
    Users:[]snellcfg.SnapshotUser{{ID:1,UUID:uuids[1],GrantID:ga},{ID:2,UUID:uuids[2],GrantID:grants[2]}}})
  case "/api/v2/server/snell/native/settle":
   var req struct{snellcfg.TrafficReport;Isolate bool `json:"isolate"`}
   if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||!req.Isolate{t.Error("isolation contract missing");w.WriteHeader(400);return}
   digest,e:=snellcfg.ReceiptDigest(req.TrafficReport);if e!=nil{t.Error(e);w.WriteHeader(400);return}
   mu.Lock();defer mu.Unlock()
   if old,ok:=stored[req.ReportID];ok{
    if old.Digest!=digest{t.Error("changed report");w.WriteHeader(409);return}
    _=json.NewEncoder(w).Encode(old);return
   }
   a:=snellcfg.Receipt{NodeID:60,ReportID:req.ReportID,Digest:digest,Status:"recorded",Charged:true}
   for _,row:=range req.Rows{
    switch row.UserID{
    case 1:
     switch req.Grants[1]{
     case grants[1]:a.Status="isolated";a.Charged=false;a.IsolatedUsers=[]int64{1};stagedA[0]+=row.Upload;stagedA[1]+=row.Download
     case newGrantA:chargedNewA[0]+=row.Upload;chargedNewA[1]+=row.Download
     default:t.Error("wrong A grant");w.WriteHeader(409);return
     }
    case 2:
     if req.Grants[2]!=grants[2]{t.Error("wrong B grant");w.WriteHeader(409);return}
     totalB[0]+=row.Upload;totalB[1]+=row.Download
    default:t.Error("unexpected user");w.WriteHeader(400);return
    }
   }
   stored[req.ReportID]=a;_=json.NewEncoder(w).Encode(a)
  default:w.WriteHeader(404)
  }
 }))
 defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 client,err:=snellcfg.NewControlClientWithRoots(server.URL,token,7,60,roots);if err!=nil{t.Fatal(err)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 dir:=t.TempDir();if err=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second)
 done:=make(chan error,1)
 go func(){done<-s.RunM5AccountingLocal(ctx,client.IsolatedBillingPreview(),dir,100*time.Millisecond,100*time.Millisecond,false)}()
 defer func(){cancel();select{case e:=<-done:if !errors.Is(e,context.Canceled){t.Errorf("runner exit: %v",e)};case <-time.After(8*time.Second):t.Error("runner did not stop")}}()
 wait:=func(label string,f func()bool){
  end:=time.Now().Add(4*time.Second)
  for !f(){if time.Now().After(end){t.Fatal(label)};time.Sleep(20*time.Millisecond)}
 }
 wait("runtime not ready",s.IsRunning)
 dial:=func(uid int64)(net.Conn,error){
  key,e:=snellcfg.IndependentPSK(60,uid,uuids[uid],secret);if e!=nil{return nil,e}
  client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{return nil,e}
  raw,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),time.Second);if e!=nil{return nil,e}
  t.Cleanup(func(){_ = raw.Close()})
  _=raw.SetDeadline(time.Now().Add(time.Second))
  return client.DialConn(raw,singM.ParseSocksaddr(target.Addr().String()))
 }
 echo:=func(c net.Conn)error{
  _=c.SetDeadline(time.Now().Add(time.Second))
  if _,e:=c.Write([]byte("ping"));e!=nil{return e}
  var b [4]byte
  if _,e:=io.ReadFull(c,b[:]);e!=nil{return e}
  if string(b[:])!="ping"{return errors.New("wrong echo")}
  return nil
 }
 b,err:=dial(2);if err!=nil{t.Fatal(err)};defer b.Close()
 if err=echo(b);err!=nil{t.Fatal("healthy user first echo",err)}
 a,err:=dial(1);if err!=nil{t.Fatal(err)};defer a.Close()
 if err=echo(a);err!=nil{t.Fatal("stale user first echo",err)}
 wait("isolated user was not removed from ACL",func()bool{s.mu.RLock();defer s.mu.RUnlock();return len(s.users)==1&&s.users[0].ID==2})
 if err=echo(a);err==nil{t.Fatal("existing isolated connection survived")}
 if err=echo(b);err!=nil{t.Fatal("healthy established connection interrupted",err)}
 fresh,e:=dial(1);if e==nil{e=echo(fresh);_ = fresh.Close()}
 if e==nil{t.Fatal("isolated user reauthorized by stale snapshot")}
 wait("healthy traffic did not settle",func()bool{mu.Lock();defer mu.Unlock();return totalB==[2]int64{8,8}&&stagedA[0]>=4&&stagedA[1]>=4})
 if !s.IsRunning(){t.Fatal("isolated user stopped node")}
 // Same wire PSK, new internal authenticated slot; old traffic stays old.
 mu.Lock();currentGrantA=newGrantA;mu.Unlock()
 wait("new grant was not admitted",func()bool{s.mu.RLock();defer s.mu.RUnlock();return len(s.users)==2})
 a2,err:=dial(1);if err!=nil{t.Fatal("new grant dial",err)};defer a2.Close()
 if err=echo(a2);err!=nil{t.Fatal("new grant not functional",err)}
 if err=echo(b);err!=nil{t.Fatal("healthy connection interrupted at period transition",err)}
 wait("new period usage was not independently settled",func()bool{mu.Lock();defer mu.Unlock();return totalB==[2]int64{12,12}&&chargedNewA==[2]int64{4,4}})
 if !s.IsRunning(){t.Fatal("grant transition stopped node")}
}

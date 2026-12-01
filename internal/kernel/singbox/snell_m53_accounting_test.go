//go:build xboard_snell_preview && linux

package singbox

import (
 "bytes"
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

func TestSnellPreviewM53AutomaticAccounting(t *testing.T){
 target,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 defer target.Close()
 go func(){for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
 udpTarget,err:=net.ListenPacket("udp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 defer udpTarget.Close()
 go func(){b:=make([]byte,4096);for{n,addr,e:=udpTarget.ReadFrom(b);if e!=nil{return};_,_=udpTarget.WriteTo(append([]byte("reply:"),b[:n]...),addr)}}()
 probe,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 port:=probe.Addr().(*net.TCPAddr).Port;_ = probe.Close()
 secret:=strings.Repeat("ab",32);token:=strings.Repeat("a",64);grant:=strings.Repeat("b",64)
 uuid:="aaaaaaaa-1111-2222-3333-444444444444"
 var mu sync.Mutex
 var total [2]int64
 reports:=map[string]string{}
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+token{w.WriteHeader(403);return}
  switch r.URL.Path{
  case "/api/v2/server/snell/native/snapshot":
   var req struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing"`}
   if e:=json.NewDecoder(r.Body).Decode(&req);e!=nil||req.NodeID!=60||!req.Billing{t.Error("wrong billing snapshot request");w.WriteHeader(400);return}
   _=json.NewEncoder(w).Encode(snellcfg.Snapshot{ScopeID:7,NodeID:60,Nonce:req.Nonce,LeaseSeconds:10,Version:6,Mode:"default",Port:port,DerivationKey:secret,
     Users:[]snellcfg.SnapshotUser{{ID:1,UUID:uuid,GrantID:grant}}})
  case "/api/v2/server/snell/native/settle":
   var rcv snellcfg.TrafficReport
   if e:=json.NewDecoder(r.Body).Decode(&rcv);e!=nil||rcv.NodeID!=60||len(rcv.Grants)!=1||rcv.Grants[1]!=grant{t.Error("wrong billing report/grant");w.WriteHeader(400);return}
   digest,e:=snellcfg.ReceiptDigest(rcv);if e!=nil{t.Error(e);w.WriteHeader(400);return}
   mu.Lock();defer mu.Unlock()
   status:="recorded"
   if old,ok:=reports[rcv.ReportID];ok{if old!=digest{t.Error("report mutated");w.WriteHeader(409);return};status="duplicate"}else{
    for _,row:=range rcv.Rows{if row.UserID!=1{t.Error("wrong accounted user")};total[0]+=row.Upload;total[1]+=row.Download}
    reports[rcv.ReportID]=digest
   }
   _=json.NewEncoder(w).Encode(snellcfg.Receipt{NodeID:60,ReportID:rcv.ReportID,Digest:digest,Status:status,Charged:true})
  default:t.Error("unexpected endpoint");w.WriteHeader(404)
  }
 }))
 defer server.Close()
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 client,err:=snellcfg.NewControlClientWithRoots(server.URL,token,7,60,roots);if err!=nil{t.Fatal(err)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 dir:=t.TempDir();if err=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second)
 done:=make(chan error,1)
 go func(){done<-s.RunM5AccountingLocal(ctx,client.BillingPreview(),dir,100*time.Millisecond,100*time.Millisecond,true)}()
 defer func(){cancel();select{case e:=<-done:if !errors.Is(e,context.Canceled){t.Errorf("runner exit: %v",e)};case <-time.After(8*time.Second):t.Error("runner did not stop")}}()
 until:=time.Now().Add(3*time.Second)
 for !s.IsRunning()&&time.Now().Before(until){time.Sleep(10*time.Millisecond)}
 if !s.IsRunning(){t.Fatal("runtime not ready")}
 key,err:=snellcfg.IndependentPSK(60,1,uuid,secret);if err!=nil{t.Fatal(err)}
 endpoint:=net.JoinHostPort("127.0.0.1",fmtPort(port))
 newClient:=func()*snellv6.Client{
  c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)};return c
 }
 raw,err:=net.DialTimeout("tcp4",endpoint,time.Second);if err!=nil{t.Fatal(err)}
 defer raw.Close();_ = raw.SetDeadline(time.Now().Add(3*time.Second))
 c,err:=newClient().DialConn(raw,singM.ParseSocksaddr(target.Addr().String()));if err!=nil{t.Fatal(err)}
 defer c.Close()
 if _,err=c.Write([]byte("ping"));err!=nil{t.Fatal(err)}
 var b [4]byte;if _,err=io.ReadFull(c,b[:]);err!=nil||string(b[:])!="ping"{t.Fatal("TCP echo failed",err)}
 udpRaw,err:=net.DialTimeout("tcp4",endpoint,time.Second);if err!=nil{t.Fatal(err)}
 defer udpRaw.Close();_ = udpRaw.SetDeadline(time.Now().Add(3*time.Second))
 packet,err:=newClient().DialPacketConn(udpRaw);if err!=nil{t.Fatal(err)}
 defer packet.Close()
 if n,e:=packet.WriteTo([]byte("abc"),udpTarget.LocalAddr());e!=nil||n!=3{t.Fatal("UDP write",n,e)}
 var reply [64]byte;n,_,e:=packet.ReadFrom(reply[:]);if e!=nil||!bytes.Equal(reply[:n],[]byte("reply:abc")){t.Fatal("UDP echo",e)}
 until=time.Now().Add(3*time.Second)
 for{
  mu.Lock();got:=total;mu.Unlock()
  if got==[2]int64{7,13}{break}
  if time.Now().After(until){t.Fatalf("automatic settled payload mismatch: %v",got)}
  time.Sleep(20*time.Millisecond)
 }
 // A second sample of unchanged cumulative counters may not add usage.
 time.Sleep(250*time.Millisecond)
 mu.Lock();got:=total;mu.Unlock()
 if got!=[2]int64{7,13}{t.Fatalf("double-counted cumulative payload: %v",got)}
}

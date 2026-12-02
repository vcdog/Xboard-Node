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
 "net/netip"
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

func TestM6IngressConfiguration(t *testing.T){
 path,c:=localSettings(t)
 for _,bad:=range []snell.IngressConfig{
  {ListenIP:"0.0.0.0",SourceIP:"10.0.0.1",TargetPort:2000},
  {ListenIP:"8.8.8.8",SourceIP:"10.0.0.1",TargetPort:2000},
  {ListenIP:"10.0.0.1",SourceIP:"0.0.0.0",TargetPort:2000},
  {ListenIP:"10.0.0.1",SourceIP:"10.0.0.2",TargetPort:443},
 }{
  c.Ingress=&bad;writeSettings(t,path,c)
  if _,_,e:=load(path);e==nil{t.Fatal("unsafe ingress accepted")}
 }
 c.Ingress=&snell.IngressConfig{ListenIP:"10.0.0.1",SourceIP:"10.0.0.2",TargetPort:2000};writeSettings(t,path,c)
 if _,_,e:=load(path);e!=nil{t.Fatal(e)}
 c.EnableUDP=true;writeSettings(t,path,c)
 if _,_,e:=load(path);e==nil{t.Fatal("UDP ingress accepted")}
 c.EnableUDP=false;c.NodeID=0;c.NativeMachineID=8;writeSettings(t,path,c)
 if _,_,e:=loadMode(path,true);e==nil{t.Fatal("machine ingress accepted")}
}

func TestM6PrivateIngressWire(t *testing.T){
 binary:=os.Getenv("XSE_M6_TEST_BINARY")
 if binary==""{t.Skip("requires actual built executable")}
 var ip string
 addrs,e:=net.InterfaceAddrs();if e!=nil{t.Fatal(e)}
 for _,a:=range addrs{p,e:=netip.ParsePrefix(a.String());if e==nil&&p.Addr().Is4()&&p.Addr().IsPrivate(){ip=p.Addr().String();break}}
 if ip==""{if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("CI requires private interface")};t.Skip("private interface unavailable")}
 l,e:=net.Listen("tcp4",net.JoinHostPort(ip,"0"));if e!=nil{t.Fatal(e)}
 port:=l.Addr().(*net.TCPAddr).Port;l.Close()
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 blocked,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer blocked.Close()
 blockedSeen:=make(chan struct{},1)
 go func(){conn,e:=blocked.Accept();if e==nil{conn.Close();blockedSeen<-struct{}{}}}()
 go func(){for{conn,e:=target.Accept();if e!=nil{return};go func(){defer conn.Close();_,_=io.Copy(conn,conn)}()}}()
 path,c:=localSettings(t);c.Ingress=&snell.IngressConfig{ListenIP:ip,SourceIP:ip,TargetPort:target.Addr().(*net.TCPAddr).Port}
 c.RefreshSeconds=2;c.SampleMilliseconds=100
 const uuid="123e4567-e89b-42d3-a456-000000000001"
 key:=strings.Repeat("b",64);grant:=strings.Repeat("c",64)
 var mu sync.Mutex
 var nonce string;var ready,revoked bool;var up,down int64
 seen:=map[string]string{}
 panel:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(401);return}
  mu.Lock();defer mu.Unlock()
  switch r.URL.Path{
  case "/api/v2/server/snell/native/snapshot":
   var q struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing"`;IP string `json:"ingress_ip"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||q.NodeID!=11||!q.Billing||q.IP!=ip{w.WriteHeader(400);return}
   nonce=q.Nonce
   _=json.NewEncoder(w).Encode(snell.Snapshot{ScopeID:1,NodeID:11,Nonce:q.Nonce,LeaseSeconds:60,Version:6,Mode:"default",Port:port,
    IngressIP:ip,DerivationKey:key,Users:[]snell.SnapshotUser{{ID:1,UUID:uuid,GrantID:grant}}})
  case "/api/v2/server/snell/native/ingress/ready":
   var q struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;IP string `json:"listen_ip"`;IDs []int64 `json:"user_ids"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||q.NodeID!=11||q.Nonce!=nonce||q.IP!=ip||q.IDs==nil{w.WriteHeader(409);return}
   if len(q.IDs)==1&&q.IDs[0]==1{ready=true}else if len(q.IDs)==0{revoked=true}else{w.WriteHeader(400);return}
   _=json.NewEncoder(w).Encode(map[string]bool{"ok":true})
  case "/api/v2/server/snell/native/settle":
   var q struct{snell.TrafficReport;Isolate bool `json:"isolate"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||!q.Isolate||q.Grants[1]!=grant{w.WriteHeader(400);return}
   digest,e:=snell.ReceiptDigest(q.TrafficReport);if e!=nil{w.WriteHeader(400);return}
   status:="recorded"
   if old,ok:=seen[q.ReportID];ok{if old!=digest{w.WriteHeader(409);return};status="duplicate"}else{
    seen[q.ReportID]=digest;for _,row:=range q.Rows{up+=row.Upload;down+=row.Download}
   }
   _=json.NewEncoder(w).Encode(snell.Receipt{NodeID:11,ReportID:q.ReportID,Digest:digest,Status:status,Charged:true})
  default:w.WriteHeader(404)
  }
 }));defer panel.Close()
 c.PanelURL=panel.URL;c.CAFile=filepath.Join(filepath.Dir(path),"ca.pem")
 privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:panel.Certificate().Raw}));writeSettings(t,path,c)
 ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,binary,"run","--config",path)
 var output bytes.Buffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false;defer func(){if !stopped{_ = cmd.Process.Kill();<-done}}()
 for{
  mu.Lock();ok:=ready;mu.Unlock();if ok{break}
  select{case <-ctx.Done():t.Fatal("private readiness unavailable");case <-time.After(100*time.Millisecond):}
 }
 psk,e:=snell.IndependentPSK(11,1,uuid,key);if e!=nil{t.Fatal(e)}
 client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
 dial:=func(dest net.Addr)(net.Conn,error){
  d:=net.Dialer{LocalAddr:&net.TCPAddr{IP:net.ParseIP(ip)},Timeout:3*time.Second}
  raw,e:=d.DialContext(ctx,"tcp4",net.JoinHostPort(ip,fmtPort(port)));if e!=nil{return nil,e}
  t.Cleanup(func(){raw.Close()});_ = raw.SetDeadline(time.Now().Add(3*time.Second))
  return client.DialConn(raw,M.ParseSocksaddr(dest.String()))
 }
 wire,e:=dial(target.Addr());if e!=nil{t.Fatal(e)}
 if _,e=wire.Write([]byte("ping"));e!=nil{t.Fatal(e)}
 b:=make([]byte,4);if _,e=io.ReadFull(wire,b);e!=nil||string(b)!="ping"{t.Fatal("private echo failed",e)}
 wire.Close()
 wrong,e:=dial(blocked.Addr());if e==nil{
  _,_=wrong.Write([]byte("ping"));if n,e:=wrong.Read(make([]byte,4));e==nil||n!=0{t.Fatal("unapproved target forwarded")};wrong.Close()
 }
 select{case <-blockedSeen:t.Fatal("unapproved target reached");default:}
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{case e=<-done:stopped=true;if e!=nil{t.Fatal("ingress shutdown",e,output.String())};case <-ctx.Done():t.Fatal("ingress shutdown timeout")}
 mu.Lock();defer mu.Unlock()
 if !revoked||up<4||down!=4{t.Fatal("private readiness or accounting evidence",revoked,up,down)}
 if strings.Contains(output.String(),psk)||strings.Contains(output.String(),key){t.Fatal("credential leaked")}
 t.Log("PASS actual private TCP listener, readiness, restricted echo routing, rejection and settlement")
}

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
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "strconv"
 "sync"
 "syscall"
 "testing"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
 "github.com/sagernet/sing-snell/snellv6"
 M "github.com/sagernet/sing/common/metadata"
)

func privateFile(t *testing.T,path string,data []byte){
 t.Helper();if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
}
func writeSettings(t *testing.T,path string,c settings){
 t.Helper();b,e:=json.Marshal(c);if e!=nil{t.Fatal(e)};privateFile(t,path,b)
}
func localSettings(t *testing.T)(string,settings){
 t.Helper();dir:=t.TempDir()
 state:=filepath.Join(dir,"state");if e:=os.Mkdir(state,0700);e!=nil{t.Fatal(e)}
 c:=settings{PanelURL:"https://localhost",ScopeID:1,NodeID:11,TokenFile:filepath.Join(dir,"token"),StateDir:state}
 privateFile(t,c.TokenFile,[]byte(strings.Repeat("a",64)+"\n"))
 path:=filepath.Join(dir,"config.json");writeSettings(t,path,c)
 return path,c
}
func TestPrivateConfiguration(t *testing.T){
 path,c:=localSettings(t)
 var out,stderr bytes.Buffer
 if command([]string{"check","--config",path},&out,&stderr)!=0{t.Fatal(stderr.String())}
 if !strings.Contains(out.String(),"no network"){t.Fatal("check contract")}
 if e:=os.Chmod(c.TokenFile,0644);e!=nil{t.Fatal(e)}
 if _,_,e:=load(path);e==nil{t.Fatal("world readable token accepted")}
 if e:=os.Chmod(c.TokenFile,0600);e!=nil{t.Fatal(e)}
 alias:=c.TokenFile+".link";if e:=os.Symlink(c.TokenFile,alias);e!=nil{t.Fatal(e)}
 c.TokenFile=alias;writeSettings(t,path,c)
 if _,_,e:=load(path);e==nil{t.Fatal("symlink token accepted")}
 c.TokenFile=strings.TrimSuffix(alias,".link")
 c.PanelURL="http://localhost";writeSettings(t,path,c)
 if _,_,e:=load(path);e==nil{t.Fatal("insecure panel accepted")}
 c.PanelURL="https://localhost";c.RefreshSeconds=16;writeSettings(t,path,c)
 if _,_,e:=load(path);e==nil{t.Fatal("unsafe refresh accepted")}
 privateFile(t,path,[]byte("{\"unexpected\":true}"))
 if _,_,e:=load(path);e==nil{t.Fatal("unknown fields accepted")}
}

func TestM6ExecutableWireAndSettlement(t *testing.T){
 binary:=os.Getenv("XSE_M6_TEST_BINARY")
 if binary==""{t.Skip("requires isolated built executable")}
 path,c:=localSettings(t)
 const uuid="123e4567-e89b-42d3-a456-000000000001"
 key:=strings.Repeat("b",64);grant:=strings.Repeat("c",64)
 listener,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
 port:=listener.Addr().(*net.TCPAddr).Port;listener.Close()
 var mu sync.Mutex;seen:=map[string]string{};var up,down int64
 panel:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(401);return}
  switch r.URL.Path{
  case "/api/v2/server/snell/native/snapshot":
   var req struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing"`}
   if json.NewDecoder(r.Body).Decode(&req)!=nil||req.NodeID!=11||!req.Billing{w.WriteHeader(400);return}
   _=json.NewEncoder(w).Encode(snell.Snapshot{ScopeID:1,NodeID:11,Nonce:req.Nonce,LeaseSeconds:60,Version:6,Mode:"default",Port:port,DerivationKey:key,Users:[]snell.SnapshotUser{{ID:1,UUID:uuid,GrantID:grant}}})
  case "/api/v2/server/snell/native/settle":
   var report struct{snell.TrafficReport;Isolate bool `json:"isolate"`}
   if json.NewDecoder(r.Body).Decode(&report)!=nil||!report.Isolate||report.Grants[1]!=grant{w.WriteHeader(400);return}
   digest,e:=snell.ReceiptDigest(report.TrafficReport);if e!=nil{w.WriteHeader(400);return}
   mu.Lock();defer mu.Unlock()
   status:="recorded"
   if old,ok:=seen[report.ReportID];ok{if old!=digest{w.WriteHeader(409);return};status="duplicate"}else{
    seen[report.ReportID]=digest
    for _,row:=range report.Rows{if row.UserID!=1{t.Error("wrong UID")};up+=row.Upload;down+=row.Download}
   }
   _=json.NewEncoder(w).Encode(snell.Receipt{NodeID:11,ReportID:report.ReportID,Digest:digest,Status:status,Charged:true})
  default:w.WriteHeader(404)
  }
 }));defer panel.Close()
 c.PanelURL=panel.URL;c.CAFile=filepath.Join(filepath.Dir(path),"ca.pem")
 privateFile(t,c.CAFile,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:panel.Certificate().Raw}))
 c.RefreshSeconds=2;c.SampleMilliseconds=100
 writeSettings(t,path,c)
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,binary,"run","--config",path)
 var output bytes.Buffer;cmd.Stdout=&output;cmd.Stderr=&output
 if e=cmd.Start();e!=nil{t.Fatal(e)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 stopped:=false
 defer func(){if !stopped{_ = cmd.Process.Kill();<-done}}()
 target,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 go func(){for{conn,e:=target.Accept();if e!=nil{return};go func(){defer conn.Close();_,_=io.Copy(conn,conn)}()}}()
 addr:=net.JoinHostPort("127.0.0.1",fmtPort(port))
 var conn net.Conn
 for{
  conn,e=net.DialTimeout("tcp4",addr,200*time.Millisecond)
  if e==nil{break}
  select{case <-ctx.Done():t.Fatal("listener unavailable");case <-time.After(100*time.Millisecond):}
 }
 defer conn.Close()
 psk,e:=snell.IndependentPSK(11,1,uuid,key);if e!=nil{t.Fatal(e)}
 client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(psk),Mode:snellv6.ModeDefault});if e!=nil{t.Fatal(e)}
 _=conn.SetDeadline(time.Now().Add(5*time.Second))
 wire,e:=client.DialConn(conn,M.ParseSocksaddr(target.Addr().String()));if e!=nil{t.Fatal(e)}
 defer wire.Close()
 if _,e=wire.Write([]byte("ping"));e!=nil{t.Fatal(e)}
 data:=make([]byte,4);if _,e=io.ReadFull(wire,data);e!=nil||string(data)!="ping"{t.Fatal("wire echo",e)}
 deadline:=time.Now().Add(2*time.Second)
 for{
  obs,e:=snellconfig.ReadObservation(c.StateDir,1,11,time.Now())
  if e==nil&&obs.Listener&&obs.Users==1&&obs.Port==port&&obs.PID==cmd.Process.Pid{
   if obs.Obfs!="none"{t.Fatal("plain V6 observation missing explicit obfs state")}
   raw,err:=os.ReadFile(filepath.Join(c.StateDir,snellconfig.ObservationFile));if err!=nil{t.Fatal(err)}
   for _,secret:=range []string{psk,key,uuid,strings.Repeat("a",64)}{
    if bytes.Contains(raw,[]byte(secret)){t.Fatal("private material in runtime status")}
   }
   break
  }
  if time.Now().After(deadline){t.Fatal("applied runtime observation",obs,e)}
  time.Sleep(10*time.Millisecond)
 }
 // A process with the same accounting directory must fail before binding.
 dup:=exec.CommandContext(ctx,binary,"run","--config",path)
 if e=dup.Run();e==nil{t.Fatal("duplicate accounting writer accepted")}
 if e=cmd.Process.Signal(syscall.SIGTERM);e!=nil{t.Fatal(e)}
 select{case e=<-done:stopped=true;if e!=nil{t.Fatal("shutdown failed",e,output.String())}
 case <-ctx.Done():t.Fatal("shutdown timeout")}
 if _,e=snellconfig.ReadObservation(c.StateDir,1,11,time.Now());e==nil{t.Fatal("runtime observation survived clean stop")}
 mu.Lock();defer mu.Unlock()
 if up!=4||down!=4||len(seen)<1{t.Fatalf("durable actual payload totals: %d/%d",up,down)}
 if strings.Contains(output.String(),psk)||strings.Contains(output.String(),key)||strings.Contains(output.String(),strings.Repeat("a",64)){t.Fatal("credential leaked")}
 t.Log("PASS independent executable, real Snell payload, scoped receipt, state lock and graceful stop")
}
func fmtPort(port int)string{return strconv.Itoa(port)}

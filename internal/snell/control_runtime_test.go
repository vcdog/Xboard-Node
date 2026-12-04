package snell

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestNativeRuntimeNegotiation(t *testing.T){
 for _,tc:=range []struct{name string;ack map[string]int;want time.Duration;invalid bool}{
  {"native",map[string]int{"metrics_version":2,"report_interval":45,"cache_ttl":300},45*time.Second,false},
  {"legacy",map[string]int{},60*time.Second,false},
  {"unsafe cadence",map[string]int{"metrics_version":2,"report_interval":1,"cache_ttl":300},0,true},
  {"bad ttl",map[string]int{"metrics_version":2,"report_interval":60,"cache_ttl":45},0,true},
 }{t.Run(tc.name,func(t *testing.T){
  server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   var q struct{
    NodeID int64 `json:"node_id"`
    OnlineUsers int `json:"online_users"`
    Connections int `json:"connections"`
    Version int `json:"metrics_version"`
    Metrics RuntimeMetrics `json:"metrics"`
   }
   if r.URL.Path!="/api/v2/server/snell/native/runtime/report"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("b",64)||
    json.NewDecoder(r.Body).Decode(&q)!=nil||q.NodeID!=9||q.Version!=2||q.OnlineUsers!=2||
    q.Connections!=3||q.Metrics!=(RuntimeMetrics{ActiveUsers:1,ActiveConnections:3,TotalUsers:10,KernelStatus:true}){
    w.WriteHeader(422);return
   }
   reply:=map[string]int{"node_id":9,"observed_at":123}
   for k,v:=range tc.ack{reply[k]=v}
   _=json.NewEncoder(w).Encode(reply)
  }))
  defer server.Close()
  roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
  c,e:=NewControlClientWithRoots(server.URL,strings.Repeat("b",64),7,9,roots);if e!=nil{t.Fatal(e)}
  d,e:=c.ReportRuntimeMetrics(context.Background(),2,RuntimeMetrics{ActiveUsers:1,ActiveConnections:3,TotalUsers:10,KernelStatus:true})
  if (e!=nil)!=tc.invalid||d!=tc.want{t.Fatalf("runtime policy %v %v",d,e)}
  if _,e=c.ReportRuntimeMetrics(context.Background(),2,RuntimeMetrics{ActiveUsers:3,ActiveConnections:3,TotalUsers:10,KernelStatus:true});e==nil{t.Fatal("invalid sample accepted")}
 })}
}

package snell

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestMachineMaintenanceContract(t *testing.T){
 challenge:=strings.Repeat("a",32)
 srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  switch r.URL.Path{
  case "/api/v2/server/snell/native/maintenance/check":
   _=json.NewEncoder(w).Encode(MaintenanceChallenge{ScopeID:7,Challenge:&challenge,NodeIDs:[]int64{11,12}})
  case "/api/v2/server/snell/native/maintenance/ack":
   var q struct{Challenge string `json:"challenge"`;Nodes []MaintenanceNodeProof `json:"nodes"`}
   if json.NewDecoder(r.Body).Decode(&q)!=nil||q.Challenge!=challenge||len(q.Nodes)!=2{w.WriteHeader(422);return}
   _=json.NewEncoder(w).Encode(map[string]any{"scope_id":7,"challenge":challenge,"accepted":true})
  default:w.WriteHeader(404)
  }
 }))
 defer srv.Close()
 roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
 c,e:=NewMachineControlClientWithRoots(srv.URL,strings.Repeat("b",64),7,roots);if e!=nil{t.Fatal(e)}
 v,e:=c.MaintenanceCheck(context.Background());if e!=nil{t.Fatal(e)}
 proof:=[]MaintenanceNodeProof{{NodeID:11,CaptureSequence:1,Digest:strings.Repeat("c",64)},{NodeID:12,CaptureSequence:2,Digest:strings.Repeat("d",64)}}
 if e=c.MaintenanceAck(context.Background(),v,proof);e!=nil{t.Fatal(e)}
 proof[1].PendingReports=1
 if e=c.MaintenanceAck(context.Background(),v,proof);e==nil{t.Fatal("pending ledger accepted")}
 if e=c.MaintenanceAck(context.Background(),v,proof[:1]);e==nil{t.Fatal("incomplete historical node set accepted")}
}

package snell

import (
 "context"
 "crypto/x509"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestManagedMachineInventory(t *testing.T){
 const good=`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[11,12]}`
 for _,tc:=range []struct{body string;ok bool}{
  {good,true},{`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[]}`,true},
  {strings.Replace(good,"[11,12]","[11,11]",1),false},
  {strings.Replace(good,"[11,12]","[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]",1),false},
  {strings.Replace(good,"[11,12]","[12,11]",1),false},
  {strings.Replace(good,"[11,12]","null",1),false},
  {strings.Replace(good,"\"native_machine_id\":8","\"native_machine_id\":9",1),false},
  {strings.Replace(good,"\"scope_id\":7","\"scope_id\":6",1),false},
  {strings.Replace(good,"\"kind\":\"machine\"","\"kind\":\"node\"",1),false},
 }{
  srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.URL.Path!="/api/v2/server/snell/native/inventory"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(403);return}
   _,_=w.Write([]byte(tc.body))
  }))
  roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
  c,e:=NewMachineControlClientWithRoots(srv.URL,strings.Repeat("a",64),7,roots);if e!=nil{t.Fatal(e)}
  _,e=c.MachineInventory(context.Background(),8)
  srv.Close()
  if (e==nil)!=tc.ok{t.Fatal("unexpected inventory validation result",tc.body,e)}
  if _,e=c.Fetch(context.Background());e==nil{t.Fatal("machine client fetched node snapshot")}
 }
}

func TestNodeInventoryReadOnly(t *testing.T){
 for _,body:=range []string{`{"scope_id":7,"kind":"node","nodes":[11]}`,`{"scope_id":7,"kind":"node","nodes":[]}`,
  `{"scope_id":8,"kind":"node","nodes":[11]}`,`{"scope_id":7,"kind":"node","nodes":[12]}`,`{"scope_id":7,"kind":"machine","nodes":[11]}`}{
  srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.URL.Path!="/api/v2/server/snell/native/inventory"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(403);return}
   _,_=w.Write([]byte(body))
  }))
  roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
  c,e:=NewControlClientWithRoots(srv.URL,strings.Repeat("a",64),7,11,roots);if e!=nil{t.Fatal(e)}
  _,e=c.NodeInventory(context.Background());srv.Close()
  ok:=body==`{"scope_id":7,"kind":"node","nodes":[11]}`||body==`{"scope_id":7,"kind":"node","nodes":[]}`
  if (e==nil)!=ok{t.Fatal("unexpected inventory result",e)}
 }
}

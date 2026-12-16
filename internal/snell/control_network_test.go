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

func TestManagedNetworkContract(t *testing.T){
 for _,ip:=range []string{"0.0.0.0","10.20.30.40","203.0.113.5"}{if !ValidNetworkListenIP(ip){t.Fatal("valid local address rejected",ip)}}
 for _,ip:=range []string{"","127.0.0.1","127.2.3.4","::","::ffff:10.1.2.3","localhost","169.254.1.1","224.0.0.1","255.255.255.255","10.1.2.3 "}{if ValidNetworkListenIP(ip){t.Fatal("invalid listener accepted",ip)}}
 c:=&ControlClient{nodeID:1,billing:true,isolate:true}
 n,e:=c.WithNetworkListenIP("0.0.0.0");if e!=nil||c.NetworkContract()!=0||n.NetworkContract()!=1{t.Fatal("network consent was not immutable",e)}
 if n.validateNetwork(Snapshot{NetworkContract:1})!=nil||n.validateNetwork(Snapshot{})==nil||c.validateNetwork(Snapshot{NetworkContract:1})==nil{t.Fatal("contract mismatch did not fail closed")}
 if n.validateNetwork(Snapshot{NetworkContract:1,ShadowTLS:&ShadowTLSOffer{}})==nil{t.Fatal("unexpected wrapper accepted")}
 if n.validateNetwork(Snapshot{NetworkContract:1,IngressIP:"10.1.2.3"})==nil{t.Fatal("unexpected lab ingress accepted")}
 if _,e=c.ResetDrainPreview().WithNetworkListenIP("0.0.0.0");e==nil{t.Fatal("strict profile accepted")}
}

func TestManagedNetworkReadiness(t *testing.T){
 calls:=0
 srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path!="/api/v2/server/snell/native/network/ready"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(403);return}
  var v struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;UserIDs []int64 `json:"user_ids"`}
  if json.NewDecoder(r.Body).Decode(&v)!=nil||v.NodeID!=11||v.Nonce!=strings.Repeat("b",32)||v.UserIDs==nil{w.WriteHeader(400);return}
  calls++;_,_=w.Write([]byte("{\"ok\":true}"))
 }));defer srv.Close()
 roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
 c,e:=NewControlClientWithRoots(srv.URL,strings.Repeat("a",64),7,11,roots);if e!=nil{t.Fatal(e)}
 c=c.IsolatedBillingPreview()
 if e=c.NetworkReady(context.Background(),strings.Repeat("b",32),[]int64{1});e==nil{t.Fatal("legacy readiness accepted")}
 n,e:=c.WithNetworkListenIP("0.0.0.0");if e!=nil{t.Fatal(e)}
 if e=n.NetworkReady(context.Background(),strings.Repeat("b",32),[]int64{1,2});e!=nil{t.Fatal(e)}
 if e=n.NetworkReady(context.Background(),strings.Repeat("b",32),[]int64{});e!=nil{t.Fatal(e)}
 for _,ids:=range [][]int64{nil,{1,1},{0}}{if n.NetworkReady(context.Background(),strings.Repeat("b",32),ids)==nil{t.Fatal("invalid readiness accepted")}}
 if calls!=2{t.Fatal("unexpected requests",calls)}
 if c.validateNetwork(Snapshot{NetworkSubscriptionReady:true})==nil{t.Fatal("legacy accepted unsolicited readiness")}
}

func TestNetworkShadowTLSContract(t *testing.T){
 c:=&ControlClient{nodeID:1,billing:true,isolate:true}
 n,e:=c.WithNetworkListenIP("0.0.0.0");if e!=nil{t.Fatal(e)}
 p:=ShadowTLSNetwork{HandshakePort:44443,SNI:"tls.example.invalid"}
 w,e:=n.WithNetworkShadowTLS(p);if e!=nil||w.TransportContract()!=2||n.TransportContract()!=0{t.Fatal("explicit network TLS policy",e)}
 gen:=int64(1)
 s:=Snapshot{NetworkContract:1,TransportContract:2,TransportGeneration:&gen,Port:44444,DerivationKey:strings.Repeat("a",64),
  ShadowTLS:&ShadowTLSOffer{Password:strings.Repeat("b",64),HandshakePort:p.HandshakePort,Network:true,SNI:p.SNI}}
 if w.validateTransport(s)!=nil||w.validateNetwork(s)!=nil||n.validateTransport(s)==nil{t.Fatal("network ShadowTLS contract mismatch")}
 for _,mut:=range []func(*Snapshot){
  func(v *Snapshot){v.ShadowTLS.SNI="other.example.invalid"},func(v *Snapshot){v.ShadowTLS.HandshakePort=44445},
  func(v *Snapshot){v.ShadowTLS.TargetPort=44446},func(v *Snapshot){v.ShadowTLS.Network=false},func(v *Snapshot){v.TransportContract=1},
 }{v:=s;o:=*s.ShadowTLS;v.ShadowTLS=&o;mut(&v);if w.validateTransport(v)==nil{t.Fatal("unsafe transport accepted")}}
 s.ShadowTLS=nil;if w.validateTransport(s)!=nil||w.validateNetwork(s)!=nil{t.Fatal("plain and wrapped nodes must coexist")}
}

func TestRemoteShadowTLSRequiresExactNodePolicy(t *testing.T) {
 c:=&ControlClient{nodeID:1,billing:true,isolate:true}
 n,err:=c.WithNetworkListenIP("0.0.0.0");if err!=nil{t.Fatal(err)}
 p:=ShadowTLSNetwork{HandshakePort:443,SNI:"tls.example.com"}
 w,err:=n.WithNetworkShadowTLS(p);if err!=nil{t.Fatal(err)}
 gen:=int64(1)
 s:=Snapshot{NetworkContract:1,TransportContract:2,TransportGeneration:&gen,Port:41681,DerivationKey:strings.Repeat("a",64),
  ShadowTLS:&ShadowTLSOffer{Password:strings.Repeat("b",64),HandshakePort:443,Network:true,SNI:p.SNI}}
 if w.validateTransport(s)!=nil||n.validateTransport(s)==nil{t.Fatal("remote opt-in mismatch")}
 s.ShadowTLS.SNI="elsewhere.example.com"
 if w.validateTransport(s)==nil{t.Fatal("unapproved remote accepted")}
 for _,v:=range []ShadowTLSNetwork{{80,p.SNI},{444,p.SNI},{443,"127.0.0.1"},{443,"1.2"},{443,"localhost"}}{
  if v.Validate()==nil{t.Fatal("invalid target accepted")}
 }
 if (ShadowTLSLab{443,1234}).Validate()==nil{t.Fatal("remote in lab")}
}

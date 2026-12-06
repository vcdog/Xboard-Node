package snell

import "testing"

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

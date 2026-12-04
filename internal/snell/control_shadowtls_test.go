package snell

import (
 "strings"
 "testing"
)

func TestManagedShadowTLSContract(t *testing.T){
 c:=&ControlClient{nodeID:1,billing:true,isolate:true}
 lab:=ShadowTLSLab{HandshakePort:41001,TargetPort:41002}
 capable,e:=c.WithShadowTLSLab(lab);if e!=nil||c.shadowLab!=nil{t.Fatal("capability must be explicit and immutable",e)}
 key:=strings.Repeat("ab",32);outer:=strings.Repeat("cd",32)
 gen:=int64(1)
 s:=Snapshot{Port:41000,DerivationKey:key,TransportContract:1,TransportGeneration:&gen,ShadowTLS:&ShadowTLSOffer{Password:outer,HandshakePort:41001,TargetPort:41002}}
 if capable.validateTransport(s)!=nil||c.validateTransport(s)==nil{t.Fatal("unexpected capability contract")}
 for _,change:=range []func(*Snapshot){
  func(v *Snapshot){v.TransportContract=0},
  func(v *Snapshot){v.ShadowTLS.HandshakePort=41003},
  func(v *Snapshot){v.ShadowTLS.Password=key},
  func(v *Snapshot){v.Port=41001},
 }{
  v:=s;offer:=*s.ShadowTLS;v.ShadowTLS=&offer;change(&v)
  if capable.validateTransport(v)==nil{t.Fatal("invalid offer accepted")}
 }
 s.ShadowTLS=nil
 if capable.validateTransport(s)!=nil{t.Fatal("plain nodes must coexist")}
 s.TransportContract=0;s.TransportGeneration=nil
 if capable.validateTransport(s)==nil||c.validateTransport(s)!=nil{t.Fatal("old panel contract must fail closed for opted-in runtime")}
}

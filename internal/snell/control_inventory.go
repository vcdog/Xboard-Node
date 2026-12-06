package snell

import (
 "context"
 "crypto/x509"
 "errors"
)

const MaxMachineNodes=16

// Inventory uses the separate extension scope credential, never the
// ordinary Xboard Machine token. It grants no per-node snapshot itself.
func NewMachineControlClientWithRoots(origin,token string,scopeID int64,roots *x509.CertPool)(*ControlClient,error){
 c,e:=NewControlClientWithRoots(origin,token,scopeID,1,roots)
 if e!=nil{return nil,e}
 c.nodeID=0
 return c,nil
}
func(c *ControlClient) MachineInventory(ctx context.Context,machineID int64)([]int64,error){
 if c.nodeID!=0||machineID<=0{return nil,errors.New("snell: invalid machine inventory client")}
 var reply struct{
  ScopeID int64 `json:"scope_id"`
  Kind string `json:"kind"`
  NativeMachineID int64 `json:"native_machine_id"`
  Nodes []int64 `json:"nodes"`
  TransportContract int `json:"transport_contract,omitempty"`
  NetworkContract int `json:"network_contract,omitempty"`
 }
 if e:=c.post(ctx,"inventory",struct{ShadowLab *ShadowTLSLab `json:"shadowtls_lab,omitempty"`;NetworkContract int `json:"network_contract,omitempty"`;NetworkShadow *ShadowTLSNetwork `json:"network_shadowtls,omitempty"`}{c.shadowLab,c.NetworkContract(),c.networkShadow},&reply);e!=nil{return nil,e}
 if reply.TransportContract!=c.TransportContract(){return nil,errors.New("snell: invalid inventory transport contract")}
 if reply.NetworkContract!=c.NetworkContract(){return nil,errors.New("snell: invalid inventory network contract")}
 if reply.ScopeID!=c.scopeID||reply.Kind!="machine"||reply.NativeMachineID!=machineID||
    reply.Nodes==nil||len(reply.Nodes)>MaxMachineNodes{
  return nil,errors.New("snell: invalid managed machine inventory")
 }
 var last int64
 for _,id:=range reply.Nodes{
  if id<=last{return nil,errors.New("snell: invalid machine node order or identity")}
  last=id
 }
 return reply.Nodes,nil
}

// NodeInventory checks admission identity without issuing a snapshot/grant.
func(c *ControlClient) NodeInventory(ctx context.Context)([]int64,error){
 if c.nodeID<=0{return nil,errors.New("snell: node inventory client required")}
 var r struct{
  ScopeID int64 `json:"scope_id"`
  Kind string `json:"kind"`
  Nodes []int64 `json:"nodes"`
 }
 if e:=c.post(ctx,"inventory",struct{}{},&r);e!=nil{return nil,e}
 if r.ScopeID!=c.scopeID||r.Kind!="node"||r.Nodes==nil||len(r.Nodes)>1||
  (len(r.Nodes)==1&&r.Nodes[0]!=c.nodeID){return nil,errors.New("snell: invalid managed node inventory")}
 return r.Nodes,nil
}

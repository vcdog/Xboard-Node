package snell

import (
 "errors"
 "net/netip"
 "regexp"
)

// Lab fixtures and explicitly negotiated network TLS backends remain separate.
// For network offers only, 443 selects the operator-pinned remote SNI.
// Higher ports retain the original loopback backend contract.
type ShadowTLSConfig struct {
 Password string `json:"-"`
 HandshakePort int
 TargetPort int
 Network bool
 SNI string
}
type ShadowTLSWire struct {
 Password string `json:"password"`
 HandshakePort int `json:"handshake_port"`
 NetworkMode bool `json:"network_mode,omitempty"`
 HandshakeServer string `json:"handshake_server,omitempty"`
}
func validHandshakePort(port int, network bool) bool {
 return (network && port==443) || (port>=1024 && port<=65535)
}
func(c ShadowTLSConfig) Validate()error{
 if !derivationKeyPattern.MatchString(c.Password)||!validHandshakePort(c.HandshakePort,c.Network){
  return errors.New("snell: invalid ShadowTLS credential or handshake port")
 }
 if c.Network {
  if c.TargetPort!=0||!validShadowSNI(c.SNI){return errors.New("snell: invalid network ShadowTLS backend")}
 }else if c.SNI!=""||c.TargetPort<1024||c.TargetPort>65535||c.HandshakePort==c.TargetPort{
  return errors.New("snell: invalid restricted ShadowTLS v3 local parameters")
 }
 return nil
}
func(c ShadowTLSConfig) ValidateNode(port int,key string)error{
 if e:=c.Validate();e!=nil{return e}
 if port<1||port>65535||port==c.HandshakePort||port==c.TargetPort||key==c.Password{
  return errors.New("snell: ShadowTLS listener, target or credentials overlap")
 }
 return nil
}

 // ShadowTLSLab is a local operator consent boundary, not a credential.
 // Both ports are fixed to loopback in the kernel.
 type ShadowTLSLab struct {
  HandshakePort int `json:"handshake_port"`
  TargetPort int `json:"target_port"`
 }
 func (v ShadowTLSLab) Validate() error {
  if v.HandshakePort<1024||v.HandshakePort>65535||v.TargetPort<1024||v.TargetPort>65535||v.HandshakePort==v.TargetPort {
   return errors.New("snell: invalid local ShadowTLS fixture ports")
  }
  return nil
 }
 type ShadowTLSOffer struct {
  Password string `json:"password"`
  HandshakePort int `json:"handshake_port"`
  TargetPort int `json:"target_port,omitempty"`
  Network bool `json:"network,omitempty"`
  SNI string `json:"sni,omitempty"`
 }
 func (v ShadowTLSOffer) Config() ShadowTLSConfig {
  return ShadowTLSConfig{Password:v.Password,HandshakePort:v.HandshakePort,TargetPort:v.TargetPort,Network:v.Network,SNI:v.SNI}
 }
 func(c *ControlClient) WithShadowTLSLab(v ShadowTLSLab)(*ControlClient,error){
  if e:=v.Validate();e!=nil{return nil,e}
  if c.ingressIP!=""||c.networkListenIP!=""||c.resetDrain||c.quotaReservation||(c.nodeID>0&&(!c.billing||!c.isolate)){
   return nil,errors.New("snell: ShadowTLS lab requires compatible isolated accounting")
  }
  next:=*c;next.shadowLab=&v;return &next,nil
 }
 func(c *ControlClient) validateTransport(s Snapshot)error{
  if c.networkShadow!=nil{
   if s.TransportContract!=2||s.TransportGeneration==nil||*s.TransportGeneration<0||s.ShadowTLSSubscriptionReady{return errors.New("snell: normal network transport contract required")}
   if s.ShadowTLS==nil{return nil}
   if *s.TransportGeneration==0||!s.ShadowTLS.Network||s.ShadowTLS.HandshakePort!=c.networkShadow.HandshakePort||s.ShadowTLS.SNI!=c.networkShadow.SNI||s.ShadowTLS.Config().ValidateNode(s.Port,s.DerivationKey)!=nil{return errors.New("snell: network TLS backend differs from local policy")}
   return nil
  }
  if s.ShadowTLS!=nil&&s.ShadowTLS.Network{return errors.New("snell: unrequested network ShadowTLS")}
  if s.ShadowTLSSubscriptionReady&&s.ShadowTLS==nil{return errors.New("snell: subscription readiness requires wrapped transport")}
  if c.shadowLab==nil {
   if s.TransportContract!=0||s.TransportGeneration!=nil||s.ShadowTLS!=nil{return errors.New("snell: unrequested transport configuration")}
   return nil
  }
  if s.TransportContract!=1||s.TransportGeneration==nil||*s.TransportGeneration<0{return errors.New("snell: ShadowTLS lab control contract required")}
  if s.ShadowTLS==nil{return nil}
  if *s.TransportGeneration==0||s.ShadowTLS.HandshakePort!=c.shadowLab.HandshakePort||s.ShadowTLS.TargetPort!=c.shadowLab.TargetPort||
   s.ShadowTLS.Config().ValidateNode(s.Port,s.DerivationKey)!=nil{
   return errors.New("snell: ShadowTLS offer does not match local fixture policy")
  }
  return nil
 }

var shadowSNIPattern=regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
func validShadowSNI(value string)bool{
 if len(value)>253||!shadowSNIPattern.MatchString(value){return false}
 for _,ch:=range value{if ch>='a'&&ch<='z'||ch=='-'{_,e:=netip.ParseAddr(value);return e!=nil}}
 return false
}
type ShadowTLSNetwork struct{
 HandshakePort int `json:"handshake_port"`
 SNI string `json:"sni"`
}
func(v ShadowTLSNetwork) Validate()error{
 if !validHandshakePort(v.HandshakePort,true)||!validShadowSNI(v.SNI){return errors.New("snell: invalid operator-selected TLS backend")};return nil
}
func(c *ControlClient) WithNetworkShadowTLS(v ShadowTLSNetwork)(*ControlClient,error){
 if v.Validate()!=nil||c.NetworkContract()!=1||c.shadowLab!=nil||c.ingressIP!=""||c.resetDrain||c.quotaReservation||(c.nodeID>0&&(!c.billing||!c.isolate)){return nil,errors.New("snell: network ShadowTLS requires explicit normal-network policy")}
 next:=*c;next.networkShadow=&v;return &next,nil
}
func(c *ControlClient) TransportContract()int{if c.networkShadow!=nil{return 2};if c.shadowLab!=nil{return 1};return 0}

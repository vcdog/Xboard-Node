package snell

import "errors"

// Local operator-owned test parameters; never accepted from panel JSON.
// No public listener or arbitrary handshake hostname in this stage.
type ShadowTLSConfig struct {
 Password string `json:"-"`
 HandshakePort int
 TargetPort int
}
type ShadowTLSWire struct {
 Password string `json:"password"`
 HandshakePort int `json:"handshake_port"`
}
func(c ShadowTLSConfig) Validate()error{
 if !derivationKeyPattern.MatchString(c.Password)||c.HandshakePort<1024||c.HandshakePort>65535||
  c.TargetPort<1024||c.TargetPort>65535||c.HandshakePort==c.TargetPort{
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
  TargetPort int `json:"target_port"`
 }
 func (v ShadowTLSOffer) Config() ShadowTLSConfig {
  return ShadowTLSConfig{Password:v.Password,HandshakePort:v.HandshakePort,TargetPort:v.TargetPort}
 }
 func(c *ControlClient) WithShadowTLSLab(v ShadowTLSLab)(*ControlClient,error){
  if e:=v.Validate();e!=nil{return nil,e}
  if c.ingressIP!=""||c.resetDrain||c.quotaReservation||(c.nodeID>0&&(!c.billing||!c.isolate)){
   return nil,errors.New("snell: ShadowTLS lab requires compatible isolated accounting")
  }
  next:=*c;next.shadowLab=&v;return &next,nil
 }
 func(c *ControlClient) validateTransport(s Snapshot)error{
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

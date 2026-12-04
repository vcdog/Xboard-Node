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

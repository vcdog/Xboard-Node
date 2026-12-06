package snell

import (
 "errors"
 "net/netip"
)

func ValidNetworkListenIP(value string) bool {
 ip,e:=netip.ParseAddr(value)
 return e==nil&&ip.Is4()&&ip.String()==value&&(ip.IsUnspecified()||ip.IsGlobalUnicast()&&!ip.IsLoopback())
}
func(c *ControlClient) WithNetworkListenIP(ip string)(*ControlClient,error){
 if !ValidNetworkListenIP(ip)||c.ingressIP!=""||c.shadowLab!=nil||c.resetDrain||c.quotaReservation{
  return nil,errors.New("snell: invalid normal network consent")
 }
 next:=*c;next.networkListenIP=ip;return &next,nil
}
func(c *ControlClient) NetworkListenIP()string{return c.networkListenIP}
func(c *ControlClient) NetworkContract()int{if c.networkListenIP!=""{return 1};return 0}
func(c *ControlClient) validateNetwork(s Snapshot)error{
 if s.NetworkContract!=c.NetworkContract()||(s.NetworkContract!=0&&(c.shadowLab!=nil||s.ShadowTLS!=nil||c.ingressIP!=""||s.IngressIP!=""||!c.billing||!c.isolate||c.resetDrain||c.quotaReservation)){
  return errors.New("snell: invalid managed network contract")
 }
 return nil
}

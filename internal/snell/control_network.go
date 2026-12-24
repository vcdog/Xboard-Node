package snell

import (
 "context"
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
 if (s.NetworkSubscriptionReady&&s.NetworkContract!=1)||s.NetworkContract!=c.NetworkContract()||(s.NetworkContract!=0&&(c.shadowLab!=nil||(s.ShadowTLS!=nil&&(c.networkShadow==nil||!s.ShadowTLS.Network))||c.ingressIP!=""||s.IngressIP!=""||!c.billing||!c.isolate||c.resetDrain||c.quotaReservation)){
  return errors.New("snell: invalid managed network contract")
 }
 return nil
}

 // Confirm only the still-leased applied user set. This never issues grants,
 // renews leases, or asserts external network reachability.
func(c *ControlClient) NetworkReady(ctx context.Context,nonce string,ids []int64)error{
 return c.NetworkReadyWithUDP(ctx,nonce,ids,false)
}

func(c *ControlClient) NetworkReadyWithUDP(ctx context.Context,nonce string,ids []int64,udp bool)error{
 if c.nodeID<=0||c.NetworkContract()!=1||!c.billing||!c.isolate||c.ingressIP!=""||c.shadowLab!=nil||c.resetDrain||c.quotaReservation||
    !reportIDPattern.MatchString(nonce)||ids==nil||len(ids)>MaxPSKPreviewUsers{
  return errors.New("snell: invalid normal network readiness")
 }
 seen:=map[int64]bool{};for _,id:=range ids{if id<=0||seen[id]{return errors.New("snell: invalid readiness user")};seen[id]=true}
 req:=struct{
  NodeID int64 `json:"node_id"`
  Nonce string `json:"nonce"`
  UserIDs []int64 `json:"user_ids"`
  UDPRelay bool `json:"udp_relay,omitempty"`
 }{c.nodeID,nonce,ids,udp}
 var reply struct{OK bool `json:"ok"`}
 if e:=c.post(ctx,"network/ready",req,&reply);e!=nil{return e}
 if !reply.OK{return errors.New("snell: normal network readiness not accepted")};return nil
}

package snell

import (
 "context"
 "errors"
 "net/netip"
)

// IngressConfig is a restricted lab endpoint, not an Internet proxy.
// The only target is the operator's local disposable TCP echo service.
type IngressConfig struct {
 ListenIP string `json:"listen_ip"`
 SourceIP string `json:"source_ip"`
 TargetPort int `json:"target_port"`
}
func privateV4(value string)bool{
 ip,e:=netip.ParseAddr(value)
 return e==nil&&ip.Is4()&&ip.IsPrivate()&&ip.String()==value
}
func(c IngressConfig) Validate()error{
 if !privateV4(c.ListenIP)||!privateV4(c.SourceIP)||c.TargetPort<1024||c.TargetPort>65535{
  return errors.New("snell: private IPv4 source/listener and high echo port required")
 }
 return nil
}
func(c *ControlClient) IngressPreview(ip string)*ControlClient{next:=*c;next.ingressIP=ip;return &next}
func(c *ControlClient) IngressIP()string{return c.ingressIP}

func(c *ControlClient) IngressReady(ctx context.Context,nonce string,ids []int64)error{
 if c.nodeID<=0||!privateV4(c.ingressIP)||!c.isolate||c.resetDrain||c.quotaReservation||
  !reportIDPattern.MatchString(nonce)||ids==nil||len(ids)>MaxPSKPreviewUsers{
  return errors.New("snell: invalid ingress readiness request")
 }
 seen:=map[int64]bool{};for _,id:=range ids{if id<=0||seen[id]{return errors.New("snell: invalid ingress user identity")};seen[id]=true}
 var reply struct{OK bool `json:"ok"`}
 if e:=c.post(ctx,"ingress/ready",struct{
  NodeID int64 `json:"node_id"`
  Nonce string `json:"nonce"`
  ListenIP string `json:"listen_ip"`
  UserIDs []int64 `json:"user_ids"`
 }{c.nodeID,nonce,c.ingressIP,ids},&reply);e!=nil{return e}
 if !reply.OK{return errors.New("snell: ingress readiness not accepted")}
 return nil
}

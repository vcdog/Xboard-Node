package snell

import(
 "context"
 "errors"
)

// ShadowTLSReady confirms only a locally applied, still leased snapshot.
// It is not a grant, accounting receipt, public reachability proof or lease renewal.
func(c *ControlClient) ShadowTLSReady(ctx context.Context,nonce string,generation int64,ids []int64)error{
 if c.nodeID<=0||c.shadowLab==nil||!c.billing||!c.isolate||c.resetDrain||c.quotaReservation||
   !reportIDPattern.MatchString(nonce)||generation<=0||ids==nil||len(ids)>MaxPSKPreviewUsers{
  return errors.New("snell: invalid local transport readiness")
 }
 seen:=map[int64]bool{};for _,id:=range ids{if id<=0||seen[id]{return errors.New("snell: invalid readiness identity")};seen[id]=true}
 req:=struct{
  NodeID int64 `json:"node_id"`
  Nonce string `json:"nonce"`
  Generation int64 `json:"generation"`
  UserIDs []int64 `json:"user_ids"`
 }{c.nodeID,nonce,generation,ids}
 var reply struct{OK bool `json:"ok"`}
 if e:=c.post(ctx,"shadowtls/ready",req,&reply);e!=nil{return e}
 if !reply.OK{return errors.New("snell: local transport readiness not accepted")};return nil
}

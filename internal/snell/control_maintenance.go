package snell

import (
 "context"
 "errors"
)

const MaxMaintenanceNodes=64

type MaintenanceChallenge struct {
 ScopeID int64 `json:"scope_id"`
 Challenge *string `json:"challenge"`
 NodeIDs []int64 `json:"node_ids"`
}
type MaintenanceNodeProof struct {
 NodeID int64 `json:"node_id"`
 PendingReports int `json:"pending_reports"`
 BlockedGrants int `json:"blocked_grants"`
 CaptureSequence uint64 `json:"capture_sequence"`
 Digest string `json:"digest"`
}

func(c *ControlClient) MaintenanceCheck(ctx context.Context)(MaintenanceChallenge,error){
 var r MaintenanceChallenge
 if c.nodeID!=0{return r,errors.New("snell: Machine maintenance client required")}
 if e:=c.post(ctx,"maintenance/check",struct{}{},&r);e!=nil{return r,e}
 if r.ScopeID!=c.scopeID||r.NodeIDs==nil||len(r.NodeIDs)>MaxMaintenanceNodes||
  (r.Challenge==nil&&len(r.NodeIDs)!=0)||(r.Challenge!=nil&&!reportIDPattern.MatchString(*r.Challenge)){
  return MaintenanceChallenge{},errors.New("snell: invalid maintenance challenge")
 }
 var last int64
 for _,id:=range r.NodeIDs{if id<=last{return MaintenanceChallenge{},errors.New("snell: invalid maintenance node identities")};last=id}
 return r,nil
}
func(c *ControlClient) MaintenanceAck(ctx context.Context,challenge MaintenanceChallenge,proof []MaintenanceNodeProof)error{
 if c.nodeID!=0||challenge.ScopeID!=c.scopeID||challenge.Challenge==nil||!reportIDPattern.MatchString(*challenge.Challenge)||
  proof==nil||len(proof)!=len(challenge.NodeIDs)||len(proof)>MaxMaintenanceNodes{return errors.New("snell: invalid maintenance proof")}
 for i,n:=range proof{
  if n.NodeID!=challenge.NodeIDs[i]||n.PendingReports!=0||n.BlockedGrants!=0||n.CaptureSequence==0||n.CaptureSequence>9223372036854775807||
   !controlTokenPattern.MatchString(n.Digest){return errors.New("snell: incomplete maintenance proof")}
 }
 var reply struct{
  ScopeID int64 `json:"scope_id"`
  Challenge string `json:"challenge"`
  Accepted bool `json:"accepted"`
 }
 if e:=c.post(ctx,"maintenance/ack",struct{
  Challenge string `json:"challenge"`
  Nodes []MaintenanceNodeProof `json:"nodes"`
 }{*challenge.Challenge,proof},&reply);e!=nil{return e}
 if reply.ScopeID!=c.scopeID||reply.Challenge!=*challenge.Challenge||!reply.Accepted{return errors.New("snell: maintenance acknowledgement mismatch")}
 return nil
}

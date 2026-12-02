package snell

import (
 "context"
 "errors"
)

type DrainTarget struct {
 RequestID string `json:"request_id"`
 UserID int64 `json:"user_id"`
 GrantID string `json:"grant_id"`
 Revision int64 `json:"revision"`
 Acked bool `json:"acked"`
 Conflicted bool `json:"conflicted"`
}

func validDrainTarget(t DrainTarget)bool{
 return reportIDPattern.MatchString(t.RequestID)&&t.UserID>0&&controlTokenPattern.MatchString(t.GrantID)&&t.Revision>=0&&!(t.Acked&&t.Conflicted)
}
func validateDrainSnapshot(s Snapshot,expected bool)error{
 if (s.DrainTargets!=nil)!=expected{return errors.New("snell: missing or unexpected reset drain contract")}
 if !expected{return nil}
 if len(*s.DrainTargets)>MaxPSKPreviewUsers{return errors.New("snell: drain target capacity")}
 active:=map[string]bool{};for _,u:=range s.Users{active[u.GrantID]=true}
 seen:=map[string]bool{}
 for _,t:=range *s.DrainTargets{
  if !validDrainTarget(t)||active[t.GrantID]||seen[t.GrantID]{return errors.New("snell: inconsistent drain target")}
  seen[t.GrantID]=true
 }
 return nil
}

// Acknowledgement is only called by the accounting runner after local
// sealing, removal, final durable capture and settlement. The panel binds
// it to the exact scope/node/request/grant/revision.
func(c *ControlClient) AcknowledgeResetDrain(ctx context.Context,t DrainTarget)error{
 if !c.resetDrain||!validDrainTarget(t)||t.Conflicted{return errors.New("snell: invalid reset drain acknowledgement")}
 var out struct{
  RequestID string `json:"request_id"`
  GrantID string `json:"grant_id"`
  Revision int64 `json:"revision"`
  Acked bool `json:"acked"`
 }
 body:=struct{
  NodeID int64 `json:"node_id"`
  RequestID string `json:"request_id"`
  GrantID string `json:"grant_id"`
  Revision int64 `json:"revision"`
 }{c.nodeID,t.RequestID,t.GrantID,t.Revision}
 if e:=c.post(ctx,"drain/ack",body,&out);e!=nil{return e}
 if !out.Acked||out.RequestID!=t.RequestID||out.GrantID!=t.GrantID||out.Revision!=t.Revision{
  return errors.New("snell: mismatched reset drain acknowledgement")
 }
 return nil
}

//go:build linux

package snell

import (
 "context"
 "errors"
 "sort"
 "time"
)

var ErrQuotaRecoveryRequired=errors.New("snell: quota admission requires reviewed recovery")

// Record the exact cumulative authorization before any local runtime is
// allowed to use it. An old process may have consumed uncheckpointed bytes;
// never recreate its budget solely from the server's last settled counter.
type quotaAdmission struct{
 UserID int64 `json:"user_id"`
 RawLimit int64 `json:"raw_limit"`
 RawUsed int64 `json:"raw_used,omitempty"` // proven cumulative use before this generation
 Generation string `json:"generation"`
}

// PrepareQuotaAdmission is a durable prerequisite, NOT permission to
// forward traffic. The caller must retain one budget per grant and use
// RaiseLimit for monotonic top-ups, never construct a fresh one on refresh.
func(a *AccountingReporter) PrepareQuotaAdmission(uid int64,grant string,limit int64)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota||!a.quotaHandoffDone||
  uid<=0||limit<=0||!controlTokenPattern.MatchString(grant){
  return errors.New("snell: quota admission unavailable")
 }
 if _,blocked:=a.state.Blocked[grant];blocked{return errors.New("snell: blocked quota grant")}
 old,exists:=a.state.QuotaAdmissions[grant]
 if exists{
  if old.Generation!=a.state.Generation&&!a.resumedQuota{return ErrQuotaRecoveryRequired}
  if old.UserID!=uid||limit<old.RawLimit||old.RawUsed>limit{return errors.New("snell: quota admission identity or limit regression")}
  if old.Generation==a.state.Generation&&limit==old.RawLimit{return nil}
 }else if !a.fresh&&!a.resumedQuota{
  // Existing state can contain pre-reservation usage not bound to this
  // ledger. Require a reviewed cold migration, not an implicit upgrade.
  return ErrQuotaRecoveryRequired
 }
 if !exists&&len(a.state.QuotaAdmissions)>=maxBlockedGrants{return errors.New("snell: quota admission capacity")}
 next:=a.state
 next.QuotaAdmissions=make(map[string]quotaAdmission,len(a.state.QuotaAdmissions)+1)
 for k,v:=range a.state.QuotaAdmissions{next.QuotaAdmissions[k]=v}
 next.QuotaAdmissions[grant]=quotaAdmission{UserID:uid,RawLimit:limit,RawUsed:old.RawUsed,Generation:a.state.Generation}
 return a.save(next)
}

// The owner identity is saved by Begin. A consumed clean checkpoint
// must additionally pass the panel's one-time owner handoff.
func(a *AccountingReporter) QuotaControlForRun()(*ControlClient,error){
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota||!a.quotaHandoffDone||!reportIDPattern.MatchString(a.state.QuotaInstance){
  return nil,errors.New("snell: quota instance not durable")
 }
 next:=*a.client;next.quotaInstance=a.state.QuotaInstance
 return &next,nil
}

// Return the previously proven used bytes, never the last settled server
// counter. Current process usage is measured separately in a fresh slot.
func(a *AccountingReporter) QuotaAdmissionBase(uid int64,grant string)(int64,error){
 a.mu.Lock();defer a.mu.Unlock()
 v,ok:=a.state.QuotaAdmissions[grant]
 if !ok||v.UserID!=uid||v.Generation!=a.state.Generation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota{return 0,errors.New("snell: quota admission not prepared")}
 return v.RawUsed,nil
}

type QuotaFinalUsage struct{
 Slot int
 UserID int64
 RawDelta int64
}

// Called only after the runtime has sealed every slot, removed all ACLs,
// closed transports, verified I/O quiescence and captured/settled the
// final counters. The marker is atomically consumed by the next Begin.
func(a *AccountingReporter) MarkQuotaClean(final map[string]QuotaFinalUsage)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota||
  (!a.fresh&&!a.resumedQuota)||!a.quotaHandoffDone||len(a.state.Pending)!=0{return errors.New("snell: quota shutdown not proven")}
 next:=a.state
 next.QuotaAdmissions=make(map[string]quotaAdmission,len(a.state.QuotaAdmissions))
 seen:=map[int]bool{}
 for g,v:=range a.state.QuotaAdmissions{
  if v.Generation==a.state.Generation{
   f,ok:=final[g]
   if !ok||f.Slot<=0||f.UserID!=v.UserID||f.RawDelta<0||seen[f.Slot]||f.RawDelta>v.RawLimit-v.RawUsed{
    return errors.New("snell: missing or invalid final quota usage")
   }
   counters:=a.state.Totals[int64(f.Slot)]
   if counters[0]>f.RawDelta||counters[1]!=f.RawDelta-counters[0]{return errors.New("snell: final quota counters not captured")}
   v.RawUsed+=f.RawDelta
   seen[f.Slot]=true
  }
  next.QuotaAdmissions[g]=v
 }
 for g:=range final{v,ok:=a.state.QuotaAdmissions[g];if !ok||v.Generation!=a.state.Generation{return errors.New("snell: unexpected final quota binding")}}
 next.QuotaClean=true
 if err:=a.save(next);err!=nil{return err}
 a.pausedQuota=true
 return nil
}

// A grant proven clean at an earlier orderly stop, not readmitted in this
// generation, can answer a later reset request without inventing counters.
// Unknown, dirty or already-active grants must use the normal drain path.
func(a *AccountingReporter) ProvePausedQuotaGrant(uid int64,grant string)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.resumedQuota||!a.quotaHandoffDone||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota{return nil}
 v,ok:=a.state.QuotaAdmissions[grant]
 if !ok||v.UserID!=uid||v.Generation==a.state.Generation{return nil}
 if a.state.DrainProofs[grant]==uid{return nil}
 next:=a.state;next.Blocked=copyBlocked(a.state.Blocked);next.DrainProofs=copyBlocked(a.state.DrainProofs)
 if err:=addBlocked(next.Blocked,uid,grant);err!=nil{return err}
 if err:=addBlocked(next.DrainProofs,uid,grant);err!=nil{return err}
 return a.save(next)
}

// Consume the previous panel owner once. Identical retries carry the same
// fsynced new owner and proofs. If the response is lost and the process
// crashes, we do not recreate the handoff or reclaim uncertain quota.
func(a *AccountingReporter) ResumeQuotaControl(ctx context.Context)(*ControlClient,error){
 a.drainMu.Lock();defer a.drainMu.Unlock()
 a.mu.Lock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota{
  a.mu.Unlock();return nil,errors.New("snell: quota handoff unavailable")
 }
 if a.quotaHandoffDone{a.mu.Unlock();return a.QuotaControlForRun()}
 type proof struct{
  GrantID string `json:"grant_id"`
  UserID int64 `json:"user_id"`
  RawUsed int64 `json:"raw_used"`
 }
 proofs:=make([]proof,0,len(a.state.QuotaAdmissions))
 for g,v:=range a.state.QuotaAdmissions{
  if _,blocked:=a.state.Blocked[g];blocked{continue}
  proofs=append(proofs,proof{g,v.UserID,v.RawUsed})
 }
 sort.Slice(proofs,func(i,j int)bool{return proofs[i].GrantID<proofs[j].GrantID})
 from,to:=a.previousQuotaInstance,a.state.QuotaInstance
 a.mu.Unlock()
 if len(proofs)>2000||!reportIDPattern.MatchString(from)||!reportIDPattern.MatchString(to)||from==to{
  return nil,errors.New("snell: invalid quota handoff capacity or identity")
 }
 request:=struct{
  NodeID int64 `json:"node_id"`
  From string `json:"from_instance"`
  To string `json:"to_instance"`
  Proofs []proof `json:"proofs"`
 }{a.client.nodeID,from,to,proofs}
 var last error
 for i:=0;i<3;i++{
  if ctx.Err()!=nil{return nil,ctx.Err()}
  var out struct{From string `json:"from_instance"`;To string `json:"to_instance"`;Accepted bool `json:"accepted"`}
  last=a.client.post(ctx,"quota/handoff",request,&out)
  if last==nil{
   if !out.Accepted||out.From!=from||out.To!=to{return nil,errors.New("snell: quota handoff response mismatch")}
   a.mu.Lock()
   if a.poisoned||a.lock==nil||a.state.QuotaInstance!=to||a.pausedQuota{a.mu.Unlock();return nil,errors.New("snell: quota handoff state changed")}
   a.quotaHandoffDone=true
   a.mu.Unlock()
   return a.QuotaControlForRun()
  }
  if i<2{select{case <-ctx.Done():return nil,ctx.Err();case <-time.After(200*time.Millisecond):}}
 }
 return nil,last
}

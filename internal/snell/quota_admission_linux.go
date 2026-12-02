//go:build linux

package snell

import "errors"

var ErrQuotaRecoveryRequired=errors.New("snell: quota admission requires reviewed recovery")

// Record the exact cumulative authorization before any local runtime is
// allowed to use it. An old process may have consumed uncheckpointed bytes;
// never recreate its budget solely from the server's last settled counter.
type quotaAdmission struct{
 UserID int64 `json:"user_id"`
 RawLimit int64 `json:"raw_limit"`
 Generation string `json:"generation"`
}

// PrepareQuotaAdmission is a durable prerequisite, NOT permission to
// forward traffic. The caller must retain one budget per grant and use
// RaiseLimit for monotonic top-ups, never construct a fresh one on refresh.
func(a *AccountingReporter) PrepareQuotaAdmission(uid int64,grant string,limit int64)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||
  uid<=0||limit<=0||!controlTokenPattern.MatchString(grant){
  return errors.New("snell: quota admission unavailable")
 }
 if _,blocked:=a.state.Blocked[grant];blocked{return errors.New("snell: blocked quota grant")}
 old,exists:=a.state.QuotaAdmissions[grant]
 if exists{
  if old.Generation!=a.state.Generation{return ErrQuotaRecoveryRequired}
  if old.UserID!=uid||limit<old.RawLimit{return errors.New("snell: quota admission identity or limit regression")}
  if limit==old.RawLimit{return nil}
 }else if !a.fresh{
  // Existing state can contain pre-reservation usage not bound to this
  // ledger. Require a reviewed cold migration, not an implicit upgrade.
  return ErrQuotaRecoveryRequired
 }
 if !exists&&len(a.state.QuotaAdmissions)>=maxBlockedGrants{return errors.New("snell: quota admission capacity")}
 next:=a.state
 next.QuotaAdmissions=make(map[string]quotaAdmission,len(a.state.QuotaAdmissions)+1)
 for k,v:=range a.state.QuotaAdmissions{next.QuotaAdmissions[k]=v}
 next.QuotaAdmissions[grant]=quotaAdmission{UserID:uid,RawLimit:limit,Generation:a.state.Generation}
 return a.save(next)
}

// The generation is saved by Begin before this value is returned. A
// distinct local directory/process cannot reuse another process's lease.
func(a *AccountingReporter) QuotaControlForRun()(*ControlClient,error){
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||!reportIDPattern.MatchString(a.state.Generation){
  return nil,errors.New("snell: quota instance not durable")
 }
 next:=*a.client;next.quotaInstance=a.state.Generation
 return &next,nil
}

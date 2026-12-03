//go:build linux

package snell

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "sort"
 "time"
)

var ErrQuotaRecoveryRequired=errors.New("snell: quota admission requires reviewed recovery")

const maxQuotaHandoffProofs = 2000

type quotaHandoffProof struct {
 GrantID string `json:"grant_id"`
 UserID int64 `json:"user_id"`
 RawUsed int64 `json:"raw_used"`
}

type quotaHandoffIntent struct {
 Version int `json:"version"`
 From string `json:"from_instance"`
 To string `json:"to_instance"`
 Proofs []quotaHandoffProof `json:"proofs"`
 Digest string `json:"digest"`
 Accepted bool `json:"accepted"`
}

func quotaHandoffProofDigest(proofs []quotaHandoffProof) string {
 raw, _ := json.Marshal(proofs)
 sum := sha256.Sum256(raw)
 return hex.EncodeToString(sum[:])
}

// Proofs are frozen at clean shutdown and sorted by grant identity. A blocked
// grant is deliberately omitted: it must remain held for reset/reconciliation.
func quotaHandoffProofs(state accountingState) ([]quotaHandoffProof, error) {
 proofs := make([]quotaHandoffProof, 0, len(state.QuotaAdmissions))
 for grant, admission := range state.QuotaAdmissions {
  if uid, blocked := state.Blocked[grant]; blocked {
   if uid != admission.UserID {
    return nil, errors.New("snell: quota handoff blocked grant identity mismatch")
   }
   continue
  }
  if !controlTokenPattern.MatchString(grant) || admission.UserID <= 0 ||
   admission.RawLimit <= 0 || admission.RawUsed < 0 || admission.RawUsed > admission.RawLimit ||
   !reportIDPattern.MatchString(admission.Generation) {
   return nil, errors.New("snell: invalid quota handoff admission")
  }
  proofs = append(proofs, quotaHandoffProof{GrantID: grant, UserID: admission.UserID, RawUsed: admission.RawUsed})
 }
 sort.Slice(proofs, func(i, j int) bool { return proofs[i].GrantID < proofs[j].GrantID })
 if len(proofs) > maxQuotaHandoffProofs {
  return nil, errors.New("snell: quota handoff proof capacity exceeded")
 }
 return proofs, nil
}

func newQuotaHandoffIntent(state accountingState, to string) (*quotaHandoffIntent, error) {
 from := state.QuotaInstance
 if !reportIDPattern.MatchString(from) || !reportIDPattern.MatchString(to) || from == to {
  return nil, errors.New("snell: invalid quota handoff owner identity")
 }
 proofs, err := quotaHandoffProofs(state)
 if err != nil {
  return nil, err
 }
 return &quotaHandoffIntent{Version: 1, From: from, To: to, Proofs: proofs,
  Digest: quotaHandoffProofDigest(proofs)}, nil
}

// Pending intents must still match the frozen admissions exactly. Accepted
// intents retain their original proof after new-generation admissions evolve.
func validateQuotaHandoffIntent(state accountingState) error {
 intent := state.QuotaHandoff
 if intent == nil {
  return nil
 }
 if state.QuotaClean || intent.Version != 1 ||
  !reportIDPattern.MatchString(intent.From) || !reportIDPattern.MatchString(intent.To) ||
  intent.From == intent.To || intent.To != state.QuotaInstance ||
  len(intent.Proofs) > maxQuotaHandoffProofs || len(intent.Digest) != 64 {
  return errors.New("snell: invalid persisted quota handoff intent")
 }
 previous := ""
 for _, proof := range intent.Proofs {
  if !controlTokenPattern.MatchString(proof.GrantID) || proof.UserID <= 0 || proof.RawUsed < 0 ||
   (previous != "" && proof.GrantID <= previous) {
   return errors.New("snell: invalid persisted quota handoff proof")
  }
  previous = proof.GrantID
 }
 if quotaHandoffProofDigest(intent.Proofs) != intent.Digest {
  return errors.New("snell: quota handoff proof digest mismatch")
 }
 if !intent.Accepted {
  expected, err := quotaHandoffProofs(state)
  if err != nil || quotaHandoffProofDigest(expected) != intent.Digest {
   return errors.New("snell: pending quota handoff no longer matches durable admissions")
  }
 }
 return nil
}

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
 if a.client.quotaReservation{
  if _,err:=quotaHandoffProofs(next);err!=nil{return err}
  next.QuotaHandoff=nil
 }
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

// ResumeQuotaControl replays the exact fsynced handoff intent. If the panel
// committed but its ACK was lost, a process restart sends the same owner pair
// and byte-for-byte proof set. A committed intent is persisted before runtime
// admission; a later dirty restart is blocked rather than reusing that owner.
func(a *AccountingReporter)ResumeQuotaControl(ctx context.Context)(*ControlClient,error){
 a.drainMu.Lock();defer a.drainMu.Unlock()
 a.mu.Lock()
 if !a.client.quotaReservation||!a.begun||a.poisoned||a.lock==nil||a.pausedQuota{
  a.mu.Unlock();return nil,errors.New("snell: quota handoff unavailable")
 }
 if a.quotaHandoffDone{a.mu.Unlock();return a.QuotaControlForRun()}
 if !a.resumedQuota||a.state.QuotaHandoff==nil||a.state.QuotaHandoff.Accepted{
  a.mu.Unlock();return nil,ErrQuotaRecoveryRequired
 }
 if err:=validateQuotaHandoffIntent(a.state);err!=nil{a.mu.Unlock();return nil,err}
 intent:=*a.state.QuotaHandoff
 intent.Proofs=append([]quotaHandoffProof(nil),intent.Proofs...)
 a.mu.Unlock()

 request:=struct{
  NodeID int64 `json:"node_id"`
  From string `json:"from_instance"`
  To string `json:"to_instance"`
  Proofs []quotaHandoffProof `json:"proofs"`
 }{a.client.nodeID,intent.From,intent.To,intent.Proofs}
 var last error
 for i:=0;i<3;i++{
  if ctx.Err()!=nil{return nil,ctx.Err()}
  var out struct{From string `json:"from_instance"`;To string `json:"to_instance"`;Accepted bool `json:"accepted"`}
  last=a.client.post(ctx,"quota/handoff",request,&out)
  if last==nil{
   if !out.Accepted||out.From!=intent.From||out.To!=intent.To{
    return nil,errors.New("snell: quota handoff response mismatch")
   }
   a.mu.Lock()
   if a.poisoned||a.lock==nil||a.state.QuotaInstance!=intent.To||a.pausedQuota{
    a.mu.Unlock();return nil,errors.New("snell: quota handoff state changed")
   }
   current:=a.state.QuotaHandoff
   if current==nil||current.From!=intent.From||current.To!=intent.To||current.Digest!=intent.Digest{
    a.mu.Unlock();return nil,errors.New("snell: durable quota handoff intent changed")
   }
   if !current.Accepted{
    next:=a.state
    accepted:=*current
    accepted.Accepted=true
    next.QuotaHandoff=&accepted
    if err:=a.save(next);err!=nil{a.mu.Unlock();return nil,err}
   }
   a.quotaHandoffDone=true
   a.mu.Unlock()
   return a.QuotaControlForRun()
  }
  if i<2{select{case <-ctx.Done():return nil,ctx.Err();case <-time.After(200*time.Millisecond):}}
 }
 return nil,last
}


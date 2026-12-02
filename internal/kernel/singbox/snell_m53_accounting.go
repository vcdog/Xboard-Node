//go:build xboard_snell_preview && linux

package singbox

import (
 "context"
 "errors"
 "strconv"
 "sync"
 "time"

 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// Explicit gated local preview runner. Captures the real ConnTracker
// periodically, atomically stages cumulative checkpoints and reports,
// stops serving on reporting failure, and flushes on orderly shutdown.
// No production CLI/dispatcher is registered.
func(s *SingBox) RunM5AccountingLocal(ctx context.Context,client *snellcfg.ControlClient,dir string,refresh,sample time.Duration,udp bool)(retErr error){
 if client==nil||s.IsRunning()||sample<100*time.Millisecond||sample>5*time.Second{return errors.New("snell: invalid local accounting runner")}
 reporter,err:=snellcfg.OpenAccountingReporter(client,dir);if err!=nil{return err}
 defer reporter.Close()
 if err=reporter.Begin(ctx);err!=nil{return err}
 if client.IsQuotaReservationPreview(){client,err=reporter.QuotaControlForRun();if err!=nil{return err}}
 runCtx,cancel:=context.WithCancel(ctx)
 defer cancel()
 grants:=map[int64]string{}
 bindings:=map[int]snellcfg.AccountingBinding{}
 slots:=map[string]int{}
 var grantMu,captureMu,readyMu sync.Mutex
 ready:=[]snellcfg.DrainTarget{}
 beforeApply:=func(snapshot *snellcfg.Snapshot)error{
  if !client.IsBillingPreview(){return nil}
  grantMu.Lock();defer grantMu.Unlock()
  if client.IsResetDrainPreview(){
   ct:=s.connTrackerSafe()
   for _,t:=range *snapshot.DrainTargets{
    slot,known:=slots[t.GrantID]
    if !known{continue} // no assertion about an unobserved/prior grant
    if bindings[slot].UserID!=t.UserID{return errors.New("snell: drain grant binding mismatch")}
    if e:=reporter.BlockGrant(t.UserID,t.GrantID);e!=nil{return e}
    if ct!=nil{ct.sealSnellSlot(slot)}
   }
  }
  if e:=filterM53Snapshot(snapshot,grants,bindings,slots,client.IsIsolationPreview(),reporter);e!=nil{return e}
  if client.IsQuotaReservationPreview(){
   ct:=s.connTrackerSafe()
   eligible:=snapshot.Users[:0]
   for _,u:=range snapshot.Users{
    if ct!=nil&&ct.snellQuotaPoisoned(u.AccountingSlot){
     if e:=reporter.BlockGrant(u.ID,u.GrantID);e!=nil{return e}
     continue
    }
    // Never publish a new or increased raw ceiling before fsync.
    if e:=reporter.PrepareQuotaAdmission(u.ID,u.GrantID,u.QuotaRawLimit);e!=nil{
     if errors.Is(e,snellcfg.ErrQuotaRecoveryRequired){continue}
     return e
    }
    eligible=append(eligible,u)
   }
   snapshot.Users=eligible
  }
  return nil
 }
 capture:=func(ct *ConnTracker,final bool)error{
  captureMu.Lock();defer captureMu.Unlock()
  if ct==nil{return nil}
  totals,_,_:=ct.GetUserTraffic()
  grantMu.Lock()
  copied:=make(map[int64]string,len(grants));for id,g:=range grants{copied[id]=g}
  bound:=make(map[int]snellcfg.AccountingBinding,len(bindings));for id,b:=range bindings{bound[id]=b}
  grantMu.Unlock()
  if client.IsIsolationPreview(){return reporter.CaptureEpochs(totals,bound,final)}
  if final{return reporter.CaptureFinal(totals,copied)}
  return reporter.Capture(totals,copied)
 }
 // Sample independently of network latency, with a bounded durable queue.
 // Failure of either worker stops authorization and retains staged reports.
 done:=make(chan error,2)
 wake:=make(chan struct{},1)
 afterApply:=func(snapshot snellcfg.Snapshot)error{
  if !client.IsResetDrainPreview(){return nil}
  candidates:=[]snellcfg.DrainTarget{}
  newlySealed:=[]snellcfg.DrainTarget{}
  ct:=s.connTrackerSafe()
  grantMu.Lock()
  for _,t:=range *snapshot.DrainTargets{
   if t.Acked||t.Conflicted{continue}
   if reporter.HasResetDrainProof(t.UserID,t.GrantID){candidates=append(candidates,t);continue}
   if slot,ok:=slots[t.GrantID];ok&&ct!=nil&&bindings[slot].UserID==t.UserID&&ct.snellSlotQuiescent(slot){
    newlySealed=append(newlySealed,t)
   }
  }
  grantMu.Unlock()
  // A captured, sealed slot cannot acquire new bytes. Persist its proof
  // before enqueueing ACK; the reporter will drain pending reports first.
  if len(newlySealed)>0{
   if e:=capture(ct,false);e!=nil{return e}
   for _,t:=range newlySealed{
    // Reopened, unproven accounting state remains available for reports
    // but must never be upgraded to a proof merely by observing new bytes.
    if !reporter.ResetDrainProofWritable(){continue}
    if e:=reporter.RecordResetDrainProof(t.UserID,t.GrantID);e!=nil{return e}
    candidates=append(candidates,t)
   }
  }
  readyMu.Lock();ready=candidates;readyMu.Unlock()
  if len(candidates)>0{select{case wake<-struct{}{}:default:}}
  return nil
 }
 go func(){
  ticker:=time.NewTicker(sample);defer ticker.Stop()
  for{
   select{
   case <-runCtx.Done():done<-nil;return
   case <-ticker.C:
    if e:=capture(s.connTrackerSafe(),false);e!=nil{done<-e;cancel();return}
    select{case wake<-struct{}{}:default:}
   }
  }
 }()
 go func(){
  for{
   select{
   case <-runCtx.Done():done<-nil;return
   case <-wake:
    if e:=reporter.Drain(runCtx);e!=nil{
     if runCtx.Err()!=nil{done<-nil}else{done<-e;cancel()}
     return
    }
    if client.IsResetDrainPreview(){
     readyMu.Lock();targets:=append([]snellcfg.DrainTarget(nil),ready...);readyMu.Unlock()
     for _,t:=range targets{
      if runCtx.Err()!=nil{break}
      if reporter.CanConfirmResetDrain(t.UserID,t.GrantID){
       // A final report may have advanced the panel revision. An ACK
       // rejection is safe; retry only with a newly applied snapshot.
       _=client.AcknowledgeResetDrain(runCtx,t)
      }
     }
    }
   }
  }
 }()
 finish:=func(){
  cancel()
  collectErr:=errors.Join(<-done,<-done)
  ct:=s.connTrackerSafe()
  s.Stop() // revoke/close and best-effort drain before final capture
  finalErr:=capture(ct,true)
  if finalErr==nil{flushCtx,stop:=context.WithTimeout(context.Background(),5*time.Second);finalErr=reporter.Drain(flushCtx);stop()}
  retErr=errors.Join(retErr,collectErr,finalErr)
 }
 // runM5Local invokes finish only after checking it owns a stopped box.
 // This caller already checked and owns this dedicated instance.
 err=s.runM5Local(runCtx,client,refresh,beforeApply,afterApply,finish,udp)
 return errors.Join(retErr,err)
}

// A grant gets its own immutable internal authenticated name and counter
// slot. Old tracked connections retain their old stats pointer. A new
// grant can be admitted without resetting counters or stopping other users.
const maxM53CounterSlots=100000
func filterM53Snapshot(snapshot *snellcfg.Snapshot,grants map[int64]string,bindings map[int]snellcfg.AccountingBinding,slots map[string]int,isolate bool,reporter *snellcfg.AccountingReporter)error{
 if !isolate{
  for _,u:=range snapshot.Users{if old,ok:=grants[u.ID];ok&&old!=u.GrantID{return errors.New("snell: billing epoch changed; revoke and reconcile before restart")}}
  for _,u:=range snapshot.Users{grants[u.ID]=u.GrantID}
  return nil
 }
 eligible:=make([]snellcfg.SnapshotUser,0,len(snapshot.Users))
 for _,u:=range snapshot.Users{
  if old,ok:=grants[u.ID];ok&&old!=u.GrantID{
   if err:=reporter.BlockGrant(u.ID,old);err!=nil{return err}
  }
  if reporter.IsGrantBlocked(u.ID,u.GrantID){continue}
  slot,ok:=slots[u.GrantID]
  if !ok{
   if len(bindings)>=maxM53CounterSlots{return errors.New("snell: counter slot capacity exhausted")}
   slot=len(bindings)+1
   slots[u.GrantID]=slot
   bindings[slot]=snellcfg.AccountingBinding{UserID:u.ID,GrantID:u.GrantID}
  }
  if bindings[slot].UserID!=u.ID{return errors.New("snell: grant user binding conflict")}
  u.AccountingSlot=slot;u.AuthName="billing-slot-"+strconv.Itoa(slot)
  grants[u.ID]=u.GrantID
  eligible=append(eligible,u)
 }
 snapshot.Users=eligible
 return nil
}

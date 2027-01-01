//go:build xboard_snell_preview && linux

package singbox

import (
 "context"
 "errors"
 "strconv"
 "sync"
 "sync/atomic"
 "time"

 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// Explicit gated local preview runner. Captures the real ConnTracker
// periodically, atomically stages cumulative checkpoints and reports,
// stops serving on reporting failure, and flushes on orderly shutdown.
// No production CLI/dispatcher is registered.
func(s *SingBox) RunM5AccountingLocal(ctx context.Context,client *snellcfg.ControlClient,dir string,refresh,sample time.Duration,udp bool)(retErr error){
 return s.runM5Accounting(ctx,client,dir,refresh,sample,udp,nil,nil)
}

// RunM6AccountingIngress is intentionally NOT a public generic proxy.
// It reuses the durable compatible accounting path for a private TCP lab.
func(s *SingBox) RunM6AccountingIngress(ctx context.Context,client *snellcfg.ControlClient,dir string,refresh,sample time.Duration,ingress snellcfg.IngressConfig)error{
 if client==nil||ingress.Validate()!=nil||client.IngressIP()!=ingress.ListenIP||
  !client.IsIsolationPreview()||client.IsResetDrainPreview()||client.IsQuotaReservationPreview(){return errors.New("snell: restricted ingress not authorized")}
 return s.runM5Accounting(ctx,client,dir,refresh,sample,false,&ingress,nil)
}
// R5 loopback candidate reuses the unchanged durable settlement pipeline.
// No public dispatcher, executable config, panel field or subscription gate.
func(s *SingBox) RunR5AccountingShadowTLS(ctx context.Context,client *snellcfg.ControlClient,dir string,refresh,sample time.Duration,shadow snellcfg.ShadowTLSConfig)error{
 if client==nil||shadow.Validate()!=nil||client.IngressIP()!=""||!client.IsIsolationPreview()||!client.IsBillingPreview()||
  client.IsResetDrainPreview()||client.IsQuotaReservationPreview(){return errors.New("snell: restricted ShadowTLS not authorized")}
 return s.runM5Accounting(ctx,client,dir,refresh,sample,false,nil,&shadow)
}
func(s *SingBox) runM5Accounting(ctx context.Context,client *snellcfg.ControlClient,dir string,refresh,sample time.Duration,udp bool,ingress *snellcfg.IngressConfig,shadow *snellcfg.ShadowTLSConfig)(retErr error){
 if client==nil||s.IsRunning()||sample<100*time.Millisecond||sample>5*time.Second{return errors.New("snell: invalid local accounting runner")}
 if client.IsDeviceSyncPreview()&&(!client.IsIsolationPreview()||client.IsResetDrainPreview()||client.IsQuotaReservationPreview()){return errors.New("snell: devices require native-compatible isolated accounting")}
 client=client.WithRuntimeWatch()
 reporter,err:=snellcfg.OpenAccountingReporter(client,dir);if err!=nil{return err}
 defer reporter.Close()
 reviewedSnapshot:=reporter.ReviewedSnapshotGate()
 begin:=reporter.Begin
 if client.IsBillingPreview(){begin=reporter.BeginSettlement}
 if err=begin(ctx);err!=nil{return err}
 if client.IsQuotaReservationPreview(){client,err=reporter.ResumeQuotaControl(ctx);if err!=nil{return err}}
 runCtx,cancel:=context.WithCancel(ctx)
 defer cancel()
 grants:=map[int64]string{}
 bindings:=map[int]snellcfg.AccountingBinding{}
 slots:=map[string]int{}
 var grantMu,captureMu,readyMu sync.Mutex
 var runtimeApplied atomic.Bool
 targets:=[]snellcfg.DrainTarget{}
 refreshHint:=make(chan struct{},1)
 beforeApply:=func(snapshot *snellcfg.Snapshot)error{
  if !client.IsBillingPreview(){return nil}
  grantMu.Lock();defer grantMu.Unlock()
  if reviewedSnapshot!=nil{
   if e:=reviewedSnapshot(*snapshot);e!=nil{return e}
   reviewedSnapshot=nil
  }
  if client.IsResetDrainPreview(){
   ct:=s.connTrackerSafe()
   for _,t:=range *snapshot.DrainTargets{
    if client.IsQuotaReservationPreview()&&!t.Acked&&!t.Conflicted{
     if e:=reporter.ProvePausedQuotaGrant(t.UserID,t.GrantID);e!=nil{return e}
    }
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
    base,e:=reporter.QuotaAdmissionBase(u.ID,u.GrantID);if e!=nil{return e}
    u.QuotaBaseUsed=base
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
 drain:=reporter.Drain
 if client.IsBillingPreview(){drain=reporter.DrainSettlement}
 deviceWake:=make(chan struct{},1)
 var deviceDone chan struct{}
 if client.IsDeviceSyncPreview(){
  deviceDone=make(chan struct{})
  go func(){defer close(deviceDone);s.runSnellDeviceSync(runCtx,client,func()map[int]snellcfg.AccountingBinding{
   grantMu.Lock();defer grantMu.Unlock()
   copy:=make(map[int]snellcfg.AccountingBinding,len(bindings));for k,v:=range bindings{copy[k]=v};return copy
  },deviceWake)}()
  defer func(){cancel();<-deviceDone}()
 }
 // Advisory runtime measurements never participate in settlement or lease renewal.
 if client.IsBillingPreview()&&client.IsIsolationPreview()&&!client.IsResetDrainPreview()&&!client.IsQuotaReservationPreview() {
  telemetryDone:=make(chan struct{})
  go func(){
   defer close(telemetryDone)
   interval:=snellcfg.DefaultRuntimeInterval
   timer:=time.NewTimer(time.Second);defer timer.Stop()
   wsTick:=time.NewTicker(10*time.Second);defer wsTick.Stop()
   for {
    httpDue:=false
    select {case <-runCtx.Done():return;case <-timer.C:httpDue=true;case <-wsTick.C:}
    grantMu.Lock()
    bound:=make(map[int]snellcfg.AccountingBinding,len(bindings))
    for slot,b:=range bindings{bound[slot]=b}
    grantMu.Unlock()
    users,metrics,ok:=s.snellNativeRuntime(bound,runtimeApplied.Load())
    if !ok{
     // Bootstrap/reload without a trustworthy sample: retry without
     // publishing fictitious zeros or generating panel requests.
     if httpDue{timer.Reset(5*time.Second)};continue
    }
    if !httpDue{client.QueueRuntimeMetrics(users,metrics);continue}
    requestCtx,stop:=context.WithTimeout(runCtx,3*time.Second)
    next,e:=client.ReportRuntimeMetrics(requestCtx,users,metrics)
    stop()
    if e==nil{interval=next}
    timer.Reset(interval)
   }
  }()
  defer func(){cancel();<-telemetryDone}()
 }
 // A removal may return before the last transport I/O exits. Revisit
 // all applied targets on every sampling tick, not just on snapshot apply.
 // Only sealed/quiescent slots with a durable capture may produce proof.
 proveDrains:=func(ct *ConnTracker)error{
  if !client.IsResetDrainPreview(){return nil}
  readyMu.Lock();pending:=append([]snellcfg.DrainTarget(nil),targets...);readyMu.Unlock()
  newlySealed:=[]snellcfg.DrainTarget{}
  grantMu.Lock()
  for _,t:=range pending{
   if t.Acked||t.Conflicted||reporter.HasResetDrainProof(t.UserID,t.GrantID){continue}
   if slot,ok:=slots[t.GrantID];ok&&ct!=nil&&bindings[slot].UserID==t.UserID&&ct.snellSlotQuiescent(slot){
    newlySealed=append(newlySealed,t)
   }
  }
  grantMu.Unlock()
  if len(newlySealed)>0{
   if e:=capture(ct,false);e!=nil{return e}
   for _,t:=range newlySealed{
    if !reporter.ResetDrainProofWritable(){continue}
    if e:=reporter.RecordResetDrainProof(t.UserID,t.GrantID);e!=nil{return e}
   }
  }
  return nil
 }
 afterApply:=func(snapshot snellcfg.Snapshot)error{
  runtimeApplied.Store(true)
  if client.IsDeviceSyncPreview(){select{case deviceWake<-struct{}{}:default:}}
  if !client.IsResetDrainPreview(){return nil}
  readyMu.Lock();targets=append([]snellcfg.DrainTarget(nil),(*snapshot.DrainTargets)...);readyMu.Unlock()
  // Sampler owns proof production, sender owns ACK. No network wait in apply.
  return nil
 }
 go func(){
  ticker:=time.NewTicker(sample);defer ticker.Stop()
  for{
   select{
   case <-runCtx.Done():done<-nil;return
   case <-ticker.C:
    ct:=s.connTrackerSafe()
    if e:=capture(ct,false);e!=nil{done<-e;cancel();return}
    if e:=proveDrains(ct);e!=nil{done<-e;cancel();return}
    select{case wake<-struct{}{}:default:}
   }
  }
 }()
 go func(){
  // One bounded ACK attempt per target/revision per second; successful
  // ACKs are not sent again until a genuinely different revision appears.
  type ackKey struct{request,grant string;revision int64}
  type ackState struct{at time.Time;ok bool}
  attempts:=map[ackKey]ackState{}
  for{
   select{
   case <-runCtx.Done():done<-nil;return
   case <-wake:
    if e:=drain(runCtx);e!=nil{
     if runCtx.Err()!=nil{done<-nil}else{done<-e;cancel()}
     return
    }
    if client.IsResetDrainPreview(){
     readyMu.Lock();pending:=append([]snellcfg.DrainTarget(nil),targets...);readyMu.Unlock()
     live:=map[ackKey]bool{}
     for _,t:=range pending{
      if t.Acked||t.Conflicted{continue}
      k:=ackKey{t.RequestID,t.GrantID,t.Revision};live[k]=true
      if runCtx.Err()!=nil{break}
      old:=attempts[k];if old.ok||(!old.at.IsZero()&&time.Since(old.at)<time.Second){continue}
      if reporter.CanConfirmResetDrain(t.UserID,t.GrantID){
       e:=client.AcknowledgeResetDrain(runCtx,t)
       attempts[k]=ackState{at:time.Now(),ok:e==nil}
       // A committed final report can advance revision after the snapshot.
       // Request a fresh authoritative snapshot; never guess a revision.
       if errors.Is(e,snellcfg.ErrControlDenied){select{case refreshHint<-struct{}{}:default:}}
      }
     }
     for k:=range attempts{if !live[k]{delete(attempts,k)}}
    }
   }
  }
 }()
 finish:=func(){
  cancel()
  first,second:=<-done,<-done
  collectErr:=errors.Join(first,second)
  sealable:=func(e error)bool{return e==nil||errors.Is(e,snellcfg.ErrSettlementTransient)||errors.Is(e,snellcfg.ErrSettlementCapacity)||errors.Is(e,snellcfg.ErrLocalBudget)}
  if deviceDone!=nil{<-deviceDone}
  ct:=s.connTrackerSafe()
  quota:=client.IsQuotaReservationPreview()
  managed:=reporter.ManagedRecovery()
  if (quota||managed)&&ct!=nil{ct.sealAllQuotaSlots()}
  s.Stop() // revoke/close and best-effort drain before final capture
  var final map[string]snellcfg.QuotaFinalUsage
  proven:=!quota
  if quota{
   final=map[string]snellcfg.QuotaFinalUsage{}
   if ct==nil{proven=true}else{
    deadline:=time.Now().Add(2*time.Second)
    for{
     usage,ok:=ct.finalQuotaUsage()
     if ok{
      proven=true
      for slot,n:=range usage{
       b,exists:=bindings[slot];if !exists{proven=false;break}
       final[b.GrantID]=snellcfg.QuotaFinalUsage{Slot:slot,UserID:b.UserID,RawDelta:n}
      }
      break
     }
     if !time.Now().Before(deadline){break}
     time.Sleep(10*time.Millisecond)
    }
   }
  }
  var finalErr error
  if managed {
   if ct==nil&&runtimeApplied.Load()&&len(bindings)>0{finalErr=snellcfg.ErrRecoveryReview}
   if ct!=nil{
    deadline:=time.Now().Add(2*time.Second)
    for !ct.allSnellIOQuiet(){
     if time.Now().After(deadline){finalErr=snellcfg.ErrRecoveryReview;break}
     time.Sleep(10*time.Millisecond)
    }
   }
  }
  if finalErr==nil{
   if managed&&ct==nil{finalErr=reporter.CaptureEpochs(map[int][2]int64{},bindings,true)}else{finalErr=capture(ct,true)}
  }
  if managed&&finalErr==nil&&sealable(first)&&sealable(second){
   finalErr=reporter.SealFinal()
  }
  if finalErr==nil{flushCtx,stop:=context.WithTimeout(context.Background(),5*time.Second);finalErr=drain(flushCtx)
   if managed&&finalErr==context.DeadlineExceeded{finalErr=snellcfg.ErrSettlementTransient}
   stop()}
  if managed&&errors.Is(collectErr,snellcfg.ErrLocalBudget)&&sealable(first)&&sealable(second)&&finalErr==nil{
   // A successful terminal capture and drain consumed the reserved slots.
   // Re-admission still requires a fresh disk and checkpoint preflight.
   collectErr=snellcfg.ErrSettlementTransient
  }
  if quota&&proven&&ctx.Err()!=nil&&collectErr==nil&&finalErr==nil{
   finalErr=reporter.MarkQuotaClean(final)
  }else if quota&&!proven{
   finalErr=errors.Join(finalErr,errors.New("snell: final quota usage not proven; restart recovery required"))
  }
  retErr=errors.Join(retErr,collectErr,finalErr)
 }
 // runM5Local invokes finish only after checking it owns a stopped box.
 // This caller already checked and owns this dedicated instance.
 err=s.runM5Control(runCtx,client,refresh,beforeApply,afterApply,finish,udp,refreshHint,ingress,shadow)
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
  if reporter.IsGrantRetired(u.GrantID){continue}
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

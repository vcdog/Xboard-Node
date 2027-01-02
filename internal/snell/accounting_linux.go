//go:build linux

package snell

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "sync"
 "syscall"
 "time"

 "golang.org/x/sys/unix"
)

const maxAccountingPending=8
const maxLiveAccountingPending=6 // reserve two slots for orderly final capture
const maxAccountingState=8<<20
const maxBlockedGrants=100000

// AccountingBinding maps a process-local counter slot to its immutable real user and grant.
type AccountingBinding struct{UserID int64;GrantID string}

type accountingState struct{
 Life *lifecycle `json:"lifecycle,omitempty"`
 Origin string `json:"origin"`
 ScopeID int64 `json:"scope_id"`
 NodeID int64 `json:"node_id"`
 Billing bool `json:"billing"`
 Generation string `json:"generation"`
 BootID string `json:"boot_id,omitempty"`
 LastCaptureBootNanos int64 `json:"last_capture_boot_nanos,omitempty"`
 LastCaptureAt int64 `json:"last_capture_at_unix_nano,omitempty"`
 CaptureSequence uint64 `json:"capture_sequence,omitempty"`
 CaptureClockRegressed bool `json:"capture_clock_regressed,omitempty"`
 Totals map[int64][2]int64 `json:"totals"`
 Pending []TrafficReport `json:"pending"`
 Blocked map[string]int64 `json:"blocked_grants,omitempty"`
 Retired map[string]int64 `json:"retired_grants,omitempty"`
 Retirement *grantRetirementEvidence `json:"grant_retirement,omitempty"`
 // A proof records a permanently sealed, durably captured grant. It is
 // not a claim that the entire previous process shut down cleanly.
 DrainProofs map[string]int64 `json:"drain_proofs,omitempty"`
 QuotaAdmissions map[string]quotaAdmission `json:"quota_admissions,omitempty"`
 QuotaInstance string `json:"quota_instance,omitempty"`
 QuotaClean bool `json:"quota_clean,omitempty"`
 QuotaHandoff *quotaHandoffIntent `json:"quota_handoff,omitempty"`
}

// AccountingReporter owns one private state directory and one tracker
// generation. The report and its cumulative checkpoint are committed in
// the SAME fsynced file. A crash before a capture still loses uncheckpointed
// bytes: this is bounded sampling, not a per-packet durable WAL.
type AccountingReporter struct{
 mu sync.Mutex
 drainMu sync.Mutex
 client *ControlClient
 dir string
 lock *os.File
 state accountingState
 poisoned bool
 starting bool
 begun bool
 finalSample bool
 replayArchived bool
 // Existing state may have uncheckpointed usage from a previous process.
 // Only durable grant-specific drain proofs can survive reopening.
 fresh bool
 resumedQuota bool // only a consumed clean checkpoint may request a handoff
 previousQuotaInstance string
 quotaHandoffDone bool
 pausedQuota bool // terminal; no more capture/admission after proof
 liveSettlementErr error // prevents a second shutdown send after terminal live failure
}

func OpenAccountingReporter(client *ControlClient,dir string)(*AccountingReporter,error){
 if client==nil||!filepath.IsAbs(dir){return nil,errors.New("snell: invalid accounting directory")}
 if _,err:=OpenOutbox(dir);err!=nil{return nil,err}
 if _,err:=os.Lstat(filepath.Join(dir,"pending.json"));!os.IsNotExist(err){return nil,errors.New("snell: legacy pending outbox requires reconciliation")}
 fd,e:=unix.Open(filepath.Join(dir,".accounting.lock"),unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW,0600)
 if e!=nil{return nil,e}
 lock:=os.NewFile(uintptr(fd),"accounting.lock")
 if e=unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB);e!=nil{lock.Close();return nil,errors.New("snell: accounting directory already owned")}
 a:=&AccountingReporter{client:client,dir:dir,lock:lock}
 a.state=accountingState{Origin:client.origin,ScopeID:client.scopeID,NodeID:client.nodeID,Billing:client.billing,Totals:map[int64][2]int64{}}
 info,e:=os.Lstat(a.path())
 if os.IsNotExist(e){
  if client.recoveryMachine>0{
   entries,err:=os.ReadDir(dir)
   if err!=nil{a.Close();return nil,err}
   for _,item:=range entries{
    if strings.HasPrefix(item.Name(),"sealed-")||strings.HasPrefix(item.Name(),".traffic-")||item.Name()==".ha-initialized"{a.Close();return nil,ErrRecoveryReview}
   }
  }
  a.fresh=true;return a,nil
 }
 if e!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0077!=0||info.Sys().(*syscall.Stat_t).Uid!=uint32(os.Geteuid())||info.Size()>maxAccountingState{a.Close();return nil,errors.New("snell: invalid accounting state file")}
 raw,e:=os.ReadFile(a.path());if e!=nil{a.Close();return nil,e}
 if e=decodeCheckpoint(raw,&a.state);e!=nil{a.Close();return nil,errors.New("snell: malformed accounting state")}
 st:=a.state
 if st.Life!=nil&&st.Life.Machine!=client.recoveryMachine{a.Close();return nil,ErrRecoveryReview}
 if st.Origin!=client.origin||st.ScopeID!=client.scopeID||st.NodeID!=client.nodeID||st.Billing!=client.billing||!reportIDPattern.MatchString(st.Generation)||st.Totals==nil||len(st.Pending)>maxAccountingPending||!validCaptureWatermark(st.BootID,st.LastCaptureBootNanos,st.LastCaptureAt,st.CaptureSequence,st.CaptureClockRegressed){
  a.Close();return nil,errors.New("snell: accounting state binding mismatch")
 }
 for id,v:=range st.Totals{if id<=0||v[0]<0||v[1]<0{a.Close();return nil,errors.New("snell: invalid persisted totals")}}
 if len(st.Blocked)>maxBlockedGrants||(!client.isolate&&(len(st.Blocked)>0||st.Retirement!=nil)){a.Close();return nil,errors.New("snell: isolated state requires isolation mode")}
 for grant,uid:=range st.Blocked{if !controlTokenPattern.MatchString(grant)||uid<=0{a.Close();return nil,errors.New("snell: invalid blocked grant")}}
 if len(st.DrainProofs)>maxBlockedGrants||(!client.resetDrain&&len(st.DrainProofs)>0){a.Close();return nil,errors.New("snell: drain proof state requires reset drain mode")}
 for grant,uid:=range st.DrainProofs{
  if uid<=0||!controlTokenPattern.MatchString(grant)||st.Blocked[grant]!=uid{a.Close();return nil,errors.New("snell: invalid persisted drain proof")}
 }
 if st.QuotaInstance!=""&&!reportIDPattern.MatchString(st.QuotaInstance){a.Close();return nil,errors.New("snell: invalid quota instance")}
 if st.QuotaClean&&(st.QuotaInstance==""||len(st.Pending)!=0||st.QuotaHandoff!=nil){a.Close();return nil,errors.New("snell: invalid clean quota checkpoint")}
 if len(st.QuotaAdmissions)>maxBlockedGrants||(!client.quotaReservation&&(len(st.QuotaAdmissions)>0||st.QuotaInstance!=""||st.QuotaClean||st.QuotaHandoff!=nil)){
  a.Close();return nil,errors.New("snell: quota admission state requires reservation mode")
 }
 for grant,admission:=range st.QuotaAdmissions{
  if !controlTokenPattern.MatchString(grant)||admission.UserID<=0||admission.RawLimit<=0||admission.RawUsed<0||admission.RawUsed>admission.RawLimit||!reportIDPattern.MatchString(admission.Generation){
   a.Close();return nil,errors.New("snell: invalid persisted quota admission")
  }
 }
 if err:=validateQuotaHandoffIntent(st);err!=nil{a.Close();return nil,err}
 ids:=map[string]bool{}
 for _,r:=range st.Pending{
  if _,e=reportDigest(r);e!=nil||r.NodeID!=client.nodeID||(r.Grants!=nil)!=client.billing||ids[r.ReportID]{a.Close();return nil,errors.New("snell: invalid persisted report")}
  ids[r.ReportID]=true
 }
 return a,nil
}
func(a *AccountingReporter)path()string{return filepath.Join(a.dir,"traffic-state.json")}
func(a *AccountingReporter)Close()error{
 a.drainMu.Lock();defer a.drainMu.Unlock()
 a.mu.Lock();defer a.mu.Unlock()
 if a.lock==nil{return nil}
 f:=a.lock;a.lock=nil
 return f.Close()
}

func(a *AccountingReporter)save(next accountingState)(err error){
 if a.poisoned||a.lock==nil{return errors.New("snell: accounting writer unavailable")}
 // Treat any persistence error as fatal. Reopen the on-disk state before
 // attempting further sends; rename/fsync outcomes can be ambiguous.
 defer func(){if err!=nil{a.poisoned=true}}()
 if err=stamp(&next);err!=nil{return err}
 data,err:=encodeCheckpoint(next);if err!=nil{return err}
 if len(data)>maxAccountingState{return errors.New("snell: accounting state capacity exhausted")}
 f,err:=os.CreateTemp(a.dir,".traffic-");if err!=nil{return err}
 defer os.Remove(f.Name())
 if _,err=f.Write(data);err!=nil{f.Close();return err}
 if err=f.Sync();err!=nil{f.Close();return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(f.Name(),a.path());err!=nil{return err}
 d,err:=os.Open(a.dir);if err!=nil{return err}
 defer d.Close()
 if err=d.Sync();err!=nil{return err}
 a.state=next
 return nil
}

// Drain only removes an exact, verified ACK. Failed HTTP response retains
// the same ID/body, including the original user billing grant.
func(a *AccountingReporter)Drain(ctx context.Context)error{return a.drain(ctx,false)}

func(a *AccountingReporter)drain(ctx context.Context,retrySettlement bool)error{
 // At most one HTTP sender. Do not hold the state lock during network IO:
 // the sampler can durably append additional reports while the ACK is slow.
 a.drainMu.Lock();defer a.drainMu.Unlock()
 if retrySettlement&&a.liveSettlementErr!=nil{return a.liveSettlementErr}
 for{
  if err:=ctx.Err();err!=nil{return err}
  a.mu.Lock()
  if a.poisoned||a.lock==nil{a.mu.Unlock();return errors.New("snell: accounting writer unavailable")}
  if len(a.state.Pending)==0{a.mu.Unlock();return nil}
  if a.ManagedRecovery()&&!a.begun{
   if a.state.Life==nil||a.state.Life.Updated>time.Now().UnixNano(){a.mu.Unlock();return ErrRecoveryReview}
   if !a.replayArchived{
    if err:=a.archive();err!=nil{a.mu.Unlock();return err}
    a.replayArchived=true
   }
  }
  report:=a.state.Pending[0]
  a.mu.Unlock()
  var receipt Receipt
  var err error
  if retrySettlement{receipt,err=a.liveRetry(ctx,report)}else{receipt,err=a.client.Report(ctx,report)}
  if err!=nil{
   if retrySettlement&&ctx.Err()==nil{a.liveSettlementErr=err}
   return err
  }
  a.mu.Lock()
  if a.poisoned||a.lock==nil||len(a.state.Pending)==0||a.state.Pending[0].ReportID!=report.ReportID{
   a.mu.Unlock();return errors.New("snell: accounting ACK state changed")
  }
  next:=a.state
  next.Pending=append([]TrafficReport(nil),a.state.Pending[1:]...)
  if receipt.Status=="isolated"{
   next.Blocked=copyBlocked(a.state.Blocked)
   for _,uid:=range receipt.IsolatedUsers{
    if err=addBlocked(next.Blocked,uid,report.Grants[uid]);err!=nil{a.mu.Unlock();return err}
   }
  }
  if next.Life!=nil&&next.Life.Phase=="final_captured"&&len(next.Pending)==0&&len(next.Blocked)==0{
   x:=*next.Life;x.Phase="clean";next.Life=&x
  }
  err=a.save(next)
  a.mu.Unlock()
  if err!=nil{return err}
 }
}

// Blocked grants are durable, not a replacement for panel authorization.
func copyBlocked(old map[string]int64)map[string]int64{
 out:=make(map[string]int64,len(old))
 for grant,uid:=range old{out[grant]=uid}
 return out
}
func addBlocked(blocked map[string]int64,uid int64,grant string)error{
 if uid<=0||!controlTokenPattern.MatchString(grant){return errors.New("snell: invalid blocked grant")}
 if old,ok:=blocked[grant];ok{if old!=uid{return errors.New("snell: blocked grant identity conflict")};return nil}
 if len(blocked)>=maxBlockedGrants{return errors.New("snell: blocked grant capacity exhausted")}
 blocked[grant]=uid
 return nil
}
func(a *AccountingReporter) IsGrantBlocked(uid int64,grant string)bool{
 a.mu.Lock();defer a.mu.Unlock()
 _,ok:=a.state.Blocked[grant]
 _,retired:=a.state.Retired[grant]
 // Even a mismatched owner must not be authorized.
 return ok||retired
}
func(a *AccountingReporter) IsGrantRetired(grant string)bool{
 a.mu.Lock();defer a.mu.Unlock()
 return a.state.Retired[grant]!=0
}
func(a *AccountingReporter) BlockGrant(uid int64,grant string)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.begun||a.poisoned||a.lock==nil||!a.client.isolate||
  (a.client.quotaReservation&&!a.quotaHandoffDone){return errors.New("snell: isolation writer unavailable or quota handoff pending")}
 if owner,retired:=a.state.Retired[grant];retired{if owner!=uid{return ErrRecoveryReview};return nil}
 if old,ok:=a.state.Blocked[grant];ok&&old==uid{return nil}
 next:=a.state;next.Blocked=copyBlocked(a.state.Blocked)
 if err:=addBlocked(next.Blocked,uid,grant);err!=nil{return err}
 return a.save(next)
}

// Begin must run BEFORE starting a fresh ConnTracker. Outstanding reports
// from the old process are drained before resetting the cumulative baseline.

func validLinuxBootID(id string)bool{
 if len(id)!=36{return false}
 for i,c:=range id{
  if i==8||i==13||i==18||i==23{if c!='-'{return false};continue}
  if !strings.ContainsRune("0123456789abcdef",c){return false}
 }
 return true
}
func validCaptureWatermark(bootID string,bootNanos,wallNanos int64,sequence uint64,clockRegressed bool)bool{
 if bootID==""{return bootNanos==0&&wallNanos==0&&sequence==0&&!clockRegressed}
 return validLinuxBootID(bootID)&&bootNanos>0&&wallNanos>0&&sequence>0
}
func currentLinuxBootID()(string,error){
 raw,err:=os.ReadFile("/proc/sys/kernel/random/boot_id")
 if err!=nil{return "",errors.New("snell: Linux boot identity unavailable")}
 id:=strings.TrimSpace(string(raw))
 if !validLinuxBootID(id){return "",errors.New("snell: Linux boot identity invalid")}
 return id,nil
}
func currentLinuxBootNanos()(int64,error){
 var ts unix.Timespec
 if err:=unix.ClockGettime(unix.CLOCK_BOOTTIME,&ts);err!=nil{return 0,errors.New("snell: CLOCK_BOOTTIME unavailable")}
 if ts.Sec<0||ts.Sec>9223372036||ts.Nsec<0||ts.Nsec>=1_000_000_000{return 0,errors.New("snell: CLOCK_BOOTTIME value invalid")}
 value:=ts.Sec*1_000_000_000+ts.Nsec
 if value<=0{return 0,errors.New("snell: CLOCK_BOOTTIME value invalid")}
 return value,nil
}
// advanceCaptureWatermark is committed in the same fsynced file as totals
// and Pending Reports. It runs for zero-delta samples as a durable heartbeat.
func advanceCaptureWatermark(next *accountingState)error{
 bootID,err:=currentLinuxBootID();if err!=nil{return err}
 bootNanos,err:=currentLinuxBootNanos();if err!=nil{return err}
 if next.BootID!=""&&next.BootID!=bootID{return errors.New("snell: kernel reboot detected; previous crash window requires recovery review")}
 if next.LastCaptureBootNanos>bootNanos{return errors.New("snell: monotonic capture watermark moved backwards")}
 wallNanos:=time.Now().UTC().UnixNano()
 if wallNanos<=0{return errors.New("snell: wall clock unavailable for capture evidence")}
 if next.LastCaptureAt>0&&wallNanos<next.LastCaptureAt{
  next.CaptureClockRegressed=true
 }else{
  next.LastCaptureAt=wallNanos
 }
 if next.CaptureSequence==^uint64(0){return errors.New("snell: capture sequence exhausted")}
 next.BootID=bootID
 next.LastCaptureBootNanos=bootNanos
 next.CaptureSequence++
 return nil
}

func(a *AccountingReporter)Begin(ctx context.Context)error{return a.begin(ctx,false)}

func(a *AccountingReporter)begin(ctx context.Context,retrySettlement bool)error{
 a.mu.Lock()
 if a.begun||a.starting{a.mu.Unlock();return errors.New("snell: tracker generation already started")}
 a.starting=true
 a.mu.Unlock()
 defer func(){a.mu.Lock();a.starting=false;a.mu.Unlock()}()
 if a.ManagedRecovery()&&!a.fresh{
  a.mu.Lock()
  var reviewErr error
  if a.state.Life==nil{reviewErr=a.adoptLegacy()}
  if reviewErr==nil&&a.state.Life.Updated>time.Now().UnixNano(){reviewErr=ErrRecoveryReview}
  if reviewErr==nil{reviewErr=a.validateRetirementArchive()}
  a.mu.Unlock()
  if reviewErr!=nil{return reviewErr}
 }
 if err:=a.drain(ctx,retrySettlement);err!=nil{return err}
 a.mu.Lock();defer a.mu.Unlock()
 if a.begun{return errors.New("snell: tracker generation already started")}
 bootID,err:=currentLinuxBootID();if err!=nil{return err}
 if !a.fresh{
  if a.state.BootID==""{return errors.New("snell: legacy checkpoint has no durable capture watermark; recovery review required")}
  if a.state.BootID!=bootID&&!a.ManagedRecovery(){return errors.New("snell: previous kernel boot detected; uncheckpointed crash window is unknown")}
 }
 if a.client.quotaReservation&&a.state.QuotaHandoff!=nil&&a.state.QuotaHandoff.Accepted{
  // The prior process obtained the panel ACK but did not produce a new clean
  // shutdown checkpoint. Its traffic window is uncertain; never rotate owner.
  return ErrQuotaRecoveryRequired
 }
 id,err:=randomID();if err!=nil{return err}
 if a.ManagedRecovery(){
  if !a.client.isolate||!a.client.billing||a.client.resetDrain||a.client.quotaReservation{return ErrRecoveryReview}
  if err=a.budget(0);err!=nil{return err}
  if err=a.fenceInitialized();err!=nil{return err}
  if id,err=a.prepare(id);err!=nil{return err}
 }
 next:=a.state
 if a.ManagedRecovery(){next.Life=&lifecycle{Schema:1,Machine:a.client.recoveryMachine,Phase:"dirty"}}
 next.Generation=id;next.Totals=map[int64][2]int64{}
 next.BootID="";next.LastCaptureBootNanos=0;next.LastCaptureAt=0;next.CaptureSequence=0;next.CaptureClockRegressed=false
 resume:=false
 prior:=""
 if a.client.quotaReservation{
  switch{
  case next.QuotaHandoff!=nil:
   // A prior process persisted the intent but did not persist its ACK.
   // Reuse exactly the same target owner and proof set on this restart.
   prior=next.QuotaHandoff.From
   resume=true
  case next.QuotaClean:
   prior=next.QuotaInstance
   next.QuotaInstance=id
   intent,intentErr:=newQuotaHandoffIntent(a.state,id)
   if intentErr!=nil{return intentErr}
   next.QuotaHandoff=intent
   resume=true
  default:
   // Dirty restarts receive a fresh owner but cannot reuse old grants.
   // Their old reservations remain charged as outstanding conservative bounds.
   next.QuotaInstance=id
   next.QuotaHandoff=nil
  }
  next.QuotaClean=false
 }
 if err=advanceCaptureWatermark(&next);err!=nil{return err}
 if err=a.save(next);err!=nil{return err}
 a.resumedQuota=resume
 a.previousQuotaInstance=prior
 a.quotaHandoffDone=!resume
 a.begun=true
 return nil
}

// Capture stages all positive deltas without network access, even if a
// previous report is awaiting ACK. Regressions must be reconciled, never
// interpreted as a new generation while the process is alive.
func(a *AccountingReporter)Capture(totals map[int][2]int64,grants map[int64]string)error{
 return a.capture(totals,grants,nil,maxLiveAccountingPending)
}
// CaptureFinal is called after the listener has stopped and the background
// sampler/sender joined. Reserved slots reduce, not eliminate, the loss
// risk on a full queue or failed filesystem.
func(a *AccountingReporter)CaptureFinal(totals map[int][2]int64,grants map[int64]string)error{
 return a.capture(totals,grants,nil,maxAccountingPending)
}
// CaptureEpochs allows old and new grant counters for the same real user
// to coexist. Slot counters never reset within the tracker generation.
func(a *AccountingReporter)CaptureEpochs(totals map[int][2]int64,bindings map[int]AccountingBinding,final bool)error{
 if !a.client.isolate||bindings==nil{return errors.New("snell: epoch capture requires isolation bindings")}
 limit:=maxLiveAccountingPending;if final{limit=maxAccountingPending}
 return a.capture(totals,nil,bindings,limit)
}
func(a *AccountingReporter)capture(totals map[int][2]int64,grants map[int64]string,bindings map[int]AccountingBinding,limit int)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.begun||a.poisoned||a.lock==nil||a.pausedQuota||a.finalSample||
  (a.client.quotaReservation&&!a.quotaHandoffDone){return errors.New("snell: accounting generation unavailable or quota handoff pending")}
 current:=make(map[int64][2]int64,len(totals))
 for uid,v:=range totals{if uid<=0||v[0]<0||v[1]<0{return errors.New("snell: invalid counters")};current[int64(uid)]=v}
 for uid,v:=range a.state.Totals{n:=current[uid];if n[0]<v[0]||n[1]<v[1]{return errors.New("snell: counters regressed")}}
 type delta struct{row TrafficRow;grant string;slot int64}
 deltas:=make([]delta,0,len(current))
 for slot,v:=range current{
  old:=a.state.Totals[slot]
  u,d:=v[0]-old[0],v[1]-old[1]
  if u==0&&d==0{continue}
  if u>1<<40||d>1<<40{return errors.New("snell: sample delta exceeds report limit")}
  uid,g:=slot,grants[slot]
  if bindings!=nil{
   b,ok:=bindings[int(slot)];if !ok||b.UserID<=0{return errors.New("snell: missing epoch counter binding")}
   uid,g=b.UserID,b.GrantID
  }
  if a.client.billing&&!controlTokenPattern.MatchString(g){return errors.New("snell: missing captured billing grant")}
  if _,retired:=a.state.Retired[g];retired{return ErrRecoveryReview}
  deltas=append(deltas,delta{TrafficRow{uid,u,d},g,slot})
 }
 next:=a.state
 sort.Slice(deltas,func(i,j int)bool{if deltas[i].row.UserID==deltas[j].row.UserID{return deltas[i].slot<deltas[j].slot};return deltas[i].row.UserID<deltas[j].row.UserID})
 next.Pending=append([]TrafficReport(nil),a.state.Pending...)
 // One user can occur in several slot deltas. Each wire report still has
 // one row per real user, one grant per row and its own immutable ID.
 for len(deltas)>0{
  rows:=make([]TrafficRow,0,min(2000,len(deltas)))
  gs:=map[int64]string{}
  seen:=map[int64]bool{}
  remaining:=make([]delta,0)
  for _,v:=range deltas{
   if len(rows)>=2000||seen[v.row.UserID]{remaining=append(remaining,v);continue}
   rows=append(rows,v.row);seen[v.row.UserID]=true
   if a.client.billing{gs[v.row.UserID]=v.grant}
  }
  r,err:=NewTrafficReport(a.client.nodeID,rows);if err!=nil{return err}
  if a.client.billing{r.Grants=gs}
  if _,err=reportDigest(r);err!=nil{return err}
  next.Pending=append(next.Pending,r)
  if len(next.Pending)>limit{if a.ManagedRecovery(){return ErrLocalBudget};return errors.New("snell: pending report capacity exhausted")}
  deltas=remaining
 }
 next.Totals=current
 if err:=advanceCaptureWatermark(&next);err!=nil{return err}
 if a.ManagedRecovery()&&limit==maxLiveAccountingPending{
  raw,e:=json.Marshal(next);if e!=nil{return e}
  if e=a.budget(len(raw));e!=nil{return e}
 }
 if err:=a.save(next);err!=nil{return err}
 if a.ManagedRecovery()&&limit==maxAccountingPending{a.finalSample=true}
 return nil
}

// RecordResetDrainProof is called only after the runtime permanently seals
// the grant, removes its ACL, waits for every in-flight operation, and
// successfully captures the final counters. Pending reports may still exist.
// Persist before sending ACK so a restart after this point can retry safely.
func(a *AccountingReporter) RecordResetDrainProof(uid int64,grant string)error{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.resetDrain||!a.begun||a.poisoned||a.lock==nil||uid<=0||a.state.Blocked[grant]!=uid||
  (a.client.quotaReservation&&!a.quotaHandoffDone){
  return errors.New("snell: drain proof writer unavailable")
 }
 if a.state.DrainProofs[grant]==uid{return nil}
 if !a.fresh&&!a.resumedQuota{return errors.New("snell: prior process traffic has no proven final checkpoint")}
 if a.client.quotaReservation{v,ok:=a.state.QuotaAdmissions[grant];if !ok||v.UserID!=uid||v.Generation!=a.state.Generation{return errors.New("snell: no active quota admission for drain proof")}}
 next:=a.state;next.DrainProofs=copyBlocked(a.state.DrainProofs)
 if err:=addBlocked(next.DrainProofs,uid,grant);err!=nil{return err}
 return a.save(next)
}
func(a *AccountingReporter) HasResetDrainProof(uid int64,grant string)bool{
 a.mu.Lock();defer a.mu.Unlock()
 return a.client.resetDrain&&a.begun&&!a.poisoned&&a.lock!=nil&&uid>0&&a.state.Blocked[grant]==uid&&a.state.DrainProofs[grant]==uid
}
func(a *AccountingReporter) CanConfirmResetDrain(uid int64,grant string)bool{
 a.mu.Lock();defer a.mu.Unlock()
 if !a.client.resetDrain||!a.begun||a.poisoned||a.lock==nil||uid<=0||a.state.Blocked[grant]!=uid||a.state.DrainProofs[grant]!=uid||
  (a.client.quotaReservation&&!a.quotaHandoffDone){return false}
 for _,r:=range a.state.Pending{if r.Grants[uid]==grant{return false}}
 return true
}

func(a *AccountingReporter) ResetDrainProofWritable()bool{
 a.mu.Lock();defer a.mu.Unlock()
 return a.client.resetDrain&&(a.fresh||a.resumedQuota)&&a.begun&&!a.poisoned&&a.lock!=nil&&!a.pausedQuota&&
  (!a.client.quotaReservation||a.quotaHandoffDone)
}

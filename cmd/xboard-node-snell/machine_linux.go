//go:build linux && xboard_snell_preview

package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "sync"
 "syscall"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

const machineMarker=".machine-recovery-required"
const machineStopTimeout=25*time.Second
const machineStartStagger=250*time.Millisecond

type machineLog struct{
 mu sync.Mutex
 w io.Writer
}
func(l *machineLog)Write(b []byte)(int,error){
 l.mu.Lock();defer l.mu.Unlock()
 return l.w.Write(b)
}
type machineChild struct{
 id int64
 cmd *exec.Cmd
 done chan struct{}
 err error // written before closing done
 attempts int
 leaseTimer *time.Timer
 started time.Time
}

func syncDir(path string)error{
 f,e:=os.Open(path);if e!=nil{return e};defer f.Close()
 return f.Sync()
}

// A fsynced marker survives unclean supervisor exits and prevents
// automatic recovery from being mistaken for a clean accounting shutdown.
func claimMachine(dir string)(*os.File,error){
 fd,e:=unix.Open(filepath.Join(dir,".machine.lock"),unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC,0600)
 if e!=nil{return nil,e}
 f:=os.NewFile(uintptr(fd),"machine lock")
 if e=unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB);e!=nil{f.Close();return nil,errors.New("machine state already owned")}
 marker:=filepath.Join(dir,machineMarker)
 mark,e:=os.OpenFile(marker,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if e!=nil{f.Close();return nil,errors.New("machine recovery marker exists or unavailable")}
 _,e=mark.WriteString("Unclean if retained; review all node accounting state before manual recovery.\n")
 e=errors.Join(e,mark.Sync(),mark.Close(),syncDir(dir))
 if e!=nil{f.Close();return nil,e}
 return f,nil
}

func childConfig(c settings,id int64)(string,error){
 c.ManagedTLSSNI=nil // Machine-only policy; children get just the selected endpoint.
 c.OwnerMachineID=c.NativeMachineID;c.NodeID=id;c.NativeMachineID=0
 parent:=c.StateDir
 c.StateDir=filepath.Join(parent,"node-"+strconv.FormatInt(id,10))
 if e:=os.Mkdir(c.StateDir,0700);e!=nil&&!os.IsExist(e){return "",e}
 if e:=validateDir(c.StateDir);e!=nil{return "",e}
 if e:=syncDir(parent);e!=nil{return "",e}
 raw,e:=json.Marshal(c);if e!=nil{return "",e}
 f,e:=os.CreateTemp(c.StateDir,".config-*");if e!=nil{return "",e}
 defer os.Remove(f.Name())
 _,e=f.Write(raw);e=errors.Join(e,f.Sync(),f.Close())
 if e!=nil{return "",e}
 path:=filepath.Join(c.StateDir,"machine-child.json")
 if e=os.Rename(f.Name(),path);e!=nil{return "",e}
 return path,syncDir(c.StateDir)
}

func startMachineChild(ctx context.Context,exe string,c settings,id int64,events chan<- *machineChild,out io.Writer,continuity bool)(*machineChild,error){
 timer:=time.NewTimer(machineStartStagger)
 select{case <-ctx.Done():timer.Stop();return nil,ctx.Err();case <-timer.C:}
 path,e:=childConfig(c,id);if e!=nil{return nil,e}
 cmd:=exec.Command(exe,"run","--config",path)
 if continuity{cmd.Env=append(os.Environ(),"XSE_MACHINE_CONTINUITY=1")}
 // Never forward raw stderr or pass credentials as argv.
 cmd.Stdout=io.Discard;cmd.Stderr=&childDiagnostic{id:id,out:out}
 cmd.SysProcAttr=&syscall.SysProcAttr{Pdeathsig:syscall.SIGTERM}
 child:=&machineChild{id:id,cmd:cmd,done:make(chan struct{}),started:time.Now()}
 if e=cmd.Start();e!=nil{return nil,e}
 go func(){child.err=cmd.Wait();close(child.done);events<-child}()
 fmt.Fprintf(out,"machine node %d started (not listener readiness)\n",id)
 return child,nil
}

// Signal every selected child before waiting so one slow settlement does
// not postpone another's admission revocation. Never drop its state.
func stopMachineChildren(children map[int64]*machineChild,ids []int64,out io.Writer,faults machineFaults,c settings)error{
 var result error
 for _,id:=range ids{
  child:=children[id]
  if child==nil{continue}
  if child.leaseTimer!=nil{child.leaseTimer.Stop()}
  if e:=child.cmd.Process.Signal(syscall.SIGTERM);e!=nil{faults.isolate(id,"stop_signal",out);result=errors.Join(result,fmt.Errorf("node %d did not accept stop",id))}
 }
 deadline:=time.Now().Add(machineStopTimeout)
 for _,id:=range ids{
  child:=children[id]
  if child==nil{continue}
  timer:=time.NewTimer(max(0,time.Until(deadline)))
  select{
  case <-child.done:
  case <-timer.C:
   faults.isolate(id,"stop_timeout",out)
   _=child.cmd.Process.Kill()
   <-child.done
   result=errors.Join(result,fmt.Errorf("node %d stop timeout",id))
  }
  timer.Stop()
  if child.err!=nil{
   var exit *exec.ExitError
   if _,unsafe:=faults[id];!unsafe&&errors.As(child.err,&exit)&&(exit.ExitCode()==transientExit||exit.ExitCode()==capacityExit){
    faults.exited(child,out)
    delete(children,id)
    continue
   }
   faults.isolate(id,"unclean_stop",out)
   result=errors.Join(result,fmt.Errorf("node %d settlement or process failed",id))
  }
  if child.err==nil&&child.attempts>0&&!recoveryCheckpointSafe(c,id,false){
   // SIGTERM can interrupt a replacement before Begin has drained the FIFO.
   faults.isolate(id,"incomplete_replay",out)
   result=errors.Join(result,fmt.Errorf("node %d replay incomplete",id))
  }
  delete(children,id)
  fmt.Fprintf(out,"machine node %d exited\n",id)
 }
 return result
}

func machineIDs(children map[int64]*machineChild)[]int64{
 ids:=make([]int64,0,len(children));for id:=range children{ids=append(ids,id)};return ids
}

func runMachine(ctx context.Context,c settings,client *snell.ControlClient,out io.Writer)(retErr error){
 // Linux Pdeathsig is tied to the creating OS thread. Keep the
 // supervisor goroutine on that thread until all children are reaped.
 runtime.LockOSThread();defer runtime.UnlockOSThread()
 lock,e:=claimMachine(c.StateDir);if e!=nil{return e};defer lock.Close()
 out=&machineLog{w:out}
 children:=map[int64]*machineChild{}
 faults:=machineFaults{}
 recoveryCtx,cancelRecovery:=context.WithCancel(ctx)
 defer cancelRecovery()
 mgr:=&recoveryLoop{c:c,ctx:recoveryCtx,faults:faults,children:children,tasks:map[int64]string{},running:map[int64]bool{},requests:make(chan recoveryRequest),results:make(chan replayResult,2)}
 if e=mgr.restore();e!=nil{return e}
 socket,e:=mgr.serve();if e!=nil{return e};defer socket.Close()
 var journalErr error
 scopedFaults:=false
 saveFaults:=func(){if journalErr==nil{journalErr=mgr.persist()}}
 onExit:=func(child *machineChild){
  if children[child.id]!=child{return}
  delete(children,child.id)
  if child.leaseTimer!=nil{child.leaseTimer.Stop();if child.err==nil{return}}
  faults.exited(child,out)
  mgr.tasks[child.id]=taskID()
  saveFaults()
 }
 // At most 16 live children plus one bounded reconciliation of old
 // children; drain stale exit notifications before starting replacements.
 events:=make(chan *machineChild,2*snell.MaxMachineNodes)
 defer func(){
  retErr=errors.Join(retErr,stopMachineChildren(children,machineIDs(children),out,faults,c))
  cancelRecovery()
  for len(mgr.running)>0{mgr.finish(<-mgr.results)}
  saveFaults()
  retErr=errors.Join(retErr,journalErr)
  for _,fault:=range faults{if !scopedFaults&&fault.retryAt.IsZero(){retErr=errors.Join(retErr,errors.New("node recovery review required"));break}}
  if retErr==nil{
   if e:=os.Remove(filepath.Join(c.StateDir,machineMarker));e!=nil{retErr=e}else{retErr=syncDir(c.StateDir)}
  }
 }()
 exe,e:=os.Executable();if e!=nil{return e}
 var lease snell.MachineInventoryLease
 failures:=0
 var sampler machineSampler
 baseline:=client
 tlsManager:=snell.NewManagedTLS(c.NetworkShadowTLS,c.ManagedTLSSNI)
 var pendingListeners []snell.RetiredListener
 wanted:=map[int64]bool{}
 for{
  stopped:=confirmedMachineListeners(c,pendingListeners,wanted,children,faults)
  delay:=c.Refresh()
  deadline:=time.Now().Add(5*time.Second)
  if lease.ValidUntil.After(time.Now())&&lease.ValidUntil.Before(deadline){deadline=lease.ValidUntil}
  fetchCtx,stop:=context.WithDeadline(ctx,deadline)
  ids,retired,e:=client.WithTLSReport(tlsManager.Report()).WithRuntimeBuild(snell.RuntimeBuild{Tag:buildReleaseTag,Node:buildRevision,Core:buildCoreRevision}).InventoryWithLease(fetchCtx,c.NativeMachineID,stopped,faults.diagnostics(),&lease)
  stop()
  if ctx.Err()!=nil{return nil}
  mgr.batchLeaseUntil=time.Time{}
  mgr.batchAdmitted=nil
  if e!=nil{
   failures=min(6,failures+1)
   if !lease.RetainOnFailure(time.Now(),e){
    lease=snell.MachineInventoryLease{}
    mgr.cancelUnadmittedBatches(nil)
    _=stopMachineChildren(children,machineIDs(children),out,faults,c)
   }
   remaining:=max(0,time.Until(lease.ValidUntil))
   delay=snell.LeaseRetryDelay(failures,e,remaining)
   fmt.Fprintf(out,"inventory failed class=%d attempts=%d retry=%s lease_remaining=%s status=%d retry_after=%s\n",snell.ControlFailure(e),failures,delay,remaining,snell.ControlHTTPStatus(e),snell.ControlRetryAfter(e))
  }else{
   if failures>0{fmt.Fprintf(out,"inventory recovered after %d failures\n",failures)}
   failures=0
   if lease.Valid(time.Now()){fmt.Fprintf(out,"inventory authenticated at=%d valid_until=%d\n",lease.ReceivedAt.Unix(),lease.ValidUntil.Unix())}
   scopedFaults=lease.Valid(time.Now())
   if tlsManager!=nil&&scopedFaults{
    target:=tlsManager.Apply(ctx,lease.TLSDirective,time.Now())
    if (target==nil)!=(c.NetworkShadowTLS==nil)||(target!=nil&&c.NetworkShadowTLS!=nil&&*target!=*c.NetworkShadowTLS){
     next:=baseline
     var policyErr error
     if target!=nil{next,policyErr=baseline.WithNetworkShadowTLS(*target)}
     if policyErr==nil{client=next;c.NetworkShadowTLS=target;delay=min(delay,time.Second)}
    }
   }
   for _,child:=range children{child.armLease(lease.ValidUntil)}
   wanted=map[int64]bool{};for _,id:=range ids{wanted[id]=true}
   if lease.Valid(time.Now()){mgr.batchLeaseUntil=lease.ValidUntil;mgr.batchAdmitted=wanted;mgr.batchConfig=c}
   mgr.cancelUnadmittedBatches(mgr.batchAdmitted)
   var remove []int64
   for id:=range children{if !wanted[id]{remove=append(remove,id)}}
   _=stopMachineChildren(children,remove,out,faults,c)
   // Exit notifications from intentionally stopped children are stale.
   // Process current exits before reconciling the authenticated inventory.
   for draining:=true;draining;{
    select{
    case child:=<-events:
     onExit(child)
    default:draining=false
    }
   }
   if len(ids)==0&&len(children)==0&&len(faults)==0{checkMaintenance(ctx,c,client,out)}
   for _,id:=range ids{
    if ctx.Err()!=nil{return nil}
    if children[id]!=nil{continue}
    fault,failed:=faults[id]
    if failed {
     if fault.reason=="process_exit"&&!lease.Valid(time.Now()){continue}
     if !mgr.schedule(id){continue}
    }
    if !lease.ValidUntil.IsZero()&&time.Until(lease.ValidUntil)<=machineStartStagger{break}
    child,e:=startMachineChild(ctx,exe,c,id,events,out,lease.Valid(time.Now()))
    if e!=nil{if ctx.Err()!=nil{return nil};faults.isolate(id,"start_failed",out);continue}
    child.armLease(lease.ValidUntil)
    child.attempts=fault.attempts
    delete(faults,id);delete(mgr.tasks,id);if failed{saveFaults()}
    children[id]=child
   }
   if lease.Valid(time.Now()){mgr.replayWithdrawn(wanted)}
   // Answer a challenge only after reconciliation, and recheck kernel socket
   // state immediately before the next poll sends it.
   pendingListeners=confirmedMachineListeners(c,retired,wanted,children,faults)
  }
  // Diagnostic reporting is bounded and never decides admission or accounting.
  if e==nil{sampler.report(ctx,c,client,children)}
  if len(faults)>0||len(mgr.tasks)>0{saveFaults()}
  if journalErr!=nil{return journalErr}
  tick:=time.NewTimer(delay)
  waiting:=true
  for waiting{
   select{
   case <-ctx.Done():tick.Stop();return nil
   case <-tick.C:waiting=false
   case req:=<-mgr.requests:req.Reply<-mgr.answer(req)
   case result:=<-mgr.results:
    mgr.finish(result);saveFaults()
    if result.err==nil&&failures==0{tick.Stop();waiting=false}
   case child:=<-events:
    onExit(child)
   }
  }
 }
}

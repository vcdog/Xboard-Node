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
 c.NodeID=id;c.NativeMachineID=0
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

func startMachineChild(ctx context.Context,exe string,c settings,id int64,events chan<- *machineChild,out io.Writer)(*machineChild,error){
 timer:=time.NewTimer(machineStartStagger)
 select{case <-ctx.Done():timer.Stop();return nil,ctx.Err();case <-timer.C:}
 path,e:=childConfig(c,id);if e!=nil{return nil,e}
 cmd:=exec.Command(exe,"run","--config",path)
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
 onExit:=func(child *machineChild){
  if children[child.id]!=child{return}
  delete(children,child.id)
  faults.exited(child,out)
 }
 // At most 16 live children plus one bounded reconciliation of old
 // children; drain stale exit notifications before starting replacements.
 events:=make(chan *machineChild,2*snell.MaxMachineNodes)
 defer func(){
  retErr=errors.Join(retErr,stopMachineChildren(children,machineIDs(children),out,faults,c))
  if len(faults)>0{retErr=errors.Join(retErr,errors.New("node recovery review required"))}
  if retErr==nil{
   if e:=os.Remove(filepath.Join(c.StateDir,machineMarker));e!=nil{retErr=e}else{retErr=syncDir(c.StateDir)}
  }
 }()
 exe,e:=os.Executable();if e!=nil{return e}
 tick:=time.NewTicker(c.Refresh());defer tick.Stop()
 var sampler machineSampler
 var pendingListeners []snell.RetiredListener
 wanted:=map[int64]bool{}
 for{
  stopped:=confirmedMachineListeners(c,pendingListeners,wanted,children,faults)
  ids,retired,e:=client.WithRuntimeBuild(snell.RuntimeBuild{Tag:buildReleaseTag,Node:buildRevision,Core:buildCoreRevision}).MachineInventoryWithFaults(ctx,c.NativeMachineID,stopped,faults.diagnostics())
  if ctx.Err()!=nil{return nil}
  if e!=nil{
   // Transport or malformed inventory is not authorization. Existing
   // children still enforce their own leases; conservatively drain now.
   _=stopMachineChildren(children,machineIDs(children),out,faults,c)
   fmt.Fprintln(out,"machine inventory unavailable; no new children")
  }else{
   wanted=map[int64]bool{};for _,id:=range ids{wanted[id]=true}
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
    if failed{
     if fault.retryAt.IsZero()||time.Now().Before(fault.retryAt){continue}
     if !recoveryCheckpointSafe(c,id,true){faults.isolate(id,"unsafe_checkpoint",out);continue}
    }
    child,e:=startMachineChild(ctx,exe,c,id,events,out)
    if e!=nil{if ctx.Err()!=nil{return nil};faults.isolate(id,"start_failed",out);continue}
    child.attempts=fault.attempts
    delete(faults,id)
    children[id]=child
   }
   // Answer a challenge only after reconciliation, and recheck kernel socket
   // state immediately before the next poll sends it.
   pendingListeners=confirmedMachineListeners(c,retired,wanted,children,faults)
  }
  // Diagnostic reporting is bounded and never decides admission or accounting.
  if e==nil{sampler.report(ctx,c,client,children)}
  waiting:=true
  for waiting{
   select{
   case <-ctx.Done():return nil
   case <-tick.C:waiting=false
   case child:=<-events:
    onExit(child)
   }
  }
 }
}

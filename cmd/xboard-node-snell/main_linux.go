//go:build linux && xboard_snell_preview

// xboard-node-snell is an independent, loopback-only M6 preview executable.
// It does not register with the ordinary xboard-node dispatcher.
package main

import (
 "context"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "os/signal"
 "syscall"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
 "github.com/cedar2025/xboard-node/internal/kernel/singbox"
)

var buildRevision="development"
var buildCoreRevision="unknown"
var buildReleaseTag="unreleased"

func onlyCanceled(err error)bool{
 if err==nil{return false}
 if multi,ok:=err.(interface{Unwrap()[]error});ok{
  for _,e:=range multi.Unwrap(){if !onlyCanceled(e){return false}}
  return len(multi.Unwrap())>0
 }
 if wrapped:=errors.Unwrap(err);wrapped!=nil{return onlyCanceled(wrapped)}
 return err==context.Canceled
}

func command(args []string,out,stderr io.Writer)int{
 if len(args)==1&&args[0]=="version"{fmt.Fprintln(out,"xboard-node-snell m6-preview "+buildRevision);return 0}
 if len(args)==0||(args[0]!="run"&&args[0]!="check"&&args[0]!="machine-run"&&args[0]!="machine-check"&&args[0]!="machine-recover-drain"&&args[0]!="machine-state-format"&&args[0]!="machine-recover-grant"){
  fmt.Fprintln(stderr,"usage: xboard-node-snell {check|run|machine-check|machine-run|machine-state-format|machine-recover-grant} --config /absolute/private/config.json | version");return 2
 }
 flags:=flag.NewFlagSet(args[0],flag.ContinueOnError)
 // Do not echo arbitrary arguments (which may accidentally contain a token).
 flags.SetOutput(io.Discard)
 path:=flags.String("config",defaultConfig,"private configuration")
 var approval *string
 if args[0]=="machine-recover-grant"{approval=flags.String("approval","","root-owned grant retirement review")}
 if flags.Parse(args[1:])!=nil||flags.NArg()!=0{fmt.Fprintln(stderr,"invalid arguments");return 2}
 machine:=args[0]=="machine-state-format"||args[0]=="machine-run"||args[0]=="machine-check"||args[0]=="machine-recover-drain"||args[0]=="machine-recover-grant"
 c,client,e:=loadMode(*path,machine)
 if e!=nil{fmt.Fprintln(stderr,"configuration rejected:",e);return 2}
 if args[0]=="machine-state-format"{
  format,err:=machineStateFormat(c.StateDir)
  if err!=nil{fmt.Fprintln(stderr,"cannot determine Machine accounting compatibility");return 1}
  fmt.Fprintln(out,format);return 0
 }
 if args[0]=="check"||args[0]=="machine-check"{fmt.Fprintln(out,"configuration valid (local only; no network or billing operation)");return 0}
 if args[0]=="machine-recover-drain"{if os.Geteuid()==0{fmt.Fprintln(stderr,"recovery replay must run as the dedicated service account");return 2};if e=recoverMachinePending(c,out);e!=nil{fmt.Fprintln(stderr,"Machine recovery replay failed; preserve the recovery marker and all accounting state");return 1};return 0}
 if approval!=nil{
  if os.Geteuid()==0{fmt.Fprintln(stderr,"grant recovery must run as the dedicated service account");return 2}
  review,err:=readRetirementReview(*approval)
  if err!=nil{fmt.Fprintln(stderr,"grant recovery review is invalid");return 2}
  ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second)
  defer cancel()
  if recoverReviewedGrant(ctx,c,client,review)!=nil{fmt.Fprintln(stderr,"grant recovery refused; retain the ledger and fault evidence");return 1}
  fmt.Fprintln(out,"reviewed grant retired; normal Machine authentication and snapshot still required")
  return 0
 }
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
 defer stop()
 if machine{
  fmt.Fprintln(out,"Snell Edition M6 Machine loopback preview starting")
  if e=runMachine(ctx,c,client,out);e!=nil{
   fmt.Fprintln(stderr,"Machine supervisor failed; preserve state, inspect accounting and recovery marker before restart")
   return 1
  }
  fmt.Fprintln(out,"Snell Edition Machine stopped")
  return 0
 }
 if c.Ingress==nil{fmt.Fprintln(out,"Snell Edition M6 loopback preview starting")}else{fmt.Fprintln(out,"Snell Edition M6 restricted private ingress preview starting")}
 // The observation is diagnostic only. No user IDs, credentials, or
 // accounting evidence are written to this short-lived file.
 if c.OwnerMachineID>0&&os.Getenv("XSE_MACHINE_CONTINUITY")=="1"{client=client.WithContinuity()}
 client=client.WithRuntimeObserver(func(v snell.RuntimeObservation){snellconfig.WriteObservation(c.StateDir,v)})
 client=client.WithSettlementObserver(func(event string){
  if settlementEvent(event){fmt.Fprintln(stderr,"settlement",event)}
 })
 box:=singbox.New(config.KernelConfig{Type:"singbox",ConfigDir:c.StateDir,LogLevel:"error"})
 if c.Ingress==nil{e=box.RunM5AccountingLocal(ctx,client,c.StateDir,c.Refresh(),c.Sample(),c.EnableUDP)
 }else{e=box.RunM6AccountingIngress(ctx,client,c.StateDir,c.Refresh(),c.Sample(),*c.Ingress)}
 if e!=nil&&!(ctx.Err()!=nil&&onlyCanceled(e)){
  // Do not print arbitrary kernel / HTTP / persisted-state errors containing
  // client credentials. An unsuccessful stop is never reported as clean.
  if settlementOnly(e,snell.ErrSettlementCapacity){return capacityExit}
  if transientOnly(e){return transientExit}
  if errors.Is(e,snell.ErrSettlementInvalid)||errors.Is(e,snell.ErrControlDenied){return invalidSettlementExit}
  fmt.Fprintln(stderr,"Snell runtime failed; retain accounting state and inspect panel evidence before restart")
  return 1
 }
 fmt.Fprintln(out,"Snell Edition stopped")
 return 0
}
func main(){os.Exit(command(os.Args[1:],os.Stdout,os.Stderr))}

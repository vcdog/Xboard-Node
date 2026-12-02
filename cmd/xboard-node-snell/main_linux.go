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

 "github.com/cedar2025/xboard-node/internal/config"
 "github.com/cedar2025/xboard-node/internal/kernel/singbox"
)

var buildRevision="development"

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
 if len(args)==0||(args[0]!="run"&&args[0]!="check"){
  fmt.Fprintln(stderr,"usage: xboard-node-snell {check|run} --config /absolute/private/config.json | version");return 2
 }
 flags:=flag.NewFlagSet(args[0],flag.ContinueOnError)
 // Do not echo arbitrary arguments (which may accidentally contain a token).
 flags.SetOutput(io.Discard)
 path:=flags.String("config",defaultConfig,"private configuration")
 if flags.Parse(args[1:])!=nil||flags.NArg()!=0{fmt.Fprintln(stderr,"invalid arguments");return 2}
 c,client,e:=load(*path)
 if e!=nil{fmt.Fprintln(stderr,"configuration rejected:",e);return 2}
 if args[0]=="check"{fmt.Fprintln(out,"configuration valid (local only; no network or billing operation)");return 0}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
 defer stop()
 fmt.Fprintln(out,"Snell Edition M6 loopback preview starting")
 box:=singbox.New(config.KernelConfig{Type:"singbox",ConfigDir:c.StateDir,LogLevel:"error"})
 e=box.RunM5AccountingLocal(ctx,client,c.StateDir,c.refresh(),c.sample(),c.EnableUDP)
 if e!=nil&&!(ctx.Err()!=nil&&onlyCanceled(e)){
  // Do not print arbitrary kernel / HTTP / persisted-state errors containing
  // client credentials. An unsuccessful stop is never reported as clean.
  fmt.Fprintln(stderr,"Snell runtime failed; retain accounting state and inspect panel evidence before restart")
  return 1
 }
 fmt.Fprintln(out,"Snell Edition stopped")
 return 0
}
func main(){os.Exit(command(os.Args[1:],os.Stdout,os.Stderr))}

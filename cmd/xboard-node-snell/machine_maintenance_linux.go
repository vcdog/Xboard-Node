//go:build linux && xboard_snell_preview

package main

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"

 "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

// Only called by the sole Machine supervisor after all children were
// reaped with clean exit. Every historical ledger must actually exist.
// Keep all child writer locks until the authenticated ACK returns.
func maintenanceProof(c settings,client *snell.ControlClient,ctx context.Context,challenge snell.MaintenanceChallenge)error{
 if c.NodeID!=0||c.NativeMachineID<=0||challenge.ScopeID!=c.ScopeID||challenge.Challenge==nil{return errors.New("invalid Machine maintenance context")}
 locks:=make([]*os.File,0,len(challenge.NodeIDs))
 defer func(){for i:=len(locks)-1;i>=0;i--{_ = locks[i].Close()}}()
 proofs:=make([]snell.MaintenanceNodeProof,0,len(challenge.NodeIDs))
 for _,id:=range challenge.NodeIDs{
  dir:=filepath.Join(c.StateDir,"node-"+strconv.FormatInt(id,10))
  if e:=validateDir(dir);e!=nil{return fmt.Errorf("node %d maintenance state missing or invalid",id)}
  child,_,e:=loadMode(filepath.Join(dir,machineChildConfigName),false)
  if e!=nil||child.NodeID!=id||child.ScopeID!=c.ScopeID||child.PanelURL!=c.PanelURL||
   child.StateDir!=dir||child.TokenFile!=c.TokenFile{return fmt.Errorf("node %d maintenance child identity mismatch",id)}
  fd,e:=unix.Open(filepath.Join(dir,".accounting.lock"),unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW,0600)
  if e!=nil{return fmt.Errorf("node %d accounting lock unavailable",id)}
  lock:=os.NewFile(uintptr(fd),"maintenance accounting lock")
  locks=append(locks,lock)
  var st unix.Stat_t
  if unix.Fstat(fd,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=uint32(os.Geteuid())||st.Mode&0777!=0600||
   unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB)!=nil{return fmt.Errorf("node %d accounting writer not quiescent",id)}
  raw,e:=readPrivate(filepath.Join(dir,"traffic-state.json"),8<<20)
  if e!=nil{return fmt.Errorf("node %d durable ledger unavailable",id)}
  summary,e:=snell.SummarizeAccounting(raw,c.PanelURL,c.ScopeID,id)
  if e!=nil||summary.PendingReports!=0||summary.BlockedGrants!=0||summary.CaptureSequence==0||
   !summary.CheckpointWatermarkKnown||summary.CaptureClockRegressed||summary.QuotaInstancePresent{
   return fmt.Errorf("node %d local accounting drain incomplete",id)
  }
  sum:=sha256.Sum256(raw)
  proofs=append(proofs,snell.MaintenanceNodeProof{NodeID:id,CaptureSequence:summary.CaptureSequence,Digest:hex.EncodeToString(sum[:])})
 }
 return client.MaintenanceAck(ctx,challenge,proofs)
}

func checkMaintenance(ctx context.Context,c settings,client *snell.ControlClient,out io.Writer){
 // Old panels return an error; never turn that into a successful proof.
 challenge,e:=client.MaintenanceCheck(ctx)
 if e!=nil||challenge.Challenge==nil{return}
 if e=maintenanceProof(c,client,ctx,challenge);e!=nil{
  fmt.Fprintln(out,"Machine maintenance proof incomplete; admission remains paused")
  return
 }
 fmt.Fprintln(out,"Machine maintenance drain evidence acknowledged; awaiting panel audit")
}

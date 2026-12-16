//go:build linux && xboard_snell_preview

package snellctl

import (
 "context"
 "errors"
 "io"
 "net"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"
 "time"

 "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
 "golang.org/x/sys/unix"
)

type ConfigView struct{
 Mode string `json:"mode"`
 PanelURL string `json:"panel_url"`
 ScopeID int64 `json:"scope_id"`
 NodeID int64 `json:"node_id,omitempty"`
 MachineID int64 `json:"machine_id,omitempty"`
 StateDir string `json:"state_dir"`
 RefreshSeconds int `json:"refresh_seconds"`
 SampleMilliseconds int `json:"sample_milliseconds"`
 Watch bool `json:"watch"`
 WatchMode string `json:"watch_mode"`
 Devices bool `json:"devices"`
 UDP bool `json:"udp"`
 PrivateIngress bool `json:"private_ingress_preview"`
}
func view(c snellconfig.Settings)ConfigView{
 mode:="node";if c.NativeMachineID>0{mode="machine"}
 watch:=true;watchMode:="auto"
 if c.Watch!=nil{watch=*c.Watch;if watch{watchMode="enabled"}else{watchMode="disabled"}}
 return ConfigView{Mode:mode,PanelURL:c.PanelURL,ScopeID:c.ScopeID,NodeID:c.NodeID,MachineID:c.NativeMachineID,StateDir:c.StateDir,
  RefreshSeconds:c.RefreshSeconds,SampleMilliseconds:c.SampleMilliseconds,Watch:watch,WatchMode:watchMode,Devices:c.Devices,UDP:c.EnableUDP,PrivateIngress:c.Ingress!=nil}
}
type NodeView struct{
 ID int64 `json:"node_id"`
 Admission string `json:"panel_admission"`
 Writer string `json:"accounting_writer"`
 Runtime *snell.RuntimeObservation `json:"runtime,omitempty"`
 PID int `json:"pid,omitempty"`
 ListenerProbe string `json:"listener_probe"`
 AccountingState string `json:"accounting_state"`
 Accounting *snell.AccountingSummary `json:"accounting,omitempty"`
}
type LocalView struct{
 Config ConfigView `json:"config"`
 Inventory string `json:"inventory"`
 Nodes []NodeView `json:"nodes"`
 MachineMarker string `json:"machine_marker"`
 FreeBytes uint64 `json:"state_free_bytes"`
 StateProblem bool `json:"state_problem"`
 PanelBillingStatus string `json:"panel_billing_status,omitempty"`
 PanelBilling *snell.BillingMonthSummary `json:"panel_billing,omitempty"`
 PanelReconciliation *snell.BillingReconciliationSummary `json:"panel_reconciliation,omitempty"`
}
func exists(path string)bool{_,e:=os.Lstat(path);return !os.IsNotExist(e)}

// Check a pre-existing exclusive writer lock. Never create a lock file,
// never wait, and release an acquired shared probe immediately.
func writerState(dir,name string)string{
 path:=filepath.Join(dir,name)
 fd,e:=unix.Open(path,unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,0)
 if errors.Is(e,unix.ENOENT){return "absent"}
 if e!=nil{return "unknown"}
 defer unix.Close(fd)
 var st unix.Stat_t
 if unix.Fstat(fd,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=uint32(os.Geteuid())||st.Mode&0077!=0{return "unknown"}
 if e=unix.Flock(fd,unix.LOCK_SH|unix.LOCK_NB);e==nil{_ = unix.Flock(fd,unix.LOCK_UN);return "idle"}
 if errors.Is(e,unix.EWOULDBLOCK){return "held"}
 return "unknown"
}

func configLoad(path,mode string)(snellconfig.Settings,*snell.ControlClient,error){
 if mode=="node"||mode=="machine"{return snellconfig.LoadMode(path,mode=="machine")}
 if mode!="auto"{return snellconfig.Settings{},nil,errors.New("invalid mode")}
 c,client,e:=snellconfig.LoadMode(path,false);if e==nil{return c,client,nil}
 return snellconfig.LoadMode(path,true)
}
// Never dial a remote address from a diagnostic. A wildcard IPv4 listener
// accepts loopback; a specific network bind must belong to this host.
func networkProbeIP(ip string)string{
 if ip=="0.0.0.0"{return "127.0.0.1"}
 addrs,err:=net.InterfaceAddrs();if err!=nil{return ""}
 for _,addr:=range addrs{
  if local,ok:=addr.(*net.IPNet);ok&&local.IP.String()==ip{return ip}
 }
 return ""
}
func nodeView(c snellconfig.Settings,id int64,dir string,probe bool)NodeView{
 n:=NodeView{ID:id,Admission:"unknown",Writer:"unknown",ListenerProbe:"not_checked",AccountingState:"not_initialized"}
 if !exists(dir){n.Writer="absent";return n}
 if snellconfig.ValidateDir(dir)!=nil{n.AccountingState="invalid";return n}
 n.Writer=writerState(dir,".accounting.lock")
 if n.Writer=="held"{
  if obs,e:=snellconfig.ReadObservation(dir,c.ScopeID,id,time.Now());e==nil{
   // A local probe is only permitted on the exact configured listener.
   expected:="127.0.0.1";if c.Ingress!=nil{expected=c.Ingress.ListenIP}
   if c.NetworkListenIP!=""{expected=c.NetworkListenIP}
   if obs.ListenIP==expected{
    n.Runtime=&obs.RuntimeObservation;n.PID=obs.PID
    if probe&&obs.Listener&&obs.Users>0{
     target:=expected
     if c.NetworkListenIP!=""{target=networkProbeIP(expected)}
     n.ListenerProbe="unreachable"
     if target!=""{
      conn,e:=net.DialTimeout("tcp4",net.JoinHostPort(target,strconv.Itoa(obs.Port)),400*time.Millisecond)
      if e==nil{conn.Close();n.ListenerProbe="tcp_reachable"}
     }
    }
   }
  }
 }
 if exists(filepath.Join(dir,"pending.json")){n.AccountingState="legacy_pending";return n}
 path:=filepath.Join(dir,"traffic-state.json")
 if !exists(path){return n}
 raw,e:=snellconfig.ReadPrivate(path,8<<20)
 if e!=nil{n.AccountingState="invalid";return n}
 a,e:=snell.SummarizeAccounting(raw,c.PanelURL,c.ScopeID,id)
 if e!=nil{n.AccountingState="invalid";return n}
 n.AccountingState="checkpoint_read";n.Accounting=&a
 return n
}
func inspect(path,mode string,remote,probe,installed bool)(LocalView,error){
 result:=LocalView{Inventory:"not_checked",MachineMarker:"not_applicable",Nodes:[]NodeView{}}
 c,client,e:=configLoad(path,mode);if e!=nil{return result,e}
 if installed&&(c.StateDir!=stateDir||path!=configFile&&path!=detachedFile){return result,errors.New("installed state path mismatch")}
 result.Config=view(c)
 ids:=map[int64]bool{}
 var auth []int64
 if remote{
  ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second)
  if c.NodeID>0{auth,e=client.NodeInventory(ctx)}else{auth,e=client.MachineInventory(ctx,c.NativeMachineID)}
  cancel()
  if e!=nil{result.Inventory="unavailable"}else{result.Inventory="authenticated";for _,id:=range auth{ids[id]=true}}
 }
 if c.NodeID>0{ids[c.NodeID]=true}else{
  lock:=writerState(c.StateDir,".machine.lock")
  marker:=exists(filepath.Join(c.StateDir,".machine-recovery-required"))
  switch{case marker&&lock=="held":result.MachineMarker="active_run"
   case marker&&lock=="idle"||marker&&lock=="absent":result.MachineMarker="recovery_required"
   case marker||lock=="unknown"||lock=="held":result.MachineMarker="unknown"
   default:result.MachineMarker="absent"}
  d,e:=os.Open(c.StateDir);if e!=nil{return result,errors.New("state directory unavailable")}
  // Keep historical retired node states visible, with a bounded scan.
  names,e:=d.Readdirnames(4097);d.Close()
  if len(names)>4096||(e!=nil&&!errors.Is(e,io.EOF)){return result,errors.New("state directory scan unavailable or too large")}
  for _,name:=range names{
   if !strings.HasPrefix(name,"node-"){continue}
   id,e:=strconv.ParseInt(strings.TrimPrefix(name,"node-"),10,64)
   if e!=nil||id<=0||name!="node-"+strconv.FormatInt(id,10){result.StateProblem=true;continue}
   ids[id]=true
  }
 }
 ordered:=make([]int64,0,len(ids));for id:=range ids{ordered=append(ordered,id)}
 sort.Slice(ordered,func(i,j int)bool{return ordered[i]<ordered[j]})
 for _,id:=range ordered{
  dir:=c.StateDir;if c.NodeID==0{dir=filepath.Join(dir,"node-"+strconv.FormatInt(id,10))}
  n:=nodeView(c,id,dir,probe)
  if result.Inventory=="authenticated"{
   n.Admission="not_admitted";for _,a:=range auth{if a==id{n.Admission="admitted";break}}
  }
  if n.AccountingState=="invalid"||n.AccountingState=="legacy_pending"||n.Writer=="unknown"{result.StateProblem=true}
  result.Nodes=append(result.Nodes,n)
 }
 var stat unix.Statfs_t
 if unix.Statfs(c.StateDir,&stat)!=nil||stat.Bsize<=0{result.StateProblem=true}else{result.FreeBytes=uint64(stat.Bavail)*uint64(stat.Bsize)}
 return result,nil
}

func (l LocalView) watermarkProblem()bool{
 for _,n:=range l.Nodes{
  if n.AccountingState=="checkpoint_read"&&n.Accounting!=nil{
   if !n.Accounting.CheckpointWatermarkKnown{return true}
   if _,sameBoot,err:=snell.AccountingCheckpointAge(*n.Accounting);err!=nil||!sameBoot{return true}
  }
 }
 return false
}
func (l LocalView) recoveryProblem()bool{
 if l.StateProblem||l.MachineMarker=="recovery_required"||l.MachineMarker=="unknown"{return true}
 for _,n:=range l.Nodes{
  if n.Accounting!=nil&&(n.Accounting.PendingReports>0||n.Accounting.BlockedGrants>0||n.Accounting.QuotaAdmissions>0){return true}
 }
 return l.watermarkProblem()
}
func (l LocalView) healthy()bool{
 if l.recoveryProblem()||l.Inventory!="authenticated"||l.FreeBytes==0{return false}
 active:=0
 for _,n:=range l.Nodes{
  if n.Admission=="admitted"{
   active++
   if n.Writer!="held"||n.Runtime==nil||!n.Runtime.Listener||n.Runtime.Users==0||n.ListenerProbe!="tcp_reachable"||n.Accounting==nil{return false}
  }else if n.Writer=="held"{return false}
 }
 return active>0
}

// Separate on-demand panel statistics from the local checkpoint/outbox.
// A missing endpoint, unavailable panel or scope denial is never zero.
func enrichBilling(l *LocalView,path,mode,month string,id int64)error{
 if id>0{if e:=filterNode(l,id);e!=nil{return e}}
 if len(l.Nodes)==0{l.PanelBillingStatus="no_nodes";return nil}
 if len(l.Nodes)>16{l.PanelBillingStatus="select_node";return nil}
 _,client,e:=configLoad(path,mode);if e!=nil{return e}
 ids:=make([]int64,0,len(l.Nodes));pending:=make([]snell.BillingPendingReportRef,0,128)
 for _,n:=range l.Nodes{
  ids=append(ids,n.ID)
  if n.Accounting!=nil{
   for _,p:=range n.Accounting.PendingDetails{
    pending=append(pending,snell.BillingPendingReportRef{NodeID:n.ID,ReportID:p.ReportID,Digest:p.Digest})
   }
  }
 }
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 v,e:=client.BillingReconcile(ctx,ids,month,pending)
 if e!=nil{l.PanelBillingStatus="unavailable";return nil}
 l.PanelBillingStatus="available";l.PanelReconciliation=&v
 summary:=snell.BillingMonthSummary{ScopeID:v.ScopeID,Month:v.Month,PeriodStart:v.PeriodStart,PeriodEnd:v.PeriodEnd,Timezone:v.Timezone}
 for _,n:=range v.Nodes{summary.Nodes=append(summary.Nodes,snell.NativeMonthlyNode{NodeID:n.NodeID,Upload:n.NativeUpload,Download:n.NativeDownload})}
 l.PanelBilling=&summary
 return nil
}

// Strictly read-only legacy migration preflight; no replay/lock creation.
// A clean check is not proof that no bytes were lost before checkpointing.
func (l LocalView) cleanForMigration()error{
 bad:=errors.New("legacy accounting needs review before migration")
 // Migration copies and preserves old state while leaving the service
 // stopped. A missing/previous-boot watermark is allowed through this
 // preservation-only gate, but the new service start gate will refuse it.
 if l.StateProblem||l.MachineMarker=="active_run"||l.MachineMarker=="recovery_required"||l.MachineMarker=="unknown"||l.FreeBytes==0{return bad}
 if l.Config.Mode=="machine"{
  for _,name:=range []string{"traffic-state.json","pending.json",".accounting.lock"}{
   if exists(filepath.Join(l.Config.StateDir,name)){return bad}
  }
 }else{
  d,e:=os.Open(l.Config.StateDir);if e!=nil{return bad}
  names,e:=d.Readdirnames(4097);d.Close()
  if len(names)>4096||(e!=nil&&!errors.Is(e,io.EOF)){return bad}
  for _,name:=range names{if strings.HasPrefix(name,"node-"){return bad}}
  for _,name:=range []string{".machine.lock",".machine-recovery-required"}{
   if exists(filepath.Join(l.Config.StateDir,name)){return bad}
  }
 }
 for _,n:=range l.Nodes{
  if n.Writer!="idle"&&n.Writer!="absent"{return bad}
  if n.Runtime!=nil{return bad}
  if a:=n.Accounting;a!=nil&&(a.PendingReports>0||a.BlockedGrants>0||a.QuotaAdmissions>0||a.DrainProofs>0||a.QuotaClean||a.QuotaInstancePresent){return bad}
 }
 return nil
}

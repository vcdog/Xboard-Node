//go:build linux && xboard_snell_preview

// Package snellctl operates only the installed Snell Edition service.
package snellctl

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "os/exec"
 "strconv"
 "strings"
 "time"

 "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
)
const (
 account="xboard-node-snell"
 unit="xboard-node-snell.service"
 binary="/usr/local/bin/xboard-node-snell"
 cli="/usr/local/bin/xbctl-snell"
 confDir="/etc/xboard-node-snell"
 configFile=confDir+"/config.json"
 detachedFile=confDir+"/config.detached.json"
 stateDir="/var/lib/xboard-node-snell"
 installer="/usr/local/libexec/xboard-node-snell/install.sh"
 systemctl="/usr/bin/systemctl"
 journalctl="/usr/bin/journalctl"
 runuser="/usr/sbin/runuser"
)
const help=`xbctl-snell commands (M6 preview, one installed scope):
  xbctl-snell help | --help
  xbctl-snell version
  xbctl-snell status [--output text|json]
  xbctl-snell list [--output text|json]
  xbctl-snell instance list [--output text|json]
  xbctl-snell instance get <node-id> [--output text|json]
  xbctl-snell config init --mode node|machine --panel-url URL --scope-id ID
      --node-id ID | --machine-id ID --token-file PRIVATE_SOURCE [--ca-file PRIVATE_CA]
  xbctl-snell config check [--config PATH]
  xbctl-snell config show [--config PATH] [--output text|json]
  xbctl-snell config shadowtls-probe --sni HOST
  xbctl-snell config health-port
  xbctl-snell service status|start|stop|restart|enable|disable
  xbctl-snell service logs [--lines N] [--follow]
  xbctl-snell health [--output text|json]
  xbctl-snell bind add-node --panel-url URL --scope-id ID --node-id ID --token-file PATH
  xbctl-snell bind add-machine --panel-url URL --scope-id ID --machine-id ID --token-file PATH
  xbctl-snell bind rotate-token --scope-id ID --machine-id ID --token-file PATH --yes
  xbctl-snell bind remove <node-ID|machine-ID> --yes
  xbctl-snell bind remove-node --panel URL --node-id ID --yes
  xbctl-snell bind remove-machine --panel URL --machine-id ID --yes
  xbctl-snell bind restore --yes
  xbctl-snell billing status [--month YYYY-MM] [--output text|json]
  xbctl-snell billing pending [--output text|json]
  xbctl-snell billing inspect <node-id> [--month YYYY-MM] [--output text|json]
  xbctl-snell recovery status|check [--output text|json]
  xbctl-snell recovery replay
  xbctl-snell recovery batch --node-id ID --approval /absolute/private/review.json
  xbctl-snell recovery list | recovery inspect|check|retry --node-id ID
  xbctl-snell recovery retry --all-isolated | billing replay --node-id ID
  xbctl-snell upgrade --file PATH --sha256 SHA256
      [--cli-file PATH --cli-sha256 SHA256]
  xbctl-snell rollback
  xbctl-snell uninstall --yes

shortcuts:
  start|stop|restart|enable|disable = service ...
  log|logs = service logs
  check = config check
  bind-node|bind-machine = bind add-node|add-machine
  unbind-node|unbind-machine = bind remove-node|remove-machine

Notes:
  --token is deliberately not accepted; use an owner-only file.
  Bind operations configure/detach a local scope only; no panel mutations.
  Machine child nodes are controlled by the panel. Detach preserves state.
  Health is diagnostic, not a settlement or external reachability proof.
  Paired Node/CLI upgrade is recommended; runtime-only requires compatibility.
  No public health port, remote upgrade, purge, or forced recovery.
`
func flags(name string)*flag.FlagSet{f:=flag.NewFlagSet(name,flag.ContinueOnError);f.SetOutput(io.Discard);return f}
func badArgs(f *flag.FlagSet,args []string)bool{return f.Parse(args)!=nil||f.NArg()!=0}
func outputFlag(f *flag.FlagSet)*string{return f.String("output","text","text or json")}
func outputOK(v string)bool{return v=="text"||v=="json"}
func jsonOut(out io.Writer,v any)error{e:=json.NewEncoder(out);e.SetIndent("","  ");return e.Encode(v)}
var errUsage=errors.New("invalid CLI arguments")
func root()error{if os.Geteuid()!=0{return errors.New("run this operation as root")};return nil}
func limitedCommand(timeout time.Duration,name string,args ...string)([]byte,error){
 ctx,cancel:=context.WithTimeout(context.Background(),timeout);defer cancel()
 cmd:=exec.CommandContext(ctx,name,args...)
 // Ignore arbitrary external stderr (might contain configuration secrets).
 var b cappedBuffer
 b.limit=4<<20
 cmd.Stdout=&b;cmd.Stderr=io.Discard
 if e:=cmd.Run();e!=nil{return nil,errors.New("local command failed")}
 return b.Bytes(),nil
}
type cappedBuffer struct{bytes.Buffer;limit int}
func(b *cappedBuffer) Write(p []byte)(int,error){if len(p)>b.limit-b.Len(){return 0,errors.New("output limit exceeded")};return b.Buffer.Write(p)}
func serviceMode()(string,error){
 b,e:=readRootFile(confDir+"/service.env",1024)
 if e!=nil{return "",e}
 switch string(b){case "XSE_CHECK=check\nXSE_RUN=run\n":return "node",nil
 case "XSE_CHECK=machine-check\nXSE_RUN=machine-run\n":return "machine",nil}
 return "",errors.New("invalid installed service mode")
}
func inspectAsUser(path,mode string,remote,probe,installed bool)(LocalView,error){
 return inspectAsUserOptions(path,mode,remote,probe,installed,false,"",0)
}
func inspectAsUserOptions(path,mode string,remote,probe,installed,billing bool,month string,id int64)(LocalView,error){
 if os.Geteuid()!=0{
  l,e:=inspect(path,mode,remote,probe,installed)
  if e==nil&&billing{e=enrichBilling(&l,path,mode,month,id)}
  return l,e
 }
 a:=[]string{"-u",account,"--",cli,"_inspect","--config",path,"--mode",mode}
 if remote{a=append(a,"--remote")}
 if probe{a=append(a,"--probe")}
 if installed{a=append(a,"--installed")}
 if billing{a=append(a,"--billing","--month",month,"--billing-id",strconv.FormatInt(id,10))}
 timeout:=15*time.Second;if billing{timeout=20*time.Second}
 b,e:=limitedCommand(timeout,runuser,a...)
 if e!=nil{return LocalView{},errors.New("service-owner inspection failed")}
 var l LocalView
 if json.Unmarshal(b,&l)!=nil{return LocalView{},errors.New("invalid inspection response")}
 return l,nil
}
type ServiceView struct{
 Load string `json:"load_state"`
 Active string `json:"active_state"`
 Sub string `json:"sub_state"`
 Result string `json:"result"`
 Enabled string `json:"unit_file_state"`
 PID int `json:"main_pid"`
}
func serviceInfo()(ServiceView,error){
 b,e:=limitedCommand(5*time.Second,systemctl,"show",unit,"-p","LoadState","-p","ActiveState","-p","SubState","-p","Result","-p","UnitFileState","-p","MainPID")
 if e!=nil{return ServiceView{},errors.New("systemd service state unavailable")}
 m:=map[string]string{}
 for _,line:=range strings.Split(string(b),"\n"){k,v,ok:=strings.Cut(line,"=");if ok{m[k]=v}}
 p,_:=strconv.Atoi(m["MainPID"])
 s:=ServiceView{m["LoadState"],m["ActiveState"],m["SubState"],m["Result"],m["UnitFileState"],p}
 if s.Load!="loaded"||s.Active==""||s.Result==""{return s,errors.New("Snell Edition service not loaded")}
 return s,nil
}
type StatusView struct{
 Service ServiceView `json:"service"`
 Local *LocalView `json:"local,omitempty"`
 ConfigStatus string `json:"config_status"`
 Health string `json:"health"`
 Caveat string `json:"caveat"`
}
func installedInspect(remote,probe bool)(LocalView,error){
 return installedInspectOptions(remote,probe,false,"",0)
}
func installedInspectOptions(remote,probe,billing bool,month string,id int64)(LocalView,error){
 mode,e:=serviceMode()
 if e!=nil{
  // Non-root service user cannot read root-only service.env; mode is
  // inferred from the same strict decoder. Mutations always check env.
  if os.Geteuid()==0{return LocalView{},e};mode="auto"
 }
 return inspectAsUserOptions(configFile,mode,remote,probe,true,billing,month,id)
}
func nodeText(out io.Writer,n NodeView){
 fmt.Fprintf(out,"Node %d  admission=%s  writer=%s  accounting=%s\n",n.ID,n.Admission,n.Writer,n.AccountingState)
 if n.Runtime!=nil{
  r:=n.Runtime
  obfs:=r.Obfs;if obfs==""{obfs="unknown"}
  fmt.Fprintf(out,"  Snell V%d %s  %s:%d  obfs=%s  users=%d  pid=%d  applied=%s  lease_expires=%s  kernel_listener=%t  probe=%s\n",
   r.Version,r.Mode,r.ListenIP,r.Port,obfs,r.Users,n.PID,time.Unix(r.AppliedAt,0).Format(time.RFC3339),time.Unix(r.ExpiresAt,0).Format(time.RFC3339),r.Listener,n.ListenerProbe)
 }else{fmt.Fprintln(out,"  runtime: unknown or not currently applied")}
 if a:=n.Accounting;a!=nil{fmt.Fprintf(out,"  generation checkpoint up/down=%d/%d bytes; pending=%d reports (%d/%d bytes); blocked=%d\n",a.CheckpointUpload,a.CheckpointDownload,a.PendingReports,a.PendingUpload,a.PendingDownload,a.BlockedGrants)}
 if a:=n.Accounting;a!=nil{
  if a.Phase!=""{fmt.Fprintf(out,"  lifecycle=%s machine=%d generation=%s checkpoint=%s\n",a.Phase,a.RecoveryMachine,a.Generation,a.CheckpointDigest)}
  if !a.CheckpointWatermarkKnown{
   fmt.Fprintln(out,"  durable capture watermark: unknown (legacy checkpoint; uncheckpointed window cannot be bounded)")
  }else{
   age,sameBoot,err:=snell.AccountingCheckpointAge(*a)
   switch{
   case err!=nil:
    fmt.Fprintf(out,"  durable capture watermark: untrusted (%v)\n",err)
   case !sameBoot&&(a.Phase=="clean"||a.Phase=="final_captured"):
    fmt.Fprintf(out,"  previous boot: durable final sample, pending=%d; reauthorization required\n",a.PendingReports)
   case !sameBoot:
    fmt.Fprintf(out,"  durable capture watermark: previous kernel boot; crash window unknown (last=%s)\n",time.Unix(0,a.LastCaptureAt).UTC().Format(time.RFC3339Nano))
   default:
    fmt.Fprintf(out,"  durable capture watermark: seq=%d last=%s elapsed=%s (upper bound incl. downtime; not a byte estimate)\n",a.CaptureSequence,time.Unix(0,a.LastCaptureAt).UTC().Format(time.RFC3339Nano),age.Round(time.Millisecond))
   }
  }
  if a.CaptureClockRegressed{fmt.Fprintln(out,"  warning: wall clock moved backwards; monotonic boot clock remains authoritative")}
 }
}
func configText(out io.Writer,v ConfigView){
	fmt.Fprintf(out,"Mode: %s\nPanel: %s\nScope ID: %d\nNode ID: %d\nMachine ID: %d\nState: %s\nRefresh: %ds  Sample: %dms\nWatch: %s  Devices: %t  UDP: %t  Private ingress: %t\n",
		v.Mode,v.PanelURL,v.ScopeID,v.NodeID,v.MachineID,v.StateDir,v.RefreshSeconds,v.SampleMilliseconds,v.WatchMode,v.Devices,v.UDP,v.PrivateIngress)
}
func localText(out io.Writer,l LocalView){
 configText(out,l.Config)
 fmt.Fprintf(out,"Panel inventory: %s\nMachine marker: %s\nState free: %d bytes\n",l.Inventory,l.MachineMarker,l.FreeBytes)
 for _,n:=range l.Nodes{nodeText(out,n)}
 fmt.Fprintln(out,"Checkpoint totals are generation-only raw bytes; panel debits and uncheckpointed crash bytes are not known locally.")
}
func billingText(out io.Writer,l LocalView){
 localText(out,l)
 for _,n:=range l.Nodes{if n.Accounting!=nil{for _,p:=range n.Accounting.PendingDetails{
  fmt.Fprintf(out,"Pending report node=%d id=%s digest=%s rows=%d raw up/down=%d/%d bytes\n",n.ID,p.ReportID,p.Digest,p.Rows,p.Upload,p.Download)
 }}}
 if l.PanelBillingStatus!=""{fmt.Fprintln(out,"Panel native monthly statistics:",l.PanelBillingStatus)}
 if v:=l.PanelReconciliation;v!=nil{
  fmt.Fprintf(out,"Reconciliation: %s\nMonth: %s  Zone: %s  Period: [%d,%d)\n",v.Status,v.Month,v.Timezone,v.PeriodStart,v.PeriodEnd)
  for _,n:=range v.Nodes{
   fmt.Fprintf(out,"Node %d: %s (evidence_complete=%t)\n",n.NodeID,n.Status,n.EvidenceComplete)
   fmt.Fprintf(out,"  Receipts raw up/down=%d/%d; historical review=%d/%d bytes\n",n.ReceiptUpload,n.ReceiptDownload,n.ReviewUpload,n.ReviewDownload)
   fmt.Fprintf(out,"  Expected up/down=%d/%d; Xboard native=%d/%d; delta=%+d/%+d bytes\n",n.ExpectedUpload,n.ExpectedDownload,n.NativeUpload,n.NativeDownload,n.DifferenceUpload,n.DifferenceDownload)
   fmt.Fprintf(out,"  Receipts total/full/partial/isolated/observational/archived=%d/%d/%d/%d/%d/%d; unresolved reconciliation=%d; review decisions in month=%d; waived=%d\n",
    n.ReceiptCounts.Total,n.ReceiptCounts.ChargedFull,n.ReceiptCounts.ChargedPartial,n.ReceiptCounts.IsolatedOnly,n.ReceiptCounts.Observational,n.ReceiptCounts.Archived,n.PendingReconciliation,n.ReviewDecisions,n.ReviewWaived)
   if n.EvidenceError!=""{fmt.Fprintf(out,"  Evidence warning: %s\n",n.EvidenceError)}
  }
  for _,p:=range v.PendingReports{
   fmt.Fprintf(out,"Panel pending report node=%d id=%s status=%s archived=%t charged=%t isolated_users=%v\n",
    p.NodeID,p.ReportID,p.Status,p.Archived,p.Charged,p.IsolatedUsers)
  }
 }else if v:=l.PanelBilling;v!=nil{
  fmt.Fprintf(out,"Month: %s  Zone: %s  Period: [%d,%d)\n",v.Month,v.Timezone,v.PeriodStart,v.PeriodEnd)
  for _,n:=range v.Nodes{fmt.Fprintf(out,"Node %d  panel native upload/download=%d/%d bytes\n",n.NodeID,n.Upload,n.Download)}
 }
}
func validMonth(m string)bool{
 if m==""{return true}
 v,e:=time.Parse("2006-01",m);return e==nil&&v.Year()>=2000&&v.Year()<=2099&&v.Format("2006-01")==m
}
func parsePositive(s string)(int64,error){n,e:=strconv.ParseInt(s,10,64);if e!=nil||n<=0{return 0,errors.New("positive ID required")};return n,nil}
func filterNode(l *LocalView,id int64)error{
 for _,n:=range l.Nodes{if n.ID==id{l.Nodes=[]NodeView{n};return nil}}
 return errors.New("node not present in local state or authorized inventory")
}
func stream(out,errOut io.Writer,name string,args ...string)error{
 cmd:=exec.Command(name,args...);cmd.Stdout=out;cmd.Stderr=errOut
 cmd.Stdin=os.Stdin
 return cmd.Run()
}

func Run(args []string,out,errOut io.Writer,revision string)int{
 fail:=func(e error)int{fmt.Fprintln(errOut,"ERROR:",e);if errors.Is(e,errUsage){return 2};return 1}
 invalid:=func()int{fmt.Fprintln(errOut,"Invalid arguments; see xbctl-snell --help");return 2}
 if len(args)==0||(len(args)==1&&(args[0]=="help"||args[0]=="--help"||args[0]=="-h")){fmt.Fprint(out,help);return 0}
 if len(args)>=2&&(args[0]=="billing"&&args[1]=="replay"||args[0]=="recovery"&&(args[1]=="list"||args[1]=="inspect"||args[1]=="retry"||args[1]=="batch"||args[1]=="check"&&len(args)>2&&args[2]=="--node-id")){
  if e:=onlineRecovery(args,out);e!=nil{return fail(e)};return 0
 }
 switch args[0]{
 case "start","stop","restart","enable","disable","logs","log":
  op:=args[0];if op=="log"{op="logs"};args=append([]string{"service",op},args[1:]...)
 case "check":args=append([]string{"config","check"},args[1:]...)
 case "bind-node":args=append([]string{"bind","add-node"},args[1:]...)
 case "bind-machine":args=append([]string{"bind","add-machine"},args[1:]...)
 case "unbind-node":args=append([]string{"bind","remove-node"},args[1:]...)
 case "unbind-machine":args=append([]string{"bind","remove-machine"},args[1:]...)
 case "list":args=append([]string{"instance","list"},args[1:]...)
 }
 switch args[0]{
 case "_inspect":
  if os.Geteuid()==0{return fail(errors.New("inspection must run as service owner"))}
  f:=flags("inspect");p:=f.String("config",configFile,"");m:=f.String("mode","auto","")
  remote:=f.Bool("remote",false,"");probe:=f.Bool("probe",false,"");installed:=f.Bool("installed",false,"")
  billing:=f.Bool("billing",false,"");month:=f.String("month","","");id:=f.Int64("billing-id",0,"")
  clean:=f.Bool("require-clean",false,"")
  if badArgs(f,args[1:])||(*probe&&!*remote)||*id<0||!validMonth(*month)||!*billing&&(*id!=0||*month!="")||*clean&&(!*installed||*remote||*billing||*probe||*p!=configFile){return invalid()}
  l,e:=inspect(*p,*m,*remote,*probe,*installed);if e!=nil{return fail(e)}
  if *clean{if e=l.cleanForMigration();e!=nil{return fail(e)}}
  if *billing{if e=enrichBilling(&l,*p,*m,*month,*id);e!=nil{return fail(e)}}
  if e=jsonOut(out,l);e!=nil{return fail(e)};return 0
 case "version":
  if len(args)!=1{return invalid()}
  fmt.Fprintln(out,"xbctl-snell m6-preview "+revision)
  b,e:=limitedCommand(5*time.Second,binary,"version");if e==nil{fmt.Fprint(out,string(b))}
  return 0
 case "status","health":
  f:=flags(args[0]);format:=outputFlag(f);if badArgs(f,args[1:])||!outputOK(*format){return invalid()}
  health:=args[0]=="health"
  s,se:=serviceInfo();l,le:=installedInspect(true,health)
  result:=StatusView{Service:s,ConfigStatus:"unavailable",Health:"unknown",Caveat:"Local diagnostics only; no panel debit or end-to-end traffic guarantee."}
  if le==nil{result.ConfigStatus="valid";result.Local=&l}else if !exists(configFile)&&exists(detachedFile){result.ConfigStatus="detached"}else if !exists(configFile){result.ConfigStatus="not_initialized"}
  if health{result.Health="degraded";if se==nil&&le==nil&&s.Active=="active"&&s.Result=="success"&&l.healthy(){result.Health="healthy"}}
  if *format=="json"{if e:=jsonOut(out,result);e!=nil{return fail(e)}}else{
   fmt.Fprintf(out,"Service: %s / %s  Result: %s  Enabled: %s  PID: %d\nConfiguration: %s\n",s.Active,s.Sub,s.Result,s.Enabled,s.PID,result.ConfigStatus)
   if result.Local!=nil{localText(out,l)}
   if health{fmt.Fprintln(out,"Health:",result.Health)}
  }
  if health&&result.Health!="healthy"||se!=nil||le!=nil{return 1};return 0
 case "config":
  if len(args)<2{return invalid()}
  switch args[1]{
  case "init":if e:=initConfig(args[2:],"");e!=nil{return fail(e)};fmt.Fprintln(out,"Local configuration initialized; service remains stopped.");return 0
  case "shadowtls-probe":if e:=shadowProbeCommand(args[2:],out);e!=nil{return fail(e)};return 0
  case "health-port":
   if len(args)!=2{return invalid()};fmt.Fprintln(out,"disabled (no HTTP health listener in M6 preview)");return 0
  case "show","check":
   f:=flags(args[1]);p:=f.String("config",configFile,"");format:=outputFlag(f)
   if badArgs(f,args[2:])||!outputOK(*format)||!snellconfig.AbsoluteClean(*p){return invalid()}
   mode:="auto";if *p==configFile&&os.Geteuid()==0{m,e:=serviceMode();if e!=nil{return fail(e)};mode=m}
   l,e:=inspectAsUser(*p,mode,false,false,*p==configFile);if e!=nil{return fail(e)}
   if *format=="json"{if e=jsonOut(out,l.Config);e!=nil{return fail(e)}}else if args[1]=="show"{configText(out,l.Config)}else{fmt.Fprintln(out,"Configuration valid (local only; no network or billing operation).")}
   return 0
  default:return invalid()
  }
 case "instance","billing","recovery":
  if len(args)<2{return invalid()}
  group,op:=args[0],args[1];rest:=args[2:];var id int64
  switch{
  case group=="instance"&&op=="list",group=="billing"&&(op=="status"||op=="pending"),group=="recovery"&&(op=="status"||op=="check"||op=="replay"):
  case group=="instance"&&op=="get",group=="billing"&&op=="inspect":
   if len(rest)==0{return invalid()};var e error;id,e=parsePositive(rest[0]);if e!=nil{return invalid()};rest=rest[1:]
  default:return invalid()
  }
  f:=flags(op);format:=outputFlag(f);billing:=group=="billing"&&op!="pending";month:=""
  if billing{f.StringVar(&month,"month","","")}
  if badArgs(f,rest)||!outputOK(*format)||!validMonth(month){return invalid()}
  if group=="recovery"&&op=="replay"{
   if e:=root();e!=nil{return fail(e)}
   mode,e:=serviceMode();if e!=nil||mode!="machine"{return fail(errors.New("recovery replay is available only for an installed Machine service"))}
   service,e:=serviceInfo();if e!=nil{return fail(e)}
   if service.PID!=0||(service.Active!="inactive"&&service.Active!="failed"){return fail(errors.New("stop the Machine service before recovery replay"))}
   local,e:=inspectAsUser(configFile,"machine",false,false,true);if e!=nil{return fail(e)}
   if local.MachineMarker!="recovery_required"||local.StateProblem{return fail(errors.New("Machine recovery state is active, unknown or invalid; no replay attempted"))}
   for _,n:=range local.Nodes{if n.Writer=="held"||n.Writer=="unknown"||n.AccountingState=="invalid"||n.AccountingState=="legacy_pending"{return fail(fmt.Errorf("node %d has an active or invalid accounting writer",n.ID))}}
   b,e:=limitedCommand(15*time.Minute,runuser,"-u",account,"--",binary,"machine-recover-drain","--config",configFile)
   if e!=nil{return fail(errors.New("durable receipt replay failed; marker and ledgers remain for review"))}
   if _,e=out.Write(b);e!=nil{return fail(e)}
   fmt.Fprintln(out,"Machine recovery marker was not cleared. Review uncheckpointed traffic and panel reconciliation before any restart.")
   return 0
  }
  l,e:=installedInspectOptions(group=="instance"||billing,false,billing,month,id);if e!=nil{return fail(e)}
  if id>0{if e=filterNode(&l,id);e!=nil{return fail(e)}}
  if *format=="json"{if e=jsonOut(out,l);e!=nil{return fail(e)}}else if group=="billing"{billingText(out,l)}else{localText(out,l)}
  if billing&&l.PanelBillingStatus!="no_nodes"&&(l.PanelBillingStatus!="available"||l.PanelReconciliation==nil||l.PanelReconciliation.Status!="balanced"){return 1}
  if group=="recovery"&&op=="check"&&l.recoveryProblem(){return 1}
  if l.StateProblem||group=="instance"&&l.Inventory!="authenticated"{return 1}
  return 0
 case "service":
  if len(args)<2{return invalid()}
  op:=args[1]
  if op=="logs"{
   f:=flags(op);n:=f.Int("lines",100,"");follow:=f.Bool("follow",false,"")
   if badArgs(f,args[2:])||*n<1||*n>10000{return invalid()}
   a:=[]string{"-u",unit,"-n",strconv.Itoa(*n),"--no-pager"};if *follow{a=append(a,"-f")}
   if e:=stream(out,errOut,journalctl,a...);e!=nil{return fail(errors.New("journal command failed"))};return 0
  }
  if len(args)!=2{return invalid()}
  switch op{case "status":
   if e:=stream(out,errOut,systemctl,"status",unit,"--no-pager");e!=nil{return 1};return 0
  case "start","stop","restart","enable","disable":
   if e:=serviceAction(op,out,errOut);e!=nil{return fail(e)};return 0
  default:return invalid()}
 case "bind":
  if len(args)<2{return invalid()}
  switch args[1]{
  case "add-node","add-machine":
   mode:=strings.TrimPrefix(args[1],"add-");if e:=initConfig(args[2:],mode);e!=nil{return fail(e)};fmt.Fprintln(out,"Local binding initialized; no panel mutation.");return 0
  case "rotate-token":
   if e:=rotateToken(args[2:]);e!=nil{return fail(e)};fmt.Fprintln(out,"Machine token replaced; accounting state retained. Start the service explicitly and confirm new authentication in the panel.");return 0
  case "remove","remove-node","remove-machine","restore":
   if e:=bindingAction(args[1],args[2:]);e!=nil{return fail(e)};fmt.Fprintln(out,"Local binding updated; configuration and accounting evidence retained.");return 0
  default:return invalid()
  }
 case "upgrade","rollback","uninstall":
  if e:=lifecycle(args,out,errOut);e!=nil{return fail(e)};return 0
 default:return invalid()
 }
}

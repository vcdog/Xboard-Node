//go:build linux && xboard_snell_preview

package snellctl

import (
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "os/user"
 "regexp"
 "strconv"
 "strings"

 "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
 "golang.org/x/sys/unix"
)
func readRootFile(path string,n int64)([]byte,error){
 if e:=root();e!=nil{return nil,e}
 return snellconfig.ReadPrivate(path,n)
}
func installedLock()(func(),error){
 if e:=root();e!=nil{return nil,e}
 fd,e:=unix.Open("/run/lock/xboard-node-snell-install.lock",unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC,0600)
 if e!=nil{return nil,errors.New("edition operation lock unavailable")}
 var st unix.Stat_t
 if unix.Fstat(fd,&st)!=nil||st.Uid!=0||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Mode&0077!=0||unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB)!=nil{
  unix.Close(fd);return nil,errors.New("edition operation already active or invalid lock")
 }
 return func(){unix.Close(fd)},nil
}
func inactive()error{
 s,e:=serviceInfo();if e!=nil{return e}
 if s.Active!="inactive"||s.Result!="success"||s.PID!=0{return errors.New("stop edition cleanly before this operation")}
 return nil
}
func owner()(int,int,error){
 u,e:=user.Lookup(account);if e!=nil{return 0,0,errors.New("dedicated service account unavailable")}
 uid,e:=strconv.Atoi(u.Uid);if e!=nil||uid<=0||u.HomeDir!=stateDir{return 0,0,errors.New("invalid service account")}
 gid,e:=strconv.Atoi(u.Gid);if e!=nil||gid<=0{return 0,0,errors.New("invalid service group")}
 var s unix.Stat_t
 if unix.Lstat(confDir,&s)!=nil||s.Mode&unix.S_IFMT!=unix.S_IFDIR||s.Uid!=0||s.Gid!=uint32(gid)||s.Mode&0777!=0750{return 0,0,errors.New("invalid installed configuration directory")}
 if unix.Lstat(stateDir,&s)!=nil||s.Mode&unix.S_IFMT!=unix.S_IFDIR||s.Uid!=uint32(uid)||s.Gid!=uint32(gid)||s.Mode&0777!=0700{return 0,0,errors.New("invalid installed state directory")}
 return uid,gid,nil
}
func syncDirectory(dir string)error{f,e:=os.Open(dir);if e!=nil{return e};defer f.Close();return f.Sync()}
func stagedFile(name string,b []byte,uid,gid int)(string,error){
 f,e:=os.CreateTemp(confDir,"."+name+"-*");if e!=nil{return "",errors.New("cannot stage private configuration")}
 p:=f.Name()
 _,e=f.Write(b);if e==nil{e=f.Chown(uid,gid)};if e==nil{e=f.Sync()};e=errors.Join(e,f.Close())
 if e!=nil{os.Remove(p);return "",errors.New("cannot persist private configuration")}
 return p,nil
}
func publish(src,dest string)error{
 // Hard link has no replace semantics; destination must not exist.
 if e:=os.Link(src,dest);e!=nil{return errors.New("destination already exists or cannot be published")}
 return syncDirectory(confDir)
}
func initConfig(args []string,forced string)error{
 f:=flags("config init");mode:=f.String("mode",forced,"");url:=f.String("panel-url","","");scope:=f.Int64("scope-id",0,"")
 node:=f.Int64("node-id",0,"");machine:=f.Int64("machine-id",0,"");token:=f.String("token-file","","");ca:=f.String("ca-file","","")
 refresh:=f.Int("refresh-seconds",0,"");sample:=f.Int("sample-milliseconds",0,"")
 watch:=f.Bool("watch",false,"");devices:=f.Bool("devices",false,"");networkIP:=f.String("network-listen-ip","","explicit IPv4 listener; normal Machine mode");shadowPort:=f.Int("shadowtls-handshake-port",0,"443 for the pinned remote SNI, 1024-65535 for localhost TLS");shadowSNI:=f.String("shadowtls-sni","","TLS backend certificate name")
 if badArgs(f,args)||(*mode!="node"&&*mode!="machine")||forced!=""&&forced!=*mode||*scope<=0||
  (*mode=="node"&&(*node<=0||*machine!=0))||(*mode=="machine"&&(*machine<=0||*node!=0))||*token==""{
  return fmt.Errorf("%w: invalid binding arguments; see --help",errUsage)
 }
 unlock,e:=installedLock();if e!=nil{return e};defer unlock()
 if e=inactive();e!=nil{return e}
 if exists(confDir+"/.upgrade-in-progress"){return errors.New("interrupted installation requires review")}
 m,e:=serviceMode();if e!=nil||m!=*mode{return errors.New("binding mode must match installed service mode")}
 if *refresh==0{if *mode=="machine"{*refresh=15}else{*refresh=10}}
 if *sample==0{if *mode=="machine"{*sample=5000}else{*sample=1000}}
 uid,gid,e:=owner();if e!=nil{return e}
 if exists(configFile)||exists(detachedFile)||exists(confDir+"/token")||exists(confDir+"/ca.pem"){return errors.New("configuration or credential already exists; refusing replacement")}
 dir,e:=os.Open(stateDir);if e!=nil{return errors.New("state directory unavailable")}
 entries,e:=dir.Readdirnames(1);dir.Close();if len(entries)!=0||e!=nil&&!errors.Is(e,io.EOF){return errors.New("state directory must be empty for a new binding; never reuse accounting state")}
 raw,e:=readRootFile(*token,128);if e!=nil{return errors.New("root-owned 0600 token source required")}
 key:=strings.TrimSpace(string(raw));if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(key){return errors.New("invalid extension scope token")}
 t,e:=stagedFile("token",[]byte(key+"\n"),uid,gid);if e!=nil{return e};defer os.Remove(t)
 var watchSetting *bool
 f.Visit(func(v *flag.Flag){if v.Name=="watch"{value:=*watch;watchSetting=&value}})
 c:=snellconfig.Settings{PanelURL:*url,ScopeID:*scope,NodeID:*node,NativeMachineID:*machine,TokenFile:t,StateDir:stateDir,RefreshSeconds:*refresh,SampleMilliseconds:*sample,Watch:watchSetting,Devices:*devices,NetworkListenIP:*networkIP}
 if *shadowPort!=0||*shadowSNI!=""{
  p:=snell.ShadowTLSNetwork{HandshakePort:*shadowPort,SNI:*shadowSNI};if *networkIP==""||p.Validate()!=nil{return errors.New("invalid explicit network ShadowTLS backend")};c.NetworkShadowTLS=&p
 }
 caStage:=""
 if *ca!=""{
  raw,e=readRootFile(*ca,262144);if e!=nil{return errors.New("root-owned private CA file required")}
  caStage,e=stagedFile("ca",raw,uid,gid);if e!=nil{return e};defer os.Remove(caStage)
  c.CAFile=caStage
 }
 raw,e=json.Marshal(c);if e!=nil{return e}
 tmp,e:=stagedFile("config",raw,uid,gid);if e!=nil{return e};defer os.Remove(tmp)
 if _,e=inspectAsUser(tmp,*mode,false,false,false);e!=nil{return errors.New("configuration rejected by runtime validator")}
 // Publish credentials before the final config. On failure retain any
 // published credentials for manual review; no service starts here.
 if e=publish(t,confDir+"/token");e!=nil{return e};c.TokenFile=confDir+"/token"
 if caStage!=""{if e=publish(caStage,confDir+"/ca.pem");e!=nil{return e};c.CAFile=confDir+"/ca.pem"}
 raw,e=json.MarshalIndent(c,"","  ");if e!=nil{return e}
 final,e:=stagedFile("config",append(raw,'\n'),uid,gid);if e!=nil{return e};defer os.Remove(final)
 return publish(final,configFile)
}
func serviceAction(op string,out,errOut io.Writer)error{
 unlock,e:=installedLock();if e!=nil{return e};defer unlock()
 if op=="stop"||op=="disable"{return stream(out,errOut,systemctl,op,unit)}
 if op=="restart"{
  before,e:=serviceInfo();if e!=nil||before.Result!="success"||before.Active=="failed"{return errors.New("previous failure requires review; no automatic restart")}
  if e=stream(out,errOut,systemctl,"stop",unit);e!=nil{return errors.New("previous shutdown failed")}
  if e=inactive();e!=nil{return e};op="start"
 }
 s,e:=serviceInfo();if e!=nil{return e}
 if op=="start"&&s.Active=="active"{fmt.Fprintln(out,"Edition already active.");return nil}
 if op=="enable"&&s.Active=="active"{
  if exists(confDir+"/.upgrade-in-progress"){return errors.New("interrupted installation requires review")}
  l,e:=installedInspect(false,false);if e!=nil{return e}
  if l.MachineMarker=="recovery_required"||l.MachineMarker=="unknown"||l.StateProblem||l.watermarkProblem(){return errors.New("recovery evidence requires review; no service enable")}
  return stream(out,errOut,systemctl,op,unit)
 }
 if e=inactive();e!=nil{return e}
 if exists(confDir+"/.upgrade-in-progress"){return errors.New("interrupted installation requires review")}
 l,e:=installedInspect(false,false);if e!=nil{return e}
 if l.MachineMarker=="recovery_required"||l.MachineMarker=="unknown"||l.StateProblem||l.watermarkProblem(){
  return errors.New("recovery evidence or unbounded accounting window requires review; no automatic start")
 }
 for _,n:=range l.Nodes{if n.Writer=="held"||n.Writer=="unknown"{return errors.New("accounting writer active or unknown")}}
 // A pending durable report may be retried by the normal runtime; never
 // delete it or mark the state clean in the CLI.
 return stream(out,errOut,systemctl,op,unit)
}
func bindingID(v ConfigView)string{
 if v.Mode=="machine"{return fmt.Sprintf("machine-%d",v.MachineID)}
 return fmt.Sprintf("node-%d",v.NodeID)
}
// Rotate only the installed credential file, preserving config, child
// state, Scope ID and all accounting evidence. No token ever appears in argv.
func rotateToken(args []string)error{
 f:=flags("bind rotate-token");scope:=f.Int64("scope-id",0,"");machine:=f.Int64("machine-id",0,"")
 source:=f.String("token-file","","");yes:=f.Bool("yes",false,"")
 if badArgs(f,args)||!*yes||*scope<=0||*machine<=0||!snellconfig.AbsoluteClean(*source)||*source==confDir+"/token"{
  return fmt.Errorf("%w: explicit Machine, Scope, private token file and --yes required",errUsage)
 }
 unlock,e:=installedLock();if e!=nil{return e};defer unlock()
 if e=inactive();e!=nil{return e}
 if exists(confDir+"/.upgrade-in-progress"){return errors.New("interrupted installation requires review")}
 mode,e:=serviceMode();if e!=nil||mode!="machine"{return errors.New("installed Machine mode required")}
 uid,gid,e:=owner();if e!=nil{return e}
 local,e:=inspectAsUser(configFile,"machine",false,false,true);if e!=nil{return e}
 if local.Config.ScopeID!=*scope||local.Config.MachineID!=*machine{return errors.New("binding identity mismatch")}
 if e=local.cleanForMigration();e!=nil{return errors.New("stop Machine cleanly and reconcile all durable accounting before rotating token")}
 var st unix.Stat_t
 dest:=confDir+"/token"
 if unix.Lstat(dest,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=uint32(uid)||st.Gid!=uint32(gid)||st.Mode&0777!=0600{return errors.New("installed token file is invalid")}
 // Verify actual config references the canonical token and state paths.
 cfg,e:=os.ReadFile(configFile);if e!=nil||len(cfg)>262144{return errors.New("installed configuration unavailable")}
 var c snellconfig.Settings
 if json.Unmarshal(cfg,&c)!=nil||c.TokenFile!=dest||c.StateDir!=stateDir||c.ScopeID!=*scope||c.NativeMachineID!=*machine{
  return errors.New("installed configuration identity mismatch")
 }
 raw,e:=readRootFile(*source,128);if e!=nil{return errors.New("root-owned 0600 token source required")}
 key:=strings.TrimSpace(string(raw));if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(key){return errors.New("invalid extension scope token")}
 staged,e:=stagedFile("token",[]byte(key+"\n"),uid,gid);if e!=nil{return e};defer os.Remove(staged)
 if e=inactive();e!=nil{return e}
 if e=os.Rename(staged,dest);e!=nil{return errors.New("token replacement failed")}
 if e=syncDirectory(confDir);e!=nil{return errors.New("token replacement durability uncertain; verify before start")}
 return nil
}
func bindingAction(op string,args []string)error{
 f:=flags("bind");yes:=f.Bool("yes",false,"");panel:=f.String("panel","","");node:=f.Int64("node-id",0,"");machine:=f.Int64("machine-id",0,"")
 id:=""
 if op=="remove"{if len(args)==0{return fmt.Errorf("%w: binding ID required",errUsage)};id=args[0];args=args[1:]}
 if badArgs(f,args)||!*yes{return fmt.Errorf("%w: explicit --yes required; see help",errUsage)}
 switch op{case "remove","restore":if *panel!=""||*node!=0||*machine!=0{return fmt.Errorf("%w: unexpected binding selector",errUsage)}
 case "remove-node":if *panel==""||*node<=0||*machine!=0{return fmt.Errorf("%w: panel and node ID required",errUsage)};id=fmt.Sprintf("node-%d",*node)
 case "remove-machine":if *panel==""||*machine<=0||*node!=0{return fmt.Errorf("%w: panel and machine ID required",errUsage)};id=fmt.Sprintf("machine-%d",*machine)}
 unlock,e:=installedLock();if e!=nil{return e};defer unlock()
 if e=inactive();e!=nil{return e}
 if exists(confDir+"/.upgrade-in-progress"){return errors.New("interrupted installation requires review")}
 s,e:=serviceInfo();if e!=nil||s.Enabled!="disabled"{return errors.New("disable edition service before detaching/restoring binding")}
 if _,_,e=owner();e!=nil{return e}
 mode,e:=serviceMode();if e!=nil{return e}
 src,dst:=configFile,detachedFile
 if op=="restore"{src,dst=detachedFile,configFile}
 if exists(dst){return errors.New("binding destination already exists")}
 l,e:=inspectAsUser(src,mode,false,false,true);if e!=nil{return e}
 if l.MachineMarker=="active_run"||l.MachineMarker=="unknown"||l.recoveryProblem(){return errors.New("review pending accounting or recovery evidence first")}
 for _,n:=range l.Nodes{if n.Writer=="held"||n.Writer=="unknown"{return errors.New("accounting writer active or unknown")}}
 if op!="restore"&&(id!=bindingID(l.Config)||*panel!=""&&strings.TrimSuffix(*panel,"/")!=strings.TrimSuffix(l.Config.PanelURL,"/")){return errors.New("binding selector mismatch")}
 // No rebind to another scope, no remote deletion, no state deletion.
 if e=unix.Renameat2(unix.AT_FDCWD,src,unix.AT_FDCWD,dst,unix.RENAME_NOREPLACE);e!=nil{return errors.New("binding move refused")}
 return syncDirectory(confDir)
}
func lifecycle(args []string,out,errOut io.Writer)error{
 if e:=root();e!=nil{return e}
 f:=flags(args[0])
 a:=[]string{installer,args[0]}
 switch args[0]{
 case "upgrade":
  file:=f.String("file","","");sha:=f.String("sha256","","");ctl:=f.String("cli-file","","");cs:=f.String("cli-sha256","","")
  hex:=regexp.MustCompile("^[a-fA-F0-9]{64}$")
  if badArgs(f,args[1:])||!snellconfig.AbsoluteClean(*file)||!hex.MatchString(*sha)||
   (*ctl==""&&*cs!="")||(*ctl!=""&&(!snellconfig.AbsoluteClean(*ctl)||!hex.MatchString(*cs))){return fmt.Errorf("%w: verified local Node/CLI files and SHA256 required",errUsage)}
  a=append(a,*file,*sha)
  if *ctl!=""{a=append(a,*ctl,*cs)}
 case "rollback":if badArgs(f,args[1:]){return fmt.Errorf("%w: unexpected rollback flags",errUsage)}
 case "uninstall":yes:=f.Bool("yes",false,"");if badArgs(f,args[1:])||!*yes{return fmt.Errorf("%w: uninstall requires --yes; retains all state",errUsage)}
 }
 var st unix.Stat_t
 if unix.Lstat(installer,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Uid!=0||st.Mode&0022!=0{return errors.New("trusted installed lifecycle helper unavailable; use verified bundle")}
 // Installer owns the shared operation lock. Do not acquire it twice.
 return stream(out,errOut,"/bin/bash",a...)
}

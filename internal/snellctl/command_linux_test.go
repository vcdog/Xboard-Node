//go:build linux && xboard_snell_preview

package snellctl

import (
 "bytes"
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/snell"
 "github.com/cedar2025/xboard-node/internal/snellconfig"
)
func TestHelpAndArgumentRedaction(t *testing.T){
 var out,errOut bytes.Buffer
 if Run([]string{"--help"},&out,&errOut,"test")!=0||!strings.Contains(out.String(),"billing inspect")||!strings.Contains(out.String(),"recovery replay"){t.Fatal("help")}
 secret:=strings.Repeat("a",64)
 if Run([]string{"bind-node","--token",secret},&out,&errOut,"test")==0||strings.Contains(errOut.String(),secret){t.Fatal("token argument accepted or leaked")}
 if Run([]string{"service","logs","--lines","100000"},&out,&errOut,"test")==0{t.Fatal("invalid log count accepted")}
}
func TestObservationAndCheckpointInspection(t *testing.T){
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 token:=filepath.Join(dir,"token");key:=strings.Repeat("a",64)
 if e:=os.WriteFile(token,[]byte(key),0600);e!=nil{t.Fatal(e)}
 c:=snellconfig.Settings{PanelURL:"https://panel.example.invalid",ScopeID:1,NodeID:11,TokenFile:token,StateDir:dir}
 config:=filepath.Join(dir,"config.json");raw,_:=json.Marshal(c);if e:=os.WriteFile(config,raw,0600);e!=nil{t.Fatal(e)}
 l,e:=inspect(config,"node",false,false,false)
 if e!=nil||len(l.Nodes)!=1||l.Nodes[0].AccountingState!="not_initialized"||l.Inventory!="not_checked"{t.Fatal(l,e)}
 now:=time.Now()
 obs:=snell.RuntimeObservation{ScopeID:1,NodeID:11,Version:6,Mode:"default",ListenIP:"127.0.0.1",Port:2000,Users:2,Listener:true,AppliedAt:now.Unix(),ExpiresAt:now.Add(time.Minute).Unix()}
 snellconfig.WriteObservation(dir,obs)
 if _,e=snellconfig.ReadObservation(dir,1,11,now);e!=nil{t.Fatal(e)}
 if _,e=snellconfig.ReadObservation(dir,1,12,now);e==nil{t.Fatal("wrong node")}
 if _,e=snellconfig.ReadObservation(dir,1,11,now.Add(2*time.Minute));e==nil{t.Fatal("stale observation")}
 snellconfig.WriteObservation(dir,snell.RuntimeObservation{})
 if _,e=snellconfig.ReadObservation(dir,1,11,now);e==nil{t.Fatal("revoked observation retained")}
 output,_:=json.Marshal(l);if strings.Contains(string(output),key)||strings.Contains(string(output),token){t.Fatal("credential or private token path leaked")}
 if e=os.Symlink("/etc/passwd",filepath.Join(dir,"traffic-state.json"));e!=nil{t.Fatal(e)}
 l,e=inspect(config,"node",false,false,false);if e!=nil||!l.StateProblem||l.Nodes[0].AccountingState!="invalid"{t.Fatal("unsafe state accepted",l,e)}
}
func TestHealthAndRecoveryDistinguishUnknown(t *testing.T){
 l:=LocalView{Inventory:"authenticated",FreeBytes:1,MachineMarker:"absent",Nodes:[]NodeView{{ID:1,Admission:"admitted",Writer:"held",Accounting:&snell.AccountingSummary{}}}}
 if l.healthy(){t.Fatal("missing runtime declared healthy")}
 l.Nodes[0].Runtime=&snell.RuntimeObservation{Listener:true,Users:1};l.Nodes[0].ListenerProbe="tcp_reachable"
 if !l.healthy(){t.Fatal("complete diagnostic evidence rejected")}
 l.Nodes[0].Accounting.PendingReports=1
 if l.healthy()||!l.recoveryProblem(){t.Fatal("pending state ignored")}
 l.Nodes[0].Accounting.PendingReports=0;l.MachineMarker="active_run"
 if l.recoveryProblem(){t.Fatal("normal run marker mistaken for crash")}
 l.MachineMarker="recovery_required"
 if !l.recoveryProblem(){t.Fatal("retained recovery marker ignored")}
}

func TestMigrationRequiresQuiescentCompatibleCheckpoint(t *testing.T){
 l:=LocalView{Config:ConfigView{Mode:"node",StateDir:t.TempDir()},FreeBytes:1,MachineMarker:"not_applicable",
  Nodes:[]NodeView{{ID:1,Writer:"idle",Accounting:&snell.AccountingSummary{}}}}
 if e:=l.cleanForMigration();e!=nil{t.Fatal(e)}
 n:=&l.Nodes[0]
 n.Writer="held";if l.cleanForMigration()==nil{t.Fatal("active writer accepted")};n.Writer="idle"
 n.Accounting.PendingReports=1;if l.cleanForMigration()==nil{t.Fatal("pending accepted")};n.Accounting.PendingReports=0
 n.Accounting.QuotaInstancePresent=true;if l.cleanForMigration()==nil{t.Fatal("strict evidence accepted")};n.Accounting.QuotaInstancePresent=false
 if e:=os.Mkdir(filepath.Join(l.Config.StateDir,"node-1"),0700);e!=nil{t.Fatal(e)}
 if l.cleanForMigration()==nil{t.Fatal("machine child state in node mode accepted")}
}


func TestRecoveryProblemRequiresKnownSameBootCaptureWatermark(t *testing.T) {
	l := LocalView{MachineMarker: "absent", Nodes: []NodeView{{
		ID: 11, AccountingState: "checkpoint_read",
		Accounting: &snell.AccountingSummary{},
	}}}
	if !l.recoveryProblem() {
		t.Fatal("legacy checkpoint without watermark must require recovery review")
	}
}


func TestUnknownWatermarkAllowsPreservationMigrationButBlocksRuntime(t *testing.T) {
	l := LocalView{
		Config: ConfigView{Mode: "node", StateDir: t.TempDir()},
		FreeBytes: 1, MachineMarker: "not_applicable",
		Nodes: []NodeView{{
			ID: 11, Writer: "idle", AccountingState: "checkpoint_read",
			Accounting: &snell.AccountingSummary{},
		}},
	}
	if !l.watermarkProblem() || !l.recoveryProblem() {
		t.Fatal("unknown checkpoint watermark must block runtime recovery/start")
	}
	if err := l.cleanForMigration(); err != nil {
		t.Fatal("preservation-only migration should retain stopped legacy state for later review", err)
	}
	l.Nodes[0].Accounting.PendingReports = 1
	if err := l.cleanForMigration(); err == nil {
		t.Fatal("migration accepted pending reports")
	}
}

func TestRotateTokenRequiresPrivateSourceAndExplicitIdentity(t *testing.T){
 for _,args:=range [][]string{
  {"bind","rotate-token","--scope-id","7","--machine-id","8","--token-file","/tmp/token"},
  {"bind","rotate-token","--scope-id","7","--token-file","/tmp/token","--yes"},
  {"bind","rotate-token","--scope-id","7","--machine-id","8","--token","secret-not-for-argv","--yes"},
 }{
  var out,errOut bytes.Buffer
  if Run(args,&out,&errOut,"test")==0||strings.Contains(out.String()+errOut.String(),"secret-not-for-argv"){t.Fatal("unsafe rotation arguments accepted or leaked")}
 }
}

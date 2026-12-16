//go:build linux && xboard_snell_preview

package snellconfig

import (
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strconv"
 "strings"
 "time"

 "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

const ObservationFile="runtime-status.json"
type Observation struct{
 snell.RuntimeObservation
 PID int `json:"pid"`
 StartTicks string `json:"process_start_ticks"`
 BootID string `json:"boot_id"`
}
func startTicks(pid int)(string,error){
 if pid<=0{return "",errors.New("invalid pid")}
 p:=fmt.Sprintf("/proc/%d/stat",pid)
 b,e:=os.ReadFile(p);if e!=nil{return "",e}
 i:=strings.LastIndexByte(string(b),')');if i<0{return "",errors.New("invalid proc stat")}
 fields:=strings.Fields(string(b[i+1:]));if len(fields)<20||fields[0]=="Z"||fields[0]=="X"{return "",errors.New("process unavailable")}
 if _,e=strconv.ParseUint(fields[19],10,64);e!=nil{return "",e}
 return fields[19],nil
}
func bootID()(string,error){
 b,e:=os.ReadFile("/proc/sys/kernel/random/boot_id");return strings.TrimSpace(string(b)),e
}

// Accept legacy files without obfs, but never persist or display arbitrary
// snapshot values. ShadowTLS is reported separately as a transport.
func validObservedObfs(v snell.RuntimeObservation)bool{
 return v.Obfs==""||v.Obfs=="none"||v.Obfs=="http"&&(v.Version==4||v.Version==5)&&v.Transport==""
}

// Runtime status is deliberately NOT fsynced and never used for admission
// or billing. Failure only leaves health unknown; lease/PID checks bound
// stale observations. Never create files outside the validated state dir.
func WriteObservation(dir string,v snell.RuntimeObservation){
 if ValidateDir(dir)!=nil{return}
 path:=filepath.Join(dir,ObservationFile)
 if v.NodeID==0||!validObservedObfs(v){_ = os.Remove(path);return}
 ticks,e:=startTicks(os.Getpid());if e!=nil{return}
 boot,e:=bootID();if e!=nil||boot==""{return}
 b,e:=json.Marshal(Observation{v,os.Getpid(),ticks,boot});if e!=nil{return}
 tmp,e:=os.CreateTemp(dir,".runtime-status-");if e!=nil{return}
 defer os.Remove(tmp.Name())
 if _,e=tmp.Write(b);e!=nil{tmp.Close();return}
 if tmp.Close()!=nil{return}
 _=os.Rename(tmp.Name(),path)
}

func ReadObservation(dir string,scope,node int64,now time.Time)(Observation,error){
 var v Observation
 if e:=ValidateDir(dir);e!=nil{return v,e}
 b,e:=ReadPrivate(filepath.Join(dir,ObservationFile),4096);if e!=nil{return v,e}
 if json.Unmarshal(b,&v)!=nil||!validObservedObfs(v.RuntimeObservation)||v.ScopeID!=scope||v.NodeID!=node||
  v.AppliedAt<=0||v.AppliedAt>now.Unix()||v.ExpiresAt<=now.Unix()||
  v.ExpiresAt-v.AppliedAt>60||v.Users<0||v.Users>snell.MaxPSKPreviewUsers||
  (v.Transport!=""&&v.Transport!="shadowtls-v3")||v.Port<1024||v.Port>65535||(v.Version!=4&&v.Version!=5&&v.Version!=6)||
  (v.Mode!="default"&&v.Mode!="unshaped")||(v.Version!=6&&v.Mode!="default"){
  return Observation{},errors.New("stale or invalid runtime observation")
 }
 var proc unix.Stat_t
 if unix.Stat(fmt.Sprintf("/proc/%d",v.PID),&proc)!=nil||proc.Uid!=uint32(os.Geteuid()){return Observation{},errors.New("process owner mismatch")}
 ticks,e:=startTicks(v.PID);if e!=nil||ticks!=v.StartTicks{return Observation{},errors.New("process identity mismatch")}
 boot,e:=bootID();if e!=nil||boot==""||boot!=v.BootID{return Observation{},errors.New("boot identity mismatch")}
 return v,nil
}

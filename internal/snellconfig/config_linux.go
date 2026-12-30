//go:build linux && xboard_snell_preview

package snellconfig

import (
 "bytes"
 "crypto/x509"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

const DefaultConfig = "/etc/xboard-node-snell/config.json"

type Settings struct {
 OwnerMachineID int64 `json:"owner_machine_id,omitempty"`
 PanelURL string `json:"panel_url"`
 ScopeID int64 `json:"scope_id"`
 NodeID int64 `json:"node_id,omitempty"`
 NativeMachineID int64 `json:"native_machine_id,omitempty"`
 TokenFile string `json:"token_file"`
 CAFile string `json:"ca_file,omitempty"`
 StateDir string `json:"state_dir"`
 RefreshSeconds int `json:"refresh_seconds,omitempty"`
 SampleMilliseconds int `json:"sample_milliseconds,omitempty"`
 Watch *bool `json:"watch,omitempty"`
 Devices bool `json:"devices,omitempty"`
 EnableUDP bool `json:"enable_udp,omitempty"`
 Ingress *snell.IngressConfig `json:"ingress_preview,omitempty"`
 ShadowLab *snell.ShadowTLSLab `json:"shadowtls_lab,omitempty"`
 NetworkListenIP string `json:"network_listen_ip,omitempty"`
 ManagedTLSSNI []string `json:"managed_tls_sni,omitempty"`
 NetworkShadowTLS *snell.ShadowTLSNetwork `json:"network_shadowtls,omitempty"`
}

func AbsoluteClean(p string) bool {
 return filepath.IsAbs(p) && filepath.Clean(p)==p && p!="/"
}

// Never follow a symlink at the final component or open a FIFO/device.
// Config/token must be owner-only regular files. Directory ancestors
// must be controlled by the service operator (see deployment notes).
func ReadPrivate(path string,limit int64) ([]byte,error) {
 if !AbsoluteClean(path){return nil,errors.New("absolute private path required")}
 fd,e:=unix.Open(path,unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,0)
 if e!=nil{return nil,errors.New("private file unavailable")}
 f:=os.NewFile(uintptr(fd),"private file");defer f.Close()
 var st unix.Stat_t
 if unix.Fstat(fd,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Mode&0077!=0||st.Uid!=uint32(os.Geteuid())||st.Size<1||st.Size>limit{
  return nil,errors.New("private file ownership, mode or size invalid")
 }
 b,e:=io.ReadAll(io.LimitReader(f,limit+1));if e!=nil||int64(len(b))>limit{return nil,errors.New("private file read failed")}
 return b,nil
}

func ValidateDir(path string) error {
 if !AbsoluteClean(path){return errors.New("absolute state directory required")}
 fd,e:=unix.Open(path,unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW,0)
 if e!=nil{return errors.New("private state directory unavailable")}
 defer unix.Close(fd)
 var st unix.Stat_t
 if unix.Fstat(fd,&st)!=nil||st.Uid!=uint32(os.Geteuid())||st.Mode&0777!=0700{
  return errors.New("state directory must be owned by service user with mode 0700")
 }
 // Never use the ordinary node state/config directory.
 for _,p:=range []string{"/etc/xboard-node","/var/lib/xboard-node","/var/log/xboard-node"}{
  if path==p||strings.HasPrefix(path,p+"/"){return errors.New("ordinary node directory forbidden")}
 }
 return nil
}

func Load(path string)(Settings,*snell.ControlClient,error){return LoadMode(path,false)}

func LoadMode(path string,machine bool)(Settings,*snell.ControlClient,error){
 var c Settings
 raw,e:=ReadPrivate(path,16384);if e!=nil{return c,nil,e}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if e=d.Decode(&c);e!=nil{return c,nil,errors.New("invalid configuration JSON")}
 var tail any
 if d.Decode(&tail)!=io.EOF{return c,nil,errors.New("trailing configuration JSON")}
 if machine{
  if c.NodeID!=0||c.NativeMachineID<=0{return c,nil,errors.New("machine mode requires native_machine_id and no node_id")}
 }else if c.NodeID<=0||c.NativeMachineID!=0{return c,nil,errors.New("node mode requires node_id and no native_machine_id")}
 if c.NetworkListenIP!=""&&(c.Ingress!=nil||c.ShadowLab!=nil||!snell.ValidNetworkListenIP(c.NetworkListenIP)){return c,nil,errors.New("invalid normal network listener settings")}
 if len(c.ManagedTLSSNI)>0&&(!machine||c.EnableUDP||c.NetworkListenIP==""||snell.NewManagedTLS(c.NetworkShadowTLS,c.ManagedTLSSNI)==nil){return c,nil,errors.New("invalid managed TLS allowlist")}
 if c.NetworkShadowTLS!=nil&&(c.NetworkListenIP==""||c.EnableUDP||c.NetworkShadowTLS.Validate()!=nil){return c,nil,errors.New("invalid normal network ShadowTLS settings")}
 if c.Ingress!=nil{
  if machine||c.EnableUDP||c.Ingress.Validate()!=nil{return c,nil,errors.New("invalid single-node private ingress preview")}
 }
 if c.ShadowLab!=nil&&(c.EnableUDP||c.Ingress!=nil||c.ShadowLab.Validate()!=nil){return c,nil,errors.New("invalid local ShadowTLS lab settings")}
 if c.RefreshSeconds==0{if machine{c.RefreshSeconds=15}else{c.RefreshSeconds=10}}
 if c.SampleMilliseconds==0{if machine{c.SampleMilliseconds=5000}else{c.SampleMilliseconds=1000}}
 if c.RefreshSeconds<2||c.RefreshSeconds>15||c.SampleMilliseconds<100||c.SampleMilliseconds>5000||
  machine&&(c.RefreshSeconds!=15||c.SampleMilliseconds!=5000){
  return c,nil,errors.New("refresh or sample interval outside allowed range")
 }
 if c.OwnerMachineID<0||machine&&c.OwnerMachineID!=0{return c,nil,errors.New("invalid accounting owner")}
 if e=ValidateDir(c.StateDir);e!=nil{return c,nil,e}
 token,e:=ReadPrivate(c.TokenFile,128);if e!=nil{return c,nil,e}
 var roots *x509.CertPool
 if c.CAFile!=""{
  pem,e:=ReadPrivate(c.CAFile,262144);if e!=nil{return c,nil,e}
  roots=x509.NewCertPool()
  if !roots.AppendCertsFromPEM(pem){return c,nil,errors.New("invalid trusted CA")}
 }
 if machine{
  client,e:=snell.NewMachineControlClientWithRoots(c.PanelURL,strings.TrimSpace(string(token)),c.ScopeID,roots)
  if e!=nil{return c,nil,errors.New("invalid panel HTTPS or scoped credential configuration")}
  if c.Watch!=nil&&!*c.Watch{client=client.WithoutWatchPreview()}
  if c.ShadowLab!=nil{client,e=client.WithShadowTLSLab(*c.ShadowLab);if e!=nil{return c,nil,e}}
  if c.NetworkListenIP!=""{client,e=client.WithNetworkListenIP(c.NetworkListenIP);if e!=nil{return c,nil,e}}
  if c.NetworkShadowTLS!=nil{client,e=client.WithNetworkShadowTLS(*c.NetworkShadowTLS);if e!=nil{return c,nil,e}}
  return c,client,nil
 }
 client,e:=snell.NewControlClientWithRoots(c.PanelURL,strings.TrimSpace(string(token)),c.ScopeID,c.NodeID,roots)
 if e!=nil{return c,nil,errors.New("invalid panel HTTPS or scoped credential configuration")}
 client=client.IsolatedBillingPreview().WithRecoveryMachine(c.OwnerMachineID)
 if c.Ingress!=nil{client=client.IngressPreview(c.Ingress.ListenIP)}
 if c.Devices{client=client.NativeCompatibleDevicesPreview()}
 if c.Watch!=nil{if *c.Watch{client=client.WatchPreview()}else{client=client.WithoutWatchPreview()}}
 if c.ShadowLab!=nil{client,e=client.WithShadowTLSLab(*c.ShadowLab);if e!=nil{return c,nil,e}}
 if c.NetworkListenIP!=""{client,e=client.WithNetworkListenIP(c.NetworkListenIP);if e!=nil{return c,nil,e}}
  if c.NetworkShadowTLS!=nil{client,e=client.WithNetworkShadowTLS(*c.NetworkShadowTLS);if e!=nil{return c,nil,e}}
 return c,client,nil
}

func (c Settings) Refresh() time.Duration{return time.Duration(c.RefreshSeconds)*time.Second}
func (c Settings) Sample() time.Duration{return time.Duration(c.SampleMilliseconds)*time.Millisecond}

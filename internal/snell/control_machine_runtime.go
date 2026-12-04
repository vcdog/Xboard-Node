package snell

import (
 "context"
 "errors"
 "time"
)

// Host usage is measured once per physical Machine. Component RSS is the
// sum of supervised process RSS (shared pages may be counted more than once).
// CPU basis points are a fraction of the entire host CPU capacity.
type MachineRuntime struct {
 CPU *int `json:"cpu_basis_points"`
 MemoryUsed int64 `json:"mem_used"`
 MemoryTotal int64 `json:"mem_total"`
 DiskUsed int64 `json:"disk_used"`
 DiskTotal int64 `json:"disk_total"`
 ComponentCPU *int `json:"component_cpu_basis_points"`
 ComponentRSS *int64 `json:"component_rss_bytes"`
 Children int `json:"child_processes"`
}

func validMachineRuntime(m MachineRuntime)bool{
 cpuOK:=func(p *int)bool{return p==nil||*p>=0&&*p<=10000}
 return cpuOK(m.CPU)&&cpuOK(m.ComponentCPU)&&m.MemoryTotal>0&&m.MemoryUsed>=0&&m.MemoryUsed<=m.MemoryTotal&&
  m.DiskTotal>0&&m.DiskUsed>=0&&m.DiskUsed<=m.DiskTotal&&
  (m.ComponentRSS==nil||*m.ComponentRSS>=0)&&m.Children>=0&&m.Children<=MaxMachineNodes
}

// Optional native systemd service observation. It is never used as
// evidence that the native daemon is authenticated or accepting users.
type NativeComponentRuntime struct {
 CPU *int `json:"cpu_basis_points"`
 RSS int64 `json:"rss_bytes"`
 Processes int `json:"processes"`
}
func validNativeComponent(v *NativeComponentRuntime)bool{
 return v==nil||(v.CPU==nil||*v.CPU>=0&&*v.CPU<=10000)&&v.RSS>=0&&v.Processes>=0&&v.Processes<=64&&
  (v.Processes!=0||v.RSS==0&&v.CPU==nil)
}

// Only the Machine supervisor can use this client. A missing old-panel
// endpoint or failed observation never changes inventory/settlement.
func(c *ControlClient) ReportMachineRuntime(ctx context.Context,machine int64,m MachineRuntime)(time.Duration,error){
 return c.ReportMachineComponents(ctx,machine,m,nil)
}
func(c *ControlClient) ReportMachineComponents(ctx context.Context,machine int64,m MachineRuntime,native *NativeComponentRuntime)(time.Duration,error){
 if c.nodeID!=0||machine<=0||!validMachineRuntime(m)||!validNativeComponent(native){return 0,errors.New("snell: invalid Machine runtime sample")}
 req:=struct{
  MachineID int64 `json:"machine_id"`
  Runtime MachineRuntime `json:"runtime"`
  Native *NativeComponentRuntime `json:"native_component,omitempty"`
 }{machine,m,native}
 var r struct{
  ScopeID int64 `json:"scope_id"`
  MachineID int64 `json:"machine_id"`
  ObservedAt int64 `json:"observed_at"`
  ReportInterval int `json:"report_interval"`
  CacheTTL int `json:"cache_ttl"`
 }
 if e:=c.post(ctx,"machine/runtime",req,&r);e!=nil{return 0,e}
 if r.ScopeID!=c.scopeID||r.MachineID!=machine||r.ObservedAt<=0||
  r.ReportInterval<10||r.ReportInterval>600||r.CacheTTL!=max(300,r.ReportInterval*3){return 0,errors.New("snell: invalid Machine runtime acknowledgment")}
 return time.Duration(r.ReportInterval)*time.Second,nil
}

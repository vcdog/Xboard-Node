package snell

import (
 "context"
 "errors"
 "net/netip"
 "sort"
)

const MaxDeviceUsers=2000
const MaxDeviceIPsPerUser=128
const MaxDeviceIPs=8192

type DeviceRow struct {
 UserID int64 `json:"user_id"`
 GrantID string `json:"grant_id"`
 IPs []string `json:"ips"`
}
type deviceView struct {
 UserID int64 `json:"user_id"`
 IPs []string `json:"ips"`
}

// Device observations are optional in the native-compatible profile.
// Never extend a billing lease or add users based on device responses.
func(c *ControlClient) NativeCompatibleDevicesPreview()*ControlClient{
 next:=*c.IsolatedBillingPreview()
 next.devices=true
 return &next
}
func(c *ControlClient) IsDeviceSyncPreview()bool{return c.devices}

func NormalizeDeviceIPs(ips []string)([]string,error){
 if len(ips)>MaxDeviceIPsPerUser{return nil,errors.New("snell: device IP capacity")}
 seen:=map[string]bool{}
 for _,s:=range ips{
  a,e:=netip.ParseAddr(s)
  if e!=nil||a.Zone()!=""{return nil,errors.New("snell: invalid device IP")}
  seen[a.Unmap().String()]=true
 }
 result:=make([]string,0,len(seen))
 for ip:=range seen{result=append(result,ip)}
 sort.Strings(result)
 return result,nil
}

func(c *ControlClient) SyncDevices(ctx context.Context,rows []DeviceRow)(map[int64][]string,error){
 if !c.devices||!c.billing||!c.isolate||c.resetDrain||c.quotaReservation||len(rows)>MaxDeviceUsers{
  return nil,errors.New("snell: native-compatible device contract unavailable")
 }
 copyRows:=make([]DeviceRow,0,len(rows))
 ids:=map[int64]bool{};count:=0
 for _,r:=range rows{
  if r.UserID<=0||ids[r.UserID]||!controlTokenPattern.MatchString(r.GrantID){return nil,errors.New("snell: invalid device identity")}
  ips,e:=NormalizeDeviceIPs(r.IPs);if e!=nil{return nil,e}
  count+=len(ips);if count>MaxDeviceIPs{return nil,errors.New("snell: device request capacity")}
  ids[r.UserID]=true;r.IPs=ips;copyRows=append(copyRows,r)
 }
 sort.Slice(copyRows,func(i,j int)bool{return copyRows[i].UserID<copyRows[j].UserID})
 var out struct{
  ScopeID int64 `json:"scope_id"`
  NodeID int64 `json:"node_id"`
  Devices []deviceView `json:"devices"`
 }
 req:=struct{NodeID int64 `json:"node_id"`;Rows []DeviceRow `json:"rows"`}{c.nodeID,copyRows}
 if e:=c.post(ctx,"devices",req,&out);e!=nil{return nil,e}
 if out.ScopeID!=c.scopeID||out.NodeID!=c.nodeID||out.Devices==nil||len(out.Devices)>len(ids){return nil,errors.New("snell: invalid device response")}
 result:=map[int64][]string{};count=0
 for _,r:=range out.Devices{
  if _,dup:=result[r.UserID];dup||!ids[r.UserID]||r.IPs==nil{return nil,errors.New("snell: unexpected device user")}
  ips,e:=NormalizeDeviceIPs(r.IPs);if e!=nil{return nil,e}
  count+=len(ips);if count>MaxDeviceIPs{return nil,errors.New("snell: global device response capacity")}
  result[r.UserID]=ips
 }
 return result,nil
}

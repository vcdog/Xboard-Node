//go:build xboard_snell_preview && linux

package singbox

import (
 "context"
 "errors"
 "sort"
 "time"

 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// An internal accounting slot is NOT a panel UID. Merge the live old/new
// slots for each currently authorized real UID, then attach the current grant.
func snellDeviceRows(users []model.UserSpec,bindings map[int]snellcfg.AccountingBinding,alive map[int]map[string]bool)([]snellcfg.DeviceRow,error){
 active:=map[int64]snellcfg.DeviceRow{}
 if len(users)>snellcfg.MaxDeviceUsers{return nil,errors.New("snell: device user capacity")}
 for _,u:=range users{
  b,ok:=bindings[u.SnellAccountingSlot]
  if !ok||b.UserID!=int64(u.ID)||u.SnellAccountingSlot<=0{return nil,errors.New("snell: device slot binding unavailable")}
  if _,dup:=active[b.UserID];dup{return nil,errors.New("snell: duplicate device user")}
  active[b.UserID]=snellcfg.DeviceRow{UserID:b.UserID,GrantID:b.GrantID,IPs:[]string{}}
 }
 merged:=map[int64]map[string]bool{}
 for slot,ips:=range alive{
  b,ok:=bindings[slot];if !ok{return nil,errors.New("snell: unknown device accounting slot")}
  if _,ok=active[b.UserID];!ok{continue}
  set:=merged[b.UserID]
  if set==nil{set=map[string]bool{};merged[b.UserID]=set}
  for ip,present:=range ips{if present{set[ip]=true}}
 }
 result:=make([]snellcfg.DeviceRow,0,len(active));total:=0
 for id,row:=range active{
  for ip:=range merged[id]{row.IPs=append(row.IPs,ip)}
  ips,e:=snellcfg.NormalizeDeviceIPs(row.IPs);if e!=nil{return nil,e}
  total+=len(ips);if total>snellcfg.MaxDeviceIPs{return nil,errors.New("snell: local device capacity")}
  row.IPs=ips;result=append(result,row)
 }
 sort.Slice(result,func(i,j int)bool{return result[i].UserID<result[j].UserID})
 return result,nil
}

func snellDeviceSlots(users []model.UserSpec,global map[int64][]string)map[int][]string{
 result:=map[int][]string{}
 for _,u:=range users{
  if ips,ok:=global[int64(u.ID)];ok&&u.SnellAccountingSlot>0{result[u.SnellAccountingSlot]=ips}
 }
 return result
}
func sameDeviceUsers(a,b []model.UserSpec)bool{
 if len(a)!=len(b){return false}
 m:=map[int]int{}
 for _,u:=range a{m[u.ID]=u.SnellAccountingSlot}
 for _,u:=range b{if slot,ok:=m[u.ID];!ok||slot!=u.SnellAccountingSlot{return false}}
 return true
}

// A separate best-effort worker; never block the lease refresh or durable
// traffic sender on Redis/device I/O. Failure drops only the global cache,
// matching native Xboard-Node's eventual-consistency/local fallback policy.
func(s *SingBox) runSnellDeviceSync(ctx context.Context,c *snellcfg.ControlClient,bindings func()map[int]snellcfg.AccountingBinding,wake <-chan struct{}){
 // Preview cadence; future production configuration inherits the native 30s interval.
 ticker:=time.NewTicker(5*time.Second);defer ticker.Stop()
 var lastAttempt time.Time
 last:=map[int64]snellcfg.DeviceRow{} // only attempted nonempty reports
 clear:=func(ct *ConnTracker){
  s.mu.RLock();defer s.mu.RUnlock()
  if ct!=nil&&s.connTracker==ct{ct.ClearGlobalDevices()}
 }
 cleanup:=func(ctx context.Context,active map[int64]bool)error{
  rows:=make([]snellcfg.DeviceRow,0,len(last))
  for id,r:=range last{if !active[id]{r.IPs=[]string{};rows=append(rows,r)}}
  if len(rows)==0{return nil}
  _,e:=c.SyncDevices(ctx,rows);if e!=nil{return e}
  for _,r:=range rows{delete(last,r.UserID)}
  return nil
 }
 defer func(){
  // Best effort, bounded. A crash or denied scope relies on native TTL.
  stopCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
  defer cancel()
  _=cleanup(stopCtx,nil)
 }()
 syncOnce:=func(){
  // Snapshot refreshes may be much faster than device reporting. Collapse
  // wakes instead of multiplying SQL/Redis requests per user refresh.
  if time.Since(lastAttempt)<5*time.Second{return}
  lastAttempt=time.Now()
  s.mu.RLock()
  ct:=s.connTracker
  users:=append([]model.UserSpec(nil),s.users...)
  s.mu.RUnlock()
  bound:=bindings()
  var alive map[int]map[string]bool
  if ct!=nil{_,alive,_=ct.GetUserTraffic()}
  rows,e:=snellDeviceRows(users,bound,alive)
  if e!=nil{clear(ct);return}
  active:=map[int64]bool{}
  for _,r:=range rows{active[r.UserID]=true}
  req,cancel:=context.WithTimeout(ctx,4*time.Second);defer cancel()
  // Cleanup stale users first; keep its capacity independent of the
  // current snapshot. Lost responses are safe to retry.
  if e=cleanup(req,active);e!=nil{clear(ct);return}
  if ct==nil||len(rows)==0{return}
  for _,r:=range rows{if len(r.IPs)>0{last[r.UserID]=r}}
  global,e:=c.SyncDevices(req,rows)
  if e!=nil{clear(ct);return}
  for _,r:=range rows{if len(r.IPs)==0{delete(last,r.UserID)}}
  s.mu.RLock();defer s.mu.RUnlock()
  if s.connTracker!=ct||!sameDeviceUsers(users,s.users){return}
  ct.UpdateGlobalDevices(snellDeviceSlots(users,global))
 }
 for{
  select{
  case <-ctx.Done():return
  case <-wake:syncOnce()
  case <-ticker.C:syncOnce()
  }
 }
}

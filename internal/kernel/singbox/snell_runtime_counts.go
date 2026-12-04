package singbox

import (
 "strconv"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// Each grant has its own counter slot. Merge by real native UID,
// not grant slot, source IP or authorized-user count.
func(t *ConnTracker) snellRuntimeObservation(bindings map[int]snellcfg.AccountingBinding)(int,int,int,bool){
 t.usersMu.RLock()
 defer t.usersMu.RUnlock()
 users:=map[int64]bool{}
 ipUsers:=map[int64]bool{}
 connections:=0
 for slot,stats:=range t.users {
  stats.mu.RLock()
  count,hasIP:=stats.connCount,len(stats.ips)>0
  stats.mu.RUnlock()
  if count==0 {continue}
  b,ok:=bindings[slot]
  if !ok||b.UserID<=0||count<0||count>1000000-connections{return 0,0,0,false}
  users[b.UserID]=true
  if hasIP{ipUsers[b.UserID]=true}
  connections+=count
  if len(users)>2000{return 0,0,0,false}
 }
 return len(users),len(ipUsers),connections,true
}

func(t *ConnTracker) snellRuntimeCounts(bindings map[int]snellcfg.AccountingBinding)(int,int,bool){
 users,_,connections,ok:=t.snellRuntimeObservation(bindings)
 return users,connections,ok
}

// Pair the actual tracker with the applied user list under the same kernel
// lock. Do not report zeros before the first authoritative snapshot applied.
func(s *SingBox) snellNativeRuntime(bindings map[int]snellcfg.AccountingBinding,applied bool)(int,snellcfg.RuntimeMetrics,bool){
 s.mu.RLock();defer s.mu.RUnlock()
 if !applied{return 0,snellcfg.RuntimeMetrics{},false}
 if s.box==nil{return 0,snellcfg.RuntimeMetrics{},true}
 if s.connTracker==nil{return 0,snellcfg.RuntimeMetrics{},false}
 u,ip,c,ok:=s.connTracker.snellRuntimeObservation(bindings)
 if !ok{return 0,snellcfg.RuntimeMetrics{},false}
 authorized:=map[int]bool{}
 for _,user:=range s.users{authorized[user.ID]=true}
 if len(authorized)>2000{return 0,snellcfg.RuntimeMetrics{},false}
 m:=snellcfg.RuntimeMetrics{ActiveUsers:ip,ActiveConnections:c,TotalUsers:len(authorized),KernelStatus:true}
 if s.nodeConfig!=nil&&s.nodeConfig.SnellPreview!=nil{
  p:=s.nodeConfig.SnellPreview
  if p.TransportGeneration!=nil{
   mode:="snell";if p.ShadowTLS!=nil{mode="shadowtls-v3"}
   m.AppliedTransport=&snellcfg.TransportObservation{Mode:mode,Generation:*p.TransportGeneration}
   if p.ShadowTLS!=nil{
    in,ok:=s.box.Inbound().Get("snell-"+strconv.FormatInt(p.NodeID,10));if !ok{return 0,snellcfg.RuntimeMetrics{},false}
    source,ok:=in.(interface{ShadowTLSRuntimeMetrics()(uint64,uint64,uint64,uint64,uint64,uint64,uint64,bool)});if !ok{return 0,snellcfg.RuntimeMetrics{},false}
    a,b,c,d,e,f,g,ok:=source.ShadowTLSRuntimeMetrics();if !ok{return 0,snellcfg.RuntimeMetrics{},false}
    outer:=snellcfg.ShadowTLSMetrics{Active:a,Pending:b,Accepted:c,Completed:d,Failed:e,Canceled:f,Rejected:g}
    if !outer.Valid(){return 0,snellcfg.RuntimeMetrics{},false};m.AppliedTransport.Outer=&outer
   }
  }
 }
 return u,m,true
}

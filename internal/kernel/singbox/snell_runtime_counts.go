package singbox

import (
 "strconv"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// Keep the optional method structurally compatible across the independently
// released core and node without importing a new symbol from older cores.
type shadowRuntimeSnapshot = struct {
	Active, Pending, Accepted, Completed, Failed, Canceled, Rejected           uint64
	HandshakeUSTotal, OuterTimeout, OuterDisconnect, OuterUnverified           uint64
	InnerTimeout, InnerDisconnect, InnerRejected, TCPSampled, TCPRetransmitted uint64
}

type shadowTLSRuntimeMetricsV2 interface {
	ShadowTLSRuntimeMetricsV2() (shadowRuntimeSnapshot, bool)
}
type shadowTLSRuntimeMetricsV1 interface {
	ShadowTLSRuntimeMetrics() (uint64, uint64, uint64, uint64, uint64, uint64, uint64, bool)
}

func shadowTLSRuntimeSnapshot(in any) (snellcfg.ShadowTLSMetrics, bool) {
	var outer snellcfg.ShadowTLSMetrics
	switch source := in.(type) {
	case shadowTLSRuntimeMetricsV2:
		v, ok := source.ShadowTLSRuntimeMetricsV2()
		if !ok {
			return outer, false
		}
		outer = snellcfg.ShadowTLSMetrics{Active: v.Active, Pending: v.Pending, Accepted: v.Accepted, Completed: v.Completed, Failed: v.Failed, Canceled: v.Canceled, Rejected: v.Rejected,
			Quality: &snellcfg.ShadowTLSQualityMetrics{
				HandshakeUSTotal: v.HandshakeUSTotal, OuterTimeout: v.OuterTimeout, OuterDisconnect: v.OuterDisconnect, OuterUnverified: v.OuterUnverified,
				InnerTimeout: v.InnerTimeout, InnerDisconnect: v.InnerDisconnect, InnerRejected: v.InnerRejected, TCPSampled: v.TCPSampled, TCPRetransmitted: v.TCPRetransmitted,
			}}
	case shadowTLSRuntimeMetricsV1:
		var ok bool
		outer.Active, outer.Pending, outer.Accepted, outer.Completed, outer.Failed, outer.Canceled, outer.Rejected, ok = source.ShadowTLSRuntimeMetrics()
		if !ok {
			return snellcfg.ShadowTLSMetrics{}, false
		}
	default:
		return outer, false
	}
	return outer, outer.Valid()
}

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
    outer,valid:=shadowTLSRuntimeSnapshot(in);if !valid{return 0,snellcfg.RuntimeMetrics{},false};m.AppliedTransport.Outer=&outer
   }
  }
 }
 return u,m,true
}

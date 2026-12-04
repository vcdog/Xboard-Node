package singbox

import snellcfg "github.com/cedar2025/xboard-node/internal/snell"

// Each grant has its own counter slot. Count distinct native user IDs,
// not slots, IPs or authorized users. TCP and UDP tracked sessions both count.
func(t *ConnTracker) snellRuntimeCounts(bindings map[int]snellcfg.AccountingBinding)(int,int,bool){
 t.usersMu.RLock()
 defer t.usersMu.RUnlock()
 users:=map[int64]bool{}
 connections:=0
 for slot,stats:=range t.users {
  stats.mu.RLock()
  count:=stats.connCount
  stats.mu.RUnlock()
  if count==0 {continue}
  b,ok:=bindings[slot]
  if !ok||b.UserID<=0||count<0||count>1000000-connections{return 0,0,false}
  users[b.UserID]=true
  connections+=count
  if len(users)>2000{return 0,0,false}
 }
 return len(users),connections,true
}

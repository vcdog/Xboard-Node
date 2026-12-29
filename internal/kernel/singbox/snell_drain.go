package singbox

import "sync/atomic"

// High bit seals the counter slot forever; remaining bits count in-flight
// payload operations. Closing a transport alone does not establish this
// barrier because an already-started Read/Write can still update counters.
const snellIOSealed uint64=1<<63
type snellIOGate struct{state atomic.Uint64}
func(g *snellIOGate)enter()bool{
 for{
  old:=g.state.Load()
  if old&snellIOSealed!=0||old==snellIOSealed-1{return false}
  if g.state.CompareAndSwap(old,old+1){return true}
 }
}
func(g *snellIOGate)leave(){g.state.Add(^uint64(0))}
func(g *snellIOGate)seal(){g.state.Or(snellIOSealed)}
func(g *snellIOGate)isSealed()bool{return g.state.Load()&snellIOSealed!=0}
func(g *snellIOGate)quiescent()bool{return g.state.Load()==snellIOSealed}

// Seal before removing the ACL; reject late routed operations and wait for
// the previously entered ones. The slot survives SetUserMap removals.
func(t *ConnTracker)sealSnellSlot(slot int)bool{
 t.usersMu.RLock();defer t.usersMu.RUnlock()
 u:=t.users[slot];if u==nil{return false};u.snellIO.seal();return true
}
func(t *ConnTracker)snellSlotQuiescent(slot int)bool{
 t.usersMu.RLock();defer t.usersMu.RUnlock()
 u:=t.users[slot]
 if u==nil||!u.snellIO.quiescent(){return false}
 if q:=u.snellQuota.Load();q!=nil&&!q.ProvenUsage(u.upload.Load()+u.download.Load()){return false}
 for _,id:=range t.uuidMap{if id==slot{return false}}
 return true
}

func(t *ConnTracker)allSnellIOQuiet()bool{
 t.usersMu.RLock();defer t.usersMu.RUnlock()
 if len(t.uuidMap)!=0{return false}
 for _,u:=range t.users{if !u.snellIO.quiescent(){return false}}
 return true
}

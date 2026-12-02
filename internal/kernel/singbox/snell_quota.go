package singbox

import (
 "errors"
 "net"

 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

const snellQuotaChunk=16*1024
var errSnellQuota=errors.New("snell: payload quota exhausted")

// Create/raise budgets BEFORE publishing the corresponding ACL. Slots are
// immutable grant identities; removal never resets an old slot or its budget.
func(t *ConnTracker)installSnellQuotaUsers(users []model.UserSpec)error{
 t.usersMu.Lock();defer t.usersMu.Unlock()
 required:=t.snellQuotaRequired.Load()
 for _,u:=range users{
  if !required{
   if u.SnellQuotaRawLimit!=0{return errors.New("snell: unexpected quota grant")}
   continue
  }
  if u.SnellAccountingSlot<=0||u.SnellAuthName==""||u.SnellQuotaRawLimit<=0{
   return errors.New("snell: missing quota grant")
  }
  us:=t.users[u.SnellAccountingSlot]
  if us==nil{us=&userStats{ips:make(map[string]int)};t.users[u.SnellAccountingSlot]=us}
  if us.snellIO.isSealed(){return errors.New("snell: cannot readmit sealed quota grant")}
  if old:=us.snellQuota.Load();old!=nil{
   if err:=old.RaiseLimit(u.SnellQuotaRawLimit);err!=nil{return err}
  }else{
   if us.upload.Load()!=0||us.download.Load()!=0{return errors.New("snell: unreserved slot has usage")}
   q,err:=snellcfg.NewQuotaBudget(u.SnellQuotaRawLimit);if err!=nil{return err}
   us.snellQuota.Store(q)
  }
 }
 return nil
}

// Meter accepted plaintext payload, not encrypted transport overhead.
// Do not hold a quota permit during an idle blocking Read: otherwise an
// idle upload can starve its own download. Read at most one bounded chunk;
// acquire an exact permit before releasing any data to the router. If a
// concurrent operation used the allowance, discard the chunk and fail.
func(c *snellCountedConn)readWithQuota(b []byte,q *snellcfg.QuotaBudget)(int,error){
 if len(b)==0{return 0,nil}
 maxRead:=min(int64(len(b)),int64(snellQuotaChunk),q.Remaining())
 if maxRead<=0{return 0,errSnellQuota}
 n,err:=c.inner.Conn.Read(b[:int(maxRead)])
 if n<0||int64(n)>maxRead{return 0,errors.New("snell: invalid TCP read count")}
 if n==0{return 0,err}
 if e:=waitSnellPacket(c.inner.ctx,c.inner.limiter,n);e!=nil{return 0,e}
 p,e:=q.Reserve(int64(n),true);if e!=nil{return 0,e}
 if e=c.inner.ctx.Err();e!=nil{_ = p.Finish(0);return 0,e}
 if e=p.Finish(int64(n));e!=nil{return 0,e}
 c.inner.us.upload.Add(int64(n))
 return n,err
}
func(c *snellCountedConn)writeWithQuota(b []byte)(int,error){
 q:=c.inner.us.snellQuota.Load()
 if q==nil{return c.inner.Write(b)}
 p,e:=q.Reserve(int64(min(len(b),snellQuotaChunk)),false);if e!=nil{return 0,e}
 n,err:=c.inner.Write(b[:int(p.Size())])
 if e=p.Finish(int64(n));e!=nil{return n,e}
 return n,err
}

var _ net.Conn=(*snellCountedConn)(nil)

// A poisoned budget is isolated on the next applied snapshot, never
// considered a clean drain. It cannot be refreshed into a fresh budget.
func(t *ConnTracker)snellQuotaPoisoned(slot int)bool{
 t.usersMu.RLock();defer t.usersMu.RUnlock()
 u:=t.users[slot];if u==nil{return false}
 q:=u.snellQuota.Load();return q!=nil&&q.Poisoned()
}

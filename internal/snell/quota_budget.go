package snell

import (
 "errors"
 "sync"
)

// QuotaBudget is a cumulative raw-byte ceiling shared by both directions
// and all concurrent operations for one immutable grant. A permit reserves
// bytes before work; Finish returns only bytes proven unused by that work.
// Both stream and packet payload wrappers share this object.
type QuotaBudget struct{
 mu sync.Mutex
 limit,used,held int64
 baseUsed int64
 poisoned bool
}
type QuotaPermit struct{
 budget *QuotaBudget
 size int64
 finished bool // protected by budget.mu
}
func NewQuotaBudget(rawLimit int64)(*QuotaBudget,error){
 return NewQuotaBudgetAt(rawLimit,0)
}
func NewQuotaBudgetAt(rawLimit,used int64)(*QuotaBudget,error){
 if rawLimit<=0||used<0||used>rawLimit{return nil,errors.New("invalid quota limit or baseline")}
 return &QuotaBudget{limit:rawLimit,used:used,baseUsed:used},nil
}
func(b *QuotaBudget) BaseUsed()int64{return b.baseUsed}
func(b *QuotaBudget) RaiseLimit(rawLimit int64)error{
 b.mu.Lock();defer b.mu.Unlock()
 if rawLimit<b.limit{return errors.New("quota limit regressed")}
// A racing ambiguous write may poison a budget during refresh. Raising
// its ceiling cannot unpoison it, and must not stop unrelated users.
 b.limit=rawLimit
 return nil
}
// exact is required when a unit cannot be split (e.g. one datagram).
func(b *QuotaBudget) Reserve(want int64,exact bool)(*QuotaPermit,error){
 b.mu.Lock();defer b.mu.Unlock()
 if b.poisoned||want<=0{return nil,errors.New("quota budget unavailable")}
 remaining:=b.limit-b.used-b.held
 if remaining<=0||(exact&&want>remaining){return nil,errors.New("quota exhausted")}
 n:=min(want,remaining)
 b.held+=n
 return &QuotaPermit{budget:b,size:n},nil
}
func(p *QuotaPermit) Size()int64{return p.size}
func(p *QuotaPermit) Finish(actual int64)error{
 b:=p.budget;b.mu.Lock();defer b.mu.Unlock()
 if p.finished{return errors.New("quota permit already finished")}
 p.finished=true;b.held-=p.size
 if actual<0||actual>p.size{
  // Invalid accounting must never restore uncertain allowance.
  b.used+=p.size;b.poisoned=true
  return errors.New("invalid quota permit usage")
 }
 b.used+=actual
 return nil
}
func(b *QuotaBudget) Remaining()int64{
 b.mu.Lock();defer b.mu.Unlock()
 if b.poisoned{return 0}
 return b.limit-b.used-b.held
}

// An attempted packet write without an exact byte result cannot safely
// return its permit or establish a final accounting proof.
func(p *QuotaPermit) MarkUncertain(){
 b:=p.budget;b.mu.Lock();defer b.mu.Unlock()
 if !p.finished{p.finished=true;b.held-=p.size;b.used+=p.size}
 b.poisoned=true
}
func(b *QuotaBudget) ProvenUsage(raw int64)bool{
 b.mu.Lock();defer b.mu.Unlock()
 return !b.poisoned&&b.held==0&&raw>=0&&raw==b.used-b.baseUsed
}

func(b *QuotaBudget) Poisoned()bool{b.mu.Lock();defer b.mu.Unlock();return b.poisoned}

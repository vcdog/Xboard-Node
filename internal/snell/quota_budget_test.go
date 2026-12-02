package snell

import (
 "sync"
 "sync/atomic"
 "testing"
)

func TestM53QuotaBudgetConcurrentPermits(t *testing.T){
 b,e:=NewQuotaBudget(10000);if e!=nil{t.Fatal(e)}
 var total atomic.Int64
 var wg sync.WaitGroup
 for i:=0;i<32;i++{
  wg.Add(1)
  go func(){
   defer wg.Done()
   for{
    p,e:=b.Reserve(13,false);if e!=nil{return}
    n:=p.Size()
    if e=p.Finish(n);e!=nil{t.Error(e);return}
    total.Add(n)
   }
  }()
 }
 wg.Wait()
 if total.Load()!=10000||b.Remaining()!=0{t.Fatal("concurrent operations exceeded or lost allowance",total.Load(),b.Remaining())}
 if e=b.RaiseLimit(10020);e!=nil{t.Fatal(e)}
 if _,e=b.Reserve(21,true);e==nil{t.Fatal("oversized exact permit accepted")}
 p,e:=b.Reserve(20,true);if e!=nil{t.Fatal(e)}
 if b.Remaining()!=0{t.Fatal("in-flight permit not counted")}
 if e=p.Finish(7);e!=nil{t.Fatal(e)}
 if b.Remaining()!=13{t.Fatal("known unused allowance not returned")}
 if e=p.Finish(0);e==nil{t.Fatal("double permit completion")}
 if e=b.RaiseLimit(10019);e==nil{t.Fatal("limit regression accepted")}
 p,e=b.Reserve(13,true);if e!=nil{t.Fatal(e)}
 if e=p.Finish(14);e==nil||b.Remaining()!=0{t.Fatal("invalid measurement did not fail closed")}
 if _,e=b.Reserve(1,false);e==nil{t.Fatal("poisoned budget accepted more work")}
}

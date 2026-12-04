package singbox

import (
 "testing"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

func TestSnellRuntimeCountsDistinctUsers(t *testing.T){
 tracker:=NewConnTracker(0)
 tracker.users[1]=&userStats{connCount:2}
 tracker.users[2]=&userStats{connCount:1}
 tracker.users[3]=&userStats{connCount:0}
 tracker.users[4]=&userStats{connCount:1}
 bound:=map[int]snellcfg.AccountingBinding{1:{UserID:7},2:{UserID:7},3:{UserID:9},4:{UserID:8}}
 u,c,ok:=tracker.snellRuntimeCounts(bound)
 if !ok||u!=2||c!=4{t.Fatalf("counts %d %d %v",u,c,ok)}
 delete(bound,4)
 if _,_,ok=tracker.snellRuntimeCounts(bound);ok{t.Fatal("unmapped live connection must not produce misleading observation")}
 tracker.users[4].connCount=0
 u,c,ok=tracker.snellRuntimeCounts(bound)
 if !ok||u!=1||c!=3{t.Fatalf("counts %d %d %v",u,c,ok)}
}

func TestSnellNativeRuntimeCountsIPUsers(t *testing.T){
 tracker:=NewConnTracker(0)
 tracker.users[1]=&userStats{connCount:2,ips:map[string]int{"192.0.2.1":2}}
 tracker.users[2]=&userStats{connCount:1,ips:map[string]int{"192.0.2.2":1}}
 tracker.users[3]=&userStats{connCount:1}
 bound:=map[int]snellcfg.AccountingBinding{1:{UserID:7},2:{UserID:7},3:{UserID:8}}
 u,ip,c,ok:=tracker.snellRuntimeObservation(bound)
 if !ok||u!=2||ip!=1||c!=4{t.Fatalf("unexpected native metrics %d %d %d %v",u,ip,c,ok)}
 s:=&SingBox{}
 if _,_,ok=s.snellNativeRuntime(bound,false);ok{t.Fatal("unapplied runtime must remain unknown")}
 if u,m,ok:=s.snellNativeRuntime(bound,true);!ok||u!=0||m.KernelStatus||m.TotalUsers!=0{t.Fatal("applied empty runtime must explicitly report stopped zero")}
}

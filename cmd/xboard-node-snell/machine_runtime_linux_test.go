//go:build linux && xboard_snell_preview

package main

import (
 "os"
 "strings"
 "testing"
)

func TestMachineRuntimeProcParsing(t *testing.T){
 cpu,e:=parseCPUTicks("cpu 10 20 30 40 50 60 70 80 90 100\ncpu0 1")
 if e!=nil||cpu.total!=360||cpu.idle!=90{t.Fatal(cpu,e)}
 used,total,e:=parseMemInfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")
 if e!=nil||total!=1024000||used!=614400{t.Fatal(used,total,e)}
 if _,_,e=parseMemInfo("MemTotal: 1 kB");e==nil{t.Fatal("missing available memory accepted")}
 f:=make([]string,22);for i:=range f{f[i]="0"}
 f[0]="S";f[11]="10";f[12]="20";f[19]="123";f[21]="4"
 p,e:=parseProcStat("1 (name with ) in it) "+strings.Join(f," "),4096)
 if e!=nil||p.start!=123||p.ticks!=30||p.rss!=16384{t.Fatal(p,e)}
 if _,e=parseProcStat("1 (broken) S",4096);e==nil{t.Fatal("short process stat")}
}
func TestMachineRuntimeActualProc(t *testing.T){
 var sampler machineSampler
 m,e:=sampler.sample(t.TempDir(),[]int{os.Getpid()},0)
 if e!=nil||m.MemoryTotal<=0||m.DiskTotal<=0||m.CPU!=nil||m.ComponentCPU!=nil||m.ComponentRSS==nil{t.Fatal(m,e)}
}

func TestNativeComponentCensusBoundaries(t *testing.T){
 p,e:=parseGroupPIDs("42\n7\n");if e!=nil||len(p)!=2||p[0]!=7||p[1]!=42{t.Fatal(p,e)}
 for _,raw:=range []string{"0","2 2","-1","abc",strings.Repeat("1 ",65)}{if _,e=parseGroupPIDs(raw);e==nil{t.Fatal("invalid census accepted",raw)}}
 if !exactNativeMembership("0::/system.slice/xboard-node.service\n")||exactNativeMembership("0::/system.slice/xboard-node-snell.service\n")||
  exactNativeMembership("0::/system.slice/xboard-node.service/sub\n"){t.Fatal("cross-unit membership")}
 prior:=map[int]procTicks{7:{start:1,ticks:100,rss:1000},42:{start:2,ticks:100,rss:500}}
 next:=map[int]procTicks{7:{start:1,ticks:120,rss:2000},42:{start:2,ticks:130,rss:1000}}
 got,ok:=aggregateNative(prior,next,1000)
 if !ok||got.CPU==nil||*got.CPU!=500||got.RSS!=3000||got.Processes!=2{t.Fatal(got,ok)}
 next[42]=procTicks{start:3,ticks:5,rss:1000}
 got,ok=aggregateNative(prior,next,1000)
 if !ok||got.CPU!=nil||got.RSS!=3000{t.Fatal("PID reuse must reset CPU",got)}
 got,ok=aggregateNative(nil,map[int]procTicks{},1000)
 if !ok||got.CPU!=nil||got.RSS!=0||got.Processes!=0{t.Fatal("empty known census",got)}
}

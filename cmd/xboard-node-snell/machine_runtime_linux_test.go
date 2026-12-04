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

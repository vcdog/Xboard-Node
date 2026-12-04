//go:build linux && xboard_snell_preview

package main

import (
 "context"
 "errors"
 "math"
 "os"
 "path/filepath"
 "strconv"
 "strings"
 "time"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

type cpuTicks struct{total,idle uint64}
type procTicks struct{start,ticks uint64;rss int64}

func parseCPUTicks(raw string)(cpuTicks,error){
 line,_,_:=strings.Cut(raw,"\n");f:=strings.Fields(line)
 if len(f)<9||f[0]!="cpu"{return cpuTicks{},errors.New("invalid CPU counters")}
 var v cpuTicks
 // guest and guest_nice are already included in user/nice.
 for i:=1;i<=8;i++{
  n,e:=strconv.ParseUint(f[i],10,64);if e!=nil||n>math.MaxUint64-v.total{return cpuTicks{},errors.New("invalid CPU counters")}
  v.total+=n;if i==4||i==5{v.idle+=n}
 }
 return v,nil
}
func parseMemInfo(raw string)(used,total int64,err error){
 available:=int64(-1)
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)!=3||f[2]!="kB"{continue}
  if f[0]!="MemTotal:"&&f[0]!="MemAvailable:"{continue}
  n,e:=strconv.ParseInt(f[1],10,64);if e!=nil||n<0||n>math.MaxInt64/1024{return 0,0,errors.New("invalid memory counters")}
  if f[0]=="MemTotal:"{total=n*1024}else{available=n*1024}
 }
 if total<=0||available<0||available>total{return 0,0,errors.New("incomplete memory counters")}
 return total-available,total,nil
}
func parseProcStat(raw string,pageSize int64)(procTicks,error){
 // comm may contain spaces and closing parentheses.
 end:=strings.LastIndex(raw,")");if end<0{return procTicks{},errors.New("invalid process stat")}
 f:=strings.Fields(raw[end+1:]);if len(f)<22||pageSize<=0{return procTicks{},errors.New("incomplete process stat")}
 u,e1:=strconv.ParseUint(f[11],10,64);s,e2:=strconv.ParseUint(f[12],10,64)
 start,e3:=strconv.ParseUint(f[19],10,64);pages,e4:=strconv.ParseInt(f[21],10,64)
 if e1!=nil||e2!=nil||e3!=nil||e4!=nil||u>math.MaxUint64-s||start==0||pages<0||pages>math.MaxInt64/pageSize{return procTicks{},errors.New("invalid process counters")}
 return procTicks{start,u+s,pages*pageSize},nil
}
func percentBP(n,d uint64)*int{
 if d==0||n>d{return nil}
 v:=int(float64(n)*10000/float64(d));return &v
}
type machineSampler struct{
 cpu cpuTicks
 procs map[int]procTicks
 nativeProcs map[int]procTicks
 nativeHostTicks uint64
 next time.Time
 interval time.Duration
}
func(m *machineSampler) sample(dir string,pids []int,children int)(snell.MachineRuntime,error){
 var result snell.MachineRuntime
 cpuRaw,e:=os.ReadFile("/proc/stat");if e!=nil{return result,e}
 cpu,e:=parseCPUTicks(string(cpuRaw));if e!=nil{return result,e}
 mem,e:=os.ReadFile("/proc/meminfo");if e!=nil{return result,e}
 used,total,e:=parseMemInfo(string(mem));if e!=nil{return result,e}
 var fs unix.Statfs_t
 if e=unix.Statfs(dir,&fs);e!=nil||fs.Bsize<=0||fs.Blocks==0||fs.Bfree>fs.Blocks||fs.Blocks>uint64(math.MaxInt64)/uint64(fs.Bsize){
  return result,errors.New("invalid state filesystem counters")
 }
 result.MemoryUsed=used;result.MemoryTotal=total
 result.DiskTotal=int64(fs.Blocks*uint64(fs.Bsize));result.DiskUsed=int64((fs.Blocks-fs.Bfree)*uint64(fs.Bsize))
 result.Children=children
 delta:=uint64(0)
 if m.cpu.total>0&&cpu.total>m.cpu.total&&cpu.idle>=m.cpu.idle{
  delta=cpu.total-m.cpu.total;idle:=cpu.idle-m.cpu.idle
  if idle<=delta{result.CPU=percentBP(delta-idle,delta)}
 }
 next:=map[int]procTicks{};rss:=int64(0);processDelta:=uint64(0)
 all:=true;stable:=len(m.procs)==len(pids)&&delta>0
 for _,pid:=range pids{
  raw,e:=os.ReadFile(filepath.Join("/proc",strconv.Itoa(pid),"stat"));if e!=nil{all=false;continue}
  stat,e:=parseProcStat(string(raw),int64(os.Getpagesize()));if e!=nil||stat.rss>math.MaxInt64-rss{all=false;continue}
  next[pid]=stat;rss+=stat.rss
  prior,ok:=m.procs[pid]
  if !ok||prior.start!=stat.start||stat.ticks<prior.ticks||stat.ticks-prior.ticks>math.MaxUint64-processDelta{stable=false;continue}
  processDelta+=stat.ticks-prior.ticks
 }
 if all{result.ComponentRSS=&rss;if stable{result.ComponentCPU=percentBP(processDelta,delta)}}else{next=nil}
 m.cpu=cpu;m.procs=next
 return result,nil
}
func(m *machineSampler) report(ctx context.Context,c settings,client *snell.ControlClient,children map[int64]*machineChild){
 now:=time.Now();if now.Before(m.next){return}
 if m.interval==0{m.interval=snell.DefaultRuntimeInterval}
 m.next=now.Add(m.interval)
 pids:=[]int{os.Getpid()}
 for _,child:=range children{
  select{case <-child.done:continue;default:}
  pids=append(pids,child.cmd.Process.Pid)
 }
 v,e:=m.sample(c.StateDir,pids,len(pids)-1);if e!=nil{return}
 req,cancel:=context.WithTimeout(ctx,2*time.Second);defer cancel()
 native:=m.nativeComponent(pids)
 if interval,e:=client.ReportMachineComponents(req,c.NativeMachineID,v,native);e==nil{m.interval=interval;m.next=now.Add(interval)}
}

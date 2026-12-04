//go:build linux && xboard_snell_preview

package main

import (
 "errors"
 "io"
 "math"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"

 snell "github.com/cedar2025/xboard-node/internal/snell"
 "golang.org/x/sys/unix"
)

// The upstream installer uses this exact unit. Never accept arbitrary
// cgroup paths from the panel or inspect native configuration/credentials.
const nativeUnitGroup="/system.slice/xboard-node.service"
const nativeUnitPath="/sys/fs/cgroup"+nativeUnitGroup

func readBoundedText(path string,max int64)(string,error){
 f,e:=os.Open(path);if e!=nil{return "",e};defer f.Close()
 b,e:=io.ReadAll(io.LimitReader(f,max+1));if e!=nil||int64(len(b))>max{return "",errors.New("unavailable diagnostic file")}
 return string(b),nil
}
func parseGroupPIDs(raw string)([]int,error){
 f:=strings.Fields(raw);if len(f)>64{return nil,errors.New("native unit process bound exceeded")}
 out:=make([]int,0,len(f));seen:=map[int]bool{}
 for _,v:=range f{
  pid,e:=strconv.Atoi(v);if e!=nil||pid<=0||seen[pid]{return nil,errors.New("invalid native process set")}
  seen[pid]=true;out=append(out,pid)
 }
 sort.Ints(out);return out,nil
}
func exactNativeMembership(raw string)bool{
 for _,l:=range strings.Split(raw,"\n"){if l=="0::"+nativeUnitGroup{return true}}
 return false
}
func aggregateNative(prior,next map[int]procTicks,hostDelta uint64)(*snell.NativeComponentRuntime,bool){
 rss:=int64(0);ticks:=uint64(0);stable:=len(prior)==len(next)&&hostDelta>0&&len(next)>0
 for pid,v:=range next{
  if v.rss<0||v.rss>math.MaxInt64-rss{return nil,false};rss+=v.rss
  p,ok:=prior[pid]
  if !ok||p.start!=v.start||p.ticks>v.ticks||v.ticks-p.ticks>math.MaxUint64-ticks{stable=false;continue}
  ticks+=v.ticks-p.ticks
 }
 out:=&snell.NativeComponentRuntime{RSS:rss,Processes:len(next)}
 if stable{out.CPU=percentBP(ticks,hostDelta)}
 return out,true
}
func(m *machineSampler) nativeComponent(excluded []int)*snell.NativeComponentRuntime{
 unknown:=func()*snell.NativeComponentRuntime{m.nativeProcs=nil;m.nativeHostTicks=0;return nil}
 var fs unix.Statfs_t
 if unix.Statfs(nativeUnitPath,&fs)!=nil||fs.Type!=unix.CGROUP2_SUPER_MAGIC{return unknown()}
 entries,e:=os.ReadDir(nativeUnitPath);if e!=nil{return unknown()}
 // A delegated subtree would be an incomplete census; don't guess.
 for _,entry:=range entries{if entry.IsDir(){return unknown()}}
 readPIDs:=func()([]int,error){
  raw,e:=readBoundedText(filepath.Join(nativeUnitPath,"cgroup.procs"),4096);if e!=nil{return nil,e}
  return parseGroupPIDs(raw)
 }
 pids,e:=readPIDs();if e!=nil{return unknown()}
 deny:=map[int]bool{};for _,pid:=range excluded{deny[pid]=true}
 next:=map[int]procTicks{}
 for _,pid:=range pids{
  if deny[pid]{return unknown()}
  root:=filepath.Join("/proc",strconv.Itoa(pid))
  member,e:=readBoundedText(filepath.Join(root,"cgroup"),4096);if e!=nil||!exactNativeMembership(member){return unknown()}
  raw,e:=readBoundedText(filepath.Join(root,"stat"),8192);if e!=nil{return unknown()}
  v,e:=parseProcStat(raw,int64(os.Getpagesize()));if e!=nil{return unknown()}
  member,e=readBoundedText(filepath.Join(root,"cgroup"),4096);if e!=nil||!exactNativeMembership(member){return unknown()}
  next[pid]=v
 }
 again,e:=readPIDs();if e!=nil||len(again)!=len(pids){return unknown()}
 for i,pid:=range pids{if again[i]!=pid{return unknown()}}
 delta:=uint64(0);if m.nativeHostTicks>0&&m.cpu.total>m.nativeHostTicks{delta=m.cpu.total-m.nativeHostTicks}
 out,ok:=aggregateNative(m.nativeProcs,next,delta);if !ok{return unknown()}
 m.nativeProcs=next;m.nativeHostTicks=m.cpu.total
 return out
}

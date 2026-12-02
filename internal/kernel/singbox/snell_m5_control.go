//go:build xboard_snell_preview

package singbox

import (
 "context"
 "errors"
 "reflect"
 "time"

 "github.com/cedar2025/xboard-node/internal/kernel"
 "github.com/cedar2025/xboard-node/internal/limiter"
 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

// RunM5Local is an explicitly invoked preview runner, not a production
// service or existing machine dispatcher. It binds only loopback and keeps
// the initial node config immutable for this process.
func(s *SingBox) RunM5Local(ctx context.Context,client *snellcfg.ControlClient,interval time.Duration)error{
 if client!=nil&&client.IsBillingPreview(){return errors.New("snell: billing requires durable accounting runner")}
 return s.runM5Local(ctx,client,interval,nil,nil,false)
}

func(s *SingBox) runM5Local(ctx context.Context,client *snellcfg.ControlClient,interval time.Duration,beforeApply func(*snellcfg.Snapshot)error,finish func(),udp bool)error{
 if client==nil||s.IsRunning(){return errors.New("snell: fresh local preview required")}
 limits:=limiter.New()
 speed:=limiter.NewSpeedTracker(limits)
 s.SetSpeedLimitFunc(speed.GetLimiter)
 s.SetDeviceLimitFunc(limits.GetDeviceLimitByUUID)
 var spec *model.NodeSpec
 var previous []model.UserSpec
 revoke:=func()error{
  if !s.IsRunning(){return nil}
  _,_,e:=s.UpdateUsers(nil)
  if e!=nil{s.Stop();return e}
  limits.UpdateUsers(nil);speed.UpdateBuckets()
  previous=nil
  return nil
 }
 apply:=func(snapshot snellcfg.Snapshot)error{
  if !time.Now().Before(snapshot.Deadline){return errors.New("snell: snapshot expired")}
  next:=&model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:snapshot.Port,Version:snapshot.Version,
   SnellPreview:&model.SnellPreviewSpec{NodeID:snapshot.NodeID,DerivationKey:snapshot.DerivationKey,Mode:snapshot.Mode,EnableUDP:udp}}
  if spec!=nil&&!reflect.DeepEqual(spec,next){return errors.New("snell: preview config changed; restart required")}
  if beforeApply!=nil{if e:=beforeApply(&snapshot);e!=nil{return e}}
  if !time.Now().Before(snapshot.Deadline){return errors.New("snell: snapshot expired before apply")}
  users:=make([]model.UserSpec,0,len(snapshot.Users))
  for _,u:=range snapshot.Users{users=append(users,model.UserSpec{ID:int(u.ID),UUID:u.UUID,SpeedLimit:u.SpeedLimit,DeviceLimit:u.DeviceLimit})}
  // Existing connections cache limiters. Conservatively revoke all on
  // a limit change to avoid retaining old limits; normal add/remove is hot.
  old:=map[int]model.UserSpec{}
  for _,u:=range previous{old[u.ID]=u}
  for _,u:=range users{
   if p,ok:=old[u.ID];ok&&(p.SpeedLimit!=u.SpeedLimit||p.DeviceLimit!=u.DeviceLimit){
    if e:=revoke();e!=nil{return e};break
   }
  }
  // Keep old limiter entries until corresponding credentials are revoked.
  union:=append([]model.UserSpec(nil),users...)
  present:=map[int]bool{};for _,u:=range users{present[u.ID]=true}
  for _,u:=range previous{if !present[u.ID]{union=append(union,u)}}
  limits.UpdateUsers(union);speed.UpdateBuckets()
  if !s.IsRunning(){
   if len(users)==0{return nil}
   if e:=s.Start(next,users,kernel.TLSCert{});e!=nil{return e}
   spec=next
  }else{
   if _,_,e:=s.UpdateUsers(users);e!=nil{return e}
  }
  limits.UpdateUsers(users);speed.UpdateBuckets()
  previous=users
  return nil
 }
 if finish==nil{defer s.Stop()}else{defer finish()}
 return client.RunLease(ctx,interval,apply,revoke)
}

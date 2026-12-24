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
 return s.runM5Local(ctx,client,interval,nil,nil,nil,false,nil)
}

func(s *SingBox) runM5Local(ctx context.Context,client *snellcfg.ControlClient,interval time.Duration,beforeApply func(*snellcfg.Snapshot)error,afterApply func(snellcfg.Snapshot)error,finish func(),udp bool,hints <-chan struct{})error{
 return s.runM5Control(ctx,client,interval,beforeApply,afterApply,finish,udp,hints,nil,nil)
}

func(s *SingBox) runM5Control(ctx context.Context,client *snellcfg.ControlClient,interval time.Duration,beforeApply func(*snellcfg.Snapshot)error,afterApply func(snellcfg.Snapshot)error,finish func(),udp bool,hints <-chan struct{},ingress *snellcfg.IngressConfig,shadow *snellcfg.ShadowTLSConfig)error{
 if client==nil||s.IsRunning()||(ingress==nil&&client.IngressIP()!="")||(ingress!=nil&&
  (ingress.Validate()!=nil||ingress.ListenIP!=client.IngressIP()||udp||!client.IsIsolationPreview()||client.IsResetDrainPreview()||client.IsQuotaReservationPreview())){
  return errors.New("snell: fresh restricted runtime required")
 }
 if client.NetworkListenIP()!=""&&(!client.IsIsolationPreview()||!client.IsBillingPreview()||client.IsResetDrainPreview()||client.IsQuotaReservationPreview()||ingress!=nil||shadow!=nil){return errors.New("snell: normal network requires compatible managed accounting")}
 if shadow!=nil&&(shadow.Validate()!=nil||ingress!=nil||udp||!client.IsIsolationPreview()||!client.IsBillingPreview()||
  client.IsResetDrainPreview()||client.IsQuotaReservationPreview()){
  return errors.New("snell: ShadowTLS requires isolated compatible TCP accounting")
 }
 limits:=limiter.New()
 speed:=limiter.NewSpeedTracker(limits)
 s.SetSpeedLimitFunc(speed.GetLimiter)
 s.SetDeviceLimitFunc(limits.GetDeviceLimitByUUID)
 var spec *model.NodeSpec
 var previous []model.UserSpec
 var lastNonce string
 var networkNonce string
 var shadowNonce string
 var shadowGeneration int64
 revoke:=func()error{
  client.ObserveRuntime(snellcfg.RuntimeObservation{})
  if !s.IsRunning(){return nil}
  _,_,e:=s.UpdateUsers(nil)
  if e!=nil{s.Stop();return e}
  limits.UpdateUsers(nil);speed.UpdateBuckets()
  previous=nil
  if networkNonce!=""{
   readyCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
   _=client.NetworkReady(readyCtx,networkNonce,[]int64{});cancel();networkNonce=""
  }
  if shadowNonce!=""{
   readyCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
   _=client.ShadowTLSReady(readyCtx,shadowNonce,shadowGeneration,[]int64{});cancel();shadowNonce=""
  }
  if ingress!=nil&&lastNonce!=""{
   // Revoke data-plane access first. A lost final readiness update
   // merely expires on the panel; it must not block local revocation.
   readyCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
   _=client.IngressReady(readyCtx,lastNonce,[]int64{});cancel()
   lastNonce=""
  }
  return nil
 }
 applied:=func(snapshot snellcfg.Snapshot)error{
  if ingress!=nil{
   ids:=make([]int64,0,len(snapshot.Users))
   if s.IsRunning(){for _,u:=range snapshot.Users{ids=append(ids,u.ID)}}
   lastNonce=snapshot.Nonce
   if e:=client.IngressReady(ctx,snapshot.Nonce,ids);e!=nil{return e}
  }
  if afterApply!=nil{if e:=afterApply(snapshot);e!=nil{return e}}
  if snapshot.NetworkSubscriptionReady{
   ids:=make([]int64,0,len(snapshot.Users));if s.IsRunning(){for _,u:=range snapshot.Users{ids=append(ids,u.ID)}}
   readyCtx,cancel:=context.WithTimeout(ctx,2*time.Second)
   if client.NetworkReadyWithUDP(readyCtx,snapshot.Nonce,ids,snapshot.UDPRelay)==nil{networkNonce=snapshot.Nonce};cancel()
  }
  if snapshot.ShadowTLSSubscriptionReady&&snapshot.ShadowTLS!=nil&&snapshot.TransportGeneration!=nil{
   ids:=make([]int64,0,len(snapshot.Users));if s.IsRunning(){for _,u:=range snapshot.Users{ids=append(ids,u.ID)}}
   // Optional publication readiness must not affect already-applied billing.
   // Missing or failed ACK means the panel never returns the profile.
   readyCtx,cancel:=context.WithTimeout(ctx,2*time.Second)
   if client.ShadowTLSReady(readyCtx,snapshot.Nonce,*snapshot.TransportGeneration,ids)==nil{
    shadowNonce=snapshot.Nonce;shadowGeneration=*snapshot.TransportGeneration
   }
   cancel()
  }
  ip:="127.0.0.1";if ingress!=nil{ip=ingress.ListenIP};if client.NetworkListenIP()!=""{ip=client.NetworkListenIP()}
  transport:="";if shadow!=nil||snapshot.ShadowTLS!=nil{transport="shadowtls-v3"}
  obfs:=snapshot.Obfs;if obfs==""{obfs="none"}
  client.ObserveRuntime(snellcfg.RuntimeObservation{ScopeID:snapshot.ScopeID,NodeID:snapshot.NodeID,Transport:transport,
   Version:snapshot.Version,Mode:snapshot.Mode,Obfs:obfs,ListenIP:ip,Port:snapshot.Port,Users:len(snapshot.Users),
   Listener:s.IsRunning(),AppliedAt:time.Now().Unix(),ExpiresAt:snapshot.Deadline.Unix()})
  return nil
 }
 apply:=func(snapshot snellcfg.Snapshot)error{
  if !time.Now().Before(snapshot.Deadline){return errors.New("snell: snapshot expired")}
  next:=&model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:snapshot.Port,Version:snapshot.Version,
   SnellPreview:&model.SnellPreviewSpec{NodeID:snapshot.NodeID,DerivationKey:snapshot.DerivationKey,Mode:snapshot.Mode,Obfs:snapshot.Obfs,EnableUDP:udp,QuotaReservation:client.IsQuotaReservationPreview()}}
  if ingress!=nil{
   next.ListenIP=ingress.ListenIP
   next.SnellPreview.Ingress=&model.SnellIngressPreviewSpec{ListenIP:ingress.ListenIP,SourceIP:ingress.SourceIP,TargetPort:ingress.TargetPort}
  }
  if client.NetworkListenIP()!=""{next.ListenIP=client.NetworkListenIP();next.SnellPreview.NetworkMode=true}
  if next.SnellPreview.NetworkMode{next.SnellPreview.EnableUDP=snapshot.UDPRelay}
  if snapshot.TransportGeneration!=nil{g:=*snapshot.TransportGeneration;next.SnellPreview.TransportGeneration=&g}
  effectiveShadow:=shadow
  if snapshot.ShadowTLS!=nil{
   if shadow!=nil||ingress!=nil||udp||!client.IsIsolationPreview()||!client.IsBillingPreview()||client.IsResetDrainPreview()||client.IsQuotaReservationPreview(){
    return errors.New("snell: incompatible managed ShadowTLS configuration")
   }
   candidate:=snapshot.ShadowTLS.Config();effectiveShadow=&candidate
  }
  if effectiveShadow!=nil{
   if e:=effectiveShadow.ValidateNode(snapshot.Port,snapshot.DerivationKey);e!=nil{return e}
   next.SnellPreview.ShadowTLS=&model.SnellShadowTLSPreviewSpec{Password:effectiveShadow.Password,HandshakePort:effectiveShadow.HandshakePort,TargetPort:effectiveShadow.TargetPort,Network:effectiveShadow.Network,SNI:effectiveShadow.SNI}
  }
  if spec!=nil {
   // Managed UDP changes are live policy updates on the existing tracker.
   // All other listener changes continue to require a controlled restart.
   comparable:=*next
   policy:=*next.SnellPreview
   comparable.SnellPreview=&policy
   if next.SnellPreview.NetworkMode { policy.EnableUDP=spec.SnellPreview.EnableUDP }
   if !reflect.DeepEqual(spec,&comparable){return errors.New("snell: preview config changed; restart required")}
  }
  if beforeApply!=nil{if e:=beforeApply(&snapshot);e!=nil{return e}}
  if !time.Now().Before(snapshot.Deadline){return errors.New("snell: snapshot expired before apply")}
  users:=make([]model.UserSpec,0,len(snapshot.Users))
  for _,u:=range snapshot.Users{users=append(users,model.UserSpec{ID:int(u.ID),UUID:u.UUID,SpeedLimit:u.SpeedLimit,DeviceLimit:u.DeviceLimit,SnellAuthName:u.AuthName,SnellAccountingSlot:u.AccountingSlot,SnellQuotaRawLimit:u.QuotaRawLimit,SnellQuotaBaseUsed:u.QuotaBaseUsed})}
  // Existing connections cache limiters. Conservatively revoke all on
  // a limit change to avoid retaining old limits; normal add/remove is hot.
  old:=map[int]model.UserSpec{}
  for _,u:=range previous{old[u.ID]=u}
  changed:=map[int]bool{}
  for _,u:=range users{
   if p,ok:=old[u.ID];ok&&(p.SpeedLimit!=u.SpeedLimit||p.DeviceLimit!=u.DeviceLimit){
    if !client.IsIsolationPreview(){if e:=revoke();e!=nil{return e};break}
    // A new slot has a distinct authenticated name and will revoke the
    // previous transport in the core update. Same-slot limit changes
    // remove just that user's existing transports before re-admission.
    if p.SnellAccountingSlot==u.SnellAccountingSlot{changed[u.ID]=true}
   }
  }
  if len(changed)>0&&s.IsRunning(){
   kept:=make([]model.UserSpec,0,len(previous))
   for _,u:=range previous{if !changed[u.ID]{kept=append(kept,u)}}
   if _,_,e:=s.UpdateUsers(kept);e!=nil{return e}
   previous=kept;limits.UpdateUsers(snellLimitUsers(kept));speed.UpdateBuckets()
  }
  // Keep old limiter aliases until corresponding credentials are revoked.
  effective,prior:=snellLimitUsers(users),snellLimitUsers(previous)
  union:=append([]model.UserSpec(nil),effective...)
  present:=map[int]bool{};for _,u:=range effective{present[u.ID]=true}
  for _,u:=range prior{if !present[u.ID]{union=append(union,u)}}
  limits.UpdateUsers(union);speed.UpdateBuckets()
  if s.IsRunning()&&spec!=nil&&next.SnellPreview.NetworkMode&&spec.SnellPreview.EnableUDP!=next.SnellPreview.EnableUDP {
   s.mu.RLock()
   tracker:=s.connTracker
   s.mu.RUnlock()
   if tracker==nil{return errors.New("snell: UDP tracker unavailable")}
   tracker.setSnellUDP(next.SnellPreview.EnableUDP)
   spec=next
  }
  if !s.IsRunning(){
   if len(users)==0{return applied(snapshot)}
   if e:=s.Start(next,users,kernel.TLSCert{});e!=nil{return e}
   spec=next
  }else{
   if _,_,e:=s.UpdateUsers(users);e!=nil{return e}
  }
  limits.UpdateUsers(effective);speed.UpdateBuckets()
  previous=users
  return applied(snapshot)
 }
 if finish==nil{defer s.Stop()}else{defer finish()}
 defer client.ObserveRuntime(snellcfg.RuntimeObservation{})
 // Graceful shutdown invalidates the last accepted publication readiness;
 // lease and server-side scope fences remain authoritative on lost ACK.
 defer func(){if networkNonce!=""{readyCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second);_ = client.NetworkReady(readyCtx,networkNonce,[]int64{});cancel()}}()
 defer func(){if shadowNonce!=""{readyCtx,cancel:=context.WithTimeout(context.Background(),2*time.Second);_ = client.ShadowTLSReady(readyCtx,shadowNonce,shadowGeneration,[]int64{});cancel()}}()
 return client.RunLeaseWithHints(ctx,interval,apply,revoke,hints)
}

func snellLimitUsers(users []model.UserSpec)[]model.UserSpec{
 out:=append([]model.UserSpec(nil),users...)
 for i:=range out{if out[i].SnellAccountingSlot>0{out[i].ID=out[i].SnellAccountingSlot;out[i].UUID=out[i].SnellAuthName}}
 return out
}

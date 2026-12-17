package snell

import (
 "context"
 "errors"
 "time"
)

// ReportRuntime is diagnostic only; it must not extend a lease or acknowledge traffic.
func(c *ControlClient) ReportRuntime(ctx context.Context,users,connections int)error{
 if c.nodeID<=0||users<0||users>2000||connections<users||connections>1000000{
  return errors.New("snell: invalid runtime observation")
 }
 req:=struct{
  NodeID int64 `json:"node_id"`
  OnlineUsers int `json:"online_users"`
  Connections int `json:"connections"`
 }{c.nodeID,users,connections}
 var reply struct{
  NodeID int64 `json:"node_id"`
  ObservedAt int64 `json:"observed_at"`
 }
 if e:=c.post(ctx,"runtime/report",req,&reply);e!=nil{return e}
 if reply.NodeID!=c.nodeID||reply.ObservedAt<=0{return errors.New("snell: invalid runtime acknowledgment")}
 return nil
}

// Native-shaped metrics are observational. ActiveUsers follows the native
// IP-backed tracker definition, while OnlineUsers counts live session UIDs.
// TotalUsers is the applied entitlement set, never a guessed online count.
type RuntimeMetrics struct {
 ActiveUsers int `json:"active_users"`
 ActiveConnections int `json:"active_connections"`
 TotalUsers int `json:"total_users"`
 KernelStatus bool `json:"kernel_status"`
 AppliedTransport *TransportObservation `json:"applied_transport,omitempty"`
}

// Scope/node-authenticated diagnostic, never a lease or billing proof.
type TransportObservation struct {
 Mode string `json:"mode"`
 Generation int64 `json:"generation"`
 Outer *ShadowTLSMetrics `json:"outer,omitempty"`
}
// Listener-local cumulative counts reset on process/listener restart.
type ShadowTLSMetrics struct {
 Active uint64 `json:"active"`
 Pending uint64 `json:"pending"`
 Accepted uint64 `json:"accepted_total"`
 Completed uint64 `json:"handshake_completed_total"`
 Failed uint64 `json:"handshake_failed_total"`
 Canceled uint64 `json:"handshake_canceled_total"`
 Rejected uint64 `json:"admission_rejected_total"`
 Quality *ShadowTLSQualityMetrics `json:"quality,omitempty"`
}
// Optional quality counters from a compatible core. These are listener-local
// diagnostics and never credential, authorization or billing evidence.
type ShadowTLSQualityMetrics struct {
 HandshakeUSTotal uint64 `json:"handshake_us_total"`
 OuterTimeout uint64 `json:"outer_timeout"`
 OuterDisconnect uint64 `json:"outer_disconnect"`
 OuterUnverified uint64 `json:"outer_unverified"`
 InnerTimeout uint64 `json:"inner_timeout"`
 InnerDisconnect uint64 `json:"inner_disconnect"`
 InnerRejected uint64 `json:"inner_rejected"`
 TCPSampled uint64 `json:"tcp_sampled"`
 TCPRetransmitted uint64 `json:"tcp_retransmitted"`
}
func(q ShadowTLSQualityMetrics) Valid(accepted,active,completed,failed uint64)bool{
 const max=uint64(9007199254740991)
 return q.HandshakeUSTotal<=max&&q.OuterTimeout<=max&&q.OuterDisconnect<=max&&q.OuterUnverified<=max&&
  q.InnerTimeout<=max&&q.InnerDisconnect<=max&&q.InnerRejected<=max&&q.TCPSampled<=max&&q.TCPRetransmitted<=max&&
  (completed!=0||q.HandshakeUSTotal==0)&&
  q.OuterTimeout+q.OuterDisconnect<=failed&&q.OuterTimeout+q.OuterDisconnect+q.OuterUnverified==failed&&
  q.InnerTimeout+q.InnerDisconnect<=completed&&q.InnerTimeout+q.InnerDisconnect+q.InnerRejected<=completed&&
  active<=accepted&&q.TCPSampled<=accepted-active&&q.TCPRetransmitted<=q.TCPSampled
}
func(m ShadowTLSMetrics) Valid()bool{
 const max=uint64(9007199254740991)
 return m.Active<=1000000&&m.Pending<=m.Active&&m.Accepted<=max&&m.Completed<=max&&m.Failed<=max&&m.Canceled<=max&&m.Rejected<=max&&
  m.Accepted==m.Completed+m.Failed+m.Canceled+m.Pending&&m.Active-m.Pending<=m.Completed&&
  (m.Quality==nil||m.Quality.Valid(m.Accepted,m.Active,m.Completed,m.Failed))
}
const DefaultRuntimeInterval=60*time.Second

type RuntimeSample struct{
 NodeID int64 `json:"node_id"`
 OnlineUsers int `json:"online_users"`
 Connections int `json:"connections"`
 MetricsVersion int `json:"metrics_version"`
 Metrics RuntimeMetrics `json:"metrics"`
}
func(c *ControlClient) runtimeSample(users int,m RuntimeMetrics)(RuntimeSample,error){
 if c.nodeID<=0||users<0||users>2000||m.ActiveUsers<0||m.ActiveUsers>users||
  m.ActiveConnections<users||m.ActiveConnections>1000000||m.TotalUsers<0||m.TotalUsers>2000||
  !m.KernelStatus&&(users!=0||m.ActiveConnections!=0||m.TotalUsers!=0){
  return RuntimeSample{},errors.New("snell: invalid native runtime metrics")
 }
 if p:=m.AppliedTransport;p!=nil&&(!m.KernelStatus||c.TransportContract()==0||p.Generation<0||(p.Mode!="snell"&&p.Mode!="shadowtls-v3")||p.Mode=="shadowtls-v3"&&p.Generation==0){return RuntimeSample{},errors.New("snell: invalid applied transport")}
 if p:=m.AppliedTransport;p!=nil&&p.Outer!=nil&&(p.Mode!="shadowtls-v3"||!p.Outer.Valid()){return RuntimeSample{},errors.New("snell: invalid outer transport metrics")}
 return RuntimeSample{c.nodeID,users,m.ActiveConnections,2,m},nil
}
// Explicit opt-in for compatible billing runners. The original watch API
// remains read-only for old clients and strict accounting profiles.
func(c *ControlClient) WithRuntimeWatch()*ControlClient{
 if c.watch==watchDisabled||!c.billing||!c.isolate||c.resetDrain||c.quotaReservation{return c}
 if c.runtimeWatch!=nil{return c}
 next:=*c;next.runtimeWatch=make(chan RuntimeSample);return &next
}
func(c *ControlClient) QueueRuntimeMetrics(users int,m RuntimeMetrics){
 if c.runtimeWatch==nil{return}
 v,e:=c.runtimeSample(users,m);if e!=nil{return}
 // No backlog/replay after reconnect; absence of a live writer drops sample.
 select{case c.runtimeWatch<-v:default:}
}

// Negotiate cadence in the v2 acknowledgement; legacy panels ignore the
// extra request fields and return the original two-field acknowledgement.
// A separate endpoint/credential is unnecessary. No effect on leases.
func(c *ControlClient) ReportRuntimeMetrics(ctx context.Context,users int,m RuntimeMetrics)(time.Duration,error){
 req,e:=c.runtimeSample(users,m);if e!=nil{return 0,e}
 var reply struct{
  NodeID int64 `json:"node_id"`
  ObservedAt int64 `json:"observed_at"`
  MetricsVersion int `json:"metrics_version"`
  ReportInterval int `json:"report_interval"`
  CacheTTL int `json:"cache_ttl"`
 }
 if e:=c.post(ctx,"runtime/report",req,&reply);e!=nil{return 0,e}
 if reply.NodeID!=c.nodeID||reply.ObservedAt<=0{return 0,errors.New("snell: invalid runtime acknowledgment")}
 if reply.MetricsVersion==0&&reply.ReportInterval==0&&reply.CacheTTL==0{return DefaultRuntimeInterval,nil}
 if reply.MetricsVersion!=2||reply.ReportInterval<10||reply.ReportInterval>600||
  reply.CacheTTL!=max(300,reply.ReportInterval*3){return 0,errors.New("snell: invalid runtime policy")}
 return time.Duration(reply.ReportInterval)*time.Second,nil
}

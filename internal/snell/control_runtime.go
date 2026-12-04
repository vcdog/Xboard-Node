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
}

const DefaultRuntimeInterval=60*time.Second

// Negotiate cadence in the v2 acknowledgement; legacy panels ignore the
// extra request fields and return the original two-field acknowledgement.
// A separate endpoint/credential is unnecessary. No effect on leases.
func(c *ControlClient) ReportRuntimeMetrics(ctx context.Context,users int,m RuntimeMetrics)(time.Duration,error){
 if c.nodeID<=0||users<0||users>2000||m.ActiveUsers<0||m.ActiveUsers>users||
  m.ActiveConnections<users||m.ActiveConnections>1000000||m.TotalUsers<0||m.TotalUsers>2000||
  !m.KernelStatus&&(users!=0||m.ActiveConnections!=0||m.TotalUsers!=0){
  return 0,errors.New("snell: invalid native runtime metrics")
 }
 req:=struct{
  NodeID int64 `json:"node_id"`
  OnlineUsers int `json:"online_users"`
  Connections int `json:"connections"`
  MetricsVersion int `json:"metrics_version"`
  Metrics RuntimeMetrics `json:"metrics"`
 }{c.nodeID,users,m.ActiveConnections,2,m}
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

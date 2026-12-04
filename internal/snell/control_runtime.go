package snell

import (
 "context"
 "errors"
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

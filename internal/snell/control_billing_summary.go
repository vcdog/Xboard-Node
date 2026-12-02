package snell

import (
 "context"
 "errors"
 "regexp"
 "sort"
 "time"
)
var billingMonthPattern=regexp.MustCompile(`^20[0-9]{2}-(0[1-9]|1[0-2])$`)
var billingTimezonePattern=regexp.MustCompile(`^[A-Za-z0-9_+/-]{1,100}$`)
type NativeMonthlyNode struct{
 NodeID int64 `json:"node_id"`
 Upload int64 `json:"upload"`
 Download int64 `json:"download"`
}
type BillingMonthSummary struct{
 ScopeID int64 `json:"scope_id"`
 Month string `json:"month"`
 PeriodStart int64 `json:"period_start"`
 PeriodEnd int64 `json:"period_end"`
 Timezone string `json:"timezone"`
 Nodes []NativeMonthlyNode `json:"nodes"`
}
// BillingMonth reads existing native server statistics. It is not a
// settlement, grant, user detail or lifetime reconciliation endpoint.
func(c *ControlClient) BillingMonth(ctx context.Context,ids []int64,month string)(BillingMonthSummary,error){
 var r BillingMonthSummary
 bad:=func()(BillingMonthSummary,error){return BillingMonthSummary{},errors.New("snell: invalid scoped monthly statistics")}
 if c.scopeID<=0||len(ids)<1||len(ids)>16||(month!=""&&!billingMonthPattern.MatchString(month)){return bad()}
 wanted:=append([]int64(nil),ids...);sort.Slice(wanted,func(i,j int)bool{return wanted[i]<wanted[j]})
 for i,id:=range wanted{if id<=0||i>0&&id==wanted[i-1]||c.nodeID>0&&id!=c.nodeID{return bad()}}
 q:=struct{NodeIDs []int64 `json:"node_ids"`;Month string `json:"month,omitempty"`}{wanted,month}
 if e:=c.post(ctx,"billing/summary",q,&r);e!=nil{return BillingMonthSummary{},e}
 if r.ScopeID!=c.scopeID||!billingMonthPattern.MatchString(r.Month)||month!=""&&r.Month!=month||
  !billingTimezonePattern.MatchString(r.Timezone)||r.PeriodStart<=0||r.PeriodEnd<=r.PeriodStart||
  r.PeriodEnd-r.PeriodStart<27*86400||r.PeriodEnd-r.PeriodStart>32*86400||len(r.Nodes)!=len(wanted){return bad()}
 // If the host has the panel zoneinfo, verify exact native month bounds.
 // Otherwise preserve the explicit server timestamps and zone label.
 if loc,e:=time.LoadLocation(r.Timezone);e==nil{
  start,e:=time.ParseInLocation("2006-01",r.Month,loc)
  if e!=nil||start.Unix()!=r.PeriodStart||start.AddDate(0,1,0).Unix()!=r.PeriodEnd{return bad()}
 }
 for i,n:=range r.Nodes{if n.NodeID!=wanted[i]||n.Upload<0||n.Download<0{return bad()}}
 return r,nil
}

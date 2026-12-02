//go:build linux

package snell

import (
 "encoding/json"
 "errors"
 "math"
 "strings"
)

// AccountingSummary contains only bounded aggregate counters. Current
// generation totals are not lifetime totals or panel-weighted debits.
type PendingSummary struct{
 ReportID string `json:"report_id"`
 Rows int `json:"rows"`
 Upload uint64 `json:"upload_bytes"`
 Download uint64 `json:"download_bytes"`
}
type AccountingSummary struct{
 CheckpointUpload uint64 `json:"generation_checkpoint_upload_bytes"`
 CheckpointDownload uint64 `json:"generation_checkpoint_download_bytes"`
 PendingReports int `json:"pending_reports"`
 PendingDetails []PendingSummary `json:"pending_details"`
 PendingUpload uint64 `json:"pending_upload_bytes"`
 PendingDownload uint64 `json:"pending_download_bytes"`
 BlockedGrants int `json:"blocked_grants"`
 DrainProofs int `json:"drain_proofs"`
 QuotaAdmissions int `json:"quota_admissions"`
 QuotaClean bool `json:"quota_clean"`
 QuotaInstancePresent bool `json:"quota_instance_present"`
}

func addInspect(sum *uint64,n int64)bool{
 if n<0||uint64(n)>math.MaxUint64-*sum{return false}
 *sum+=uint64(n);return true
}
// SummarizeAccounting parses one atomic checkpoint without opening an
// accounting reporter, taking its writer lock or retrying a report.
func SummarizeAccounting(raw []byte,origin string,scope,node int64)(AccountingSummary,error){
 var result AccountingSummary
 bad:=func()(AccountingSummary,error){return AccountingSummary{},errors.New("invalid or mismatched accounting checkpoint")}
 var s accountingState
 if len(raw)>maxAccountingState||json.Unmarshal(raw,&s)!=nil||s.Origin!=strings.TrimSuffix(origin,"/")||
  s.ScopeID!=scope||s.NodeID!=node||!s.Billing||!reportIDPattern.MatchString(s.Generation)||
  s.Totals==nil||len(s.Pending)>maxAccountingPending||len(s.Blocked)>maxBlockedGrants||
  len(s.DrainProofs)>maxBlockedGrants||len(s.QuotaAdmissions)>maxBlockedGrants{return bad()}
 for id,v:=range s.Totals{
  if id<=0||!addInspect(&result.CheckpointUpload,v[0])||!addInspect(&result.CheckpointDownload,v[1]){return bad()}
 }
 for grant,uid:=range s.Blocked{if uid<=0||!controlTokenPattern.MatchString(grant){return bad()}}
 for grant,uid:=range s.DrainProofs{if uid<=0||s.Blocked[grant]!=uid{return bad()}}
 seen:=map[string]bool{}
 for _,r:=range s.Pending{
  if _,e:=reportDigest(r);e!=nil||r.NodeID!=node||r.Grants==nil||seen[r.ReportID]{return bad()}
  seen[r.ReportID]=true
  p:=PendingSummary{ReportID:r.ReportID,Rows:len(r.Rows)}
  for _,row:=range r.Rows{if !addInspect(&result.PendingUpload,row.Upload)||!addInspect(&result.PendingDownload,row.Download)||
    !addInspect(&p.Upload,row.Upload)||!addInspect(&p.Download,row.Download){return bad()}}
  result.PendingDetails=append(result.PendingDetails,p)
 }
 if result.PendingDetails==nil{result.PendingDetails=[]PendingSummary{}}
 result.PendingReports=len(s.Pending);result.BlockedGrants=len(s.Blocked);result.DrainProofs=len(s.DrainProofs)
 result.QuotaAdmissions=len(s.QuotaAdmissions);result.QuotaClean=s.QuotaClean;result.QuotaInstancePresent=s.QuotaInstance!=""
 return result,nil
}

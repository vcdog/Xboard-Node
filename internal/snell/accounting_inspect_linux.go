//go:build linux

package snell

import (
 "errors"
 "math"
 "strings"
 "time"
)

// AccountingSummary contains only bounded aggregate counters. Current
// generation totals are not lifetime totals or panel-weighted debits.
type PendingSummary struct{
 ReportID string `json:"report_id"`
 Digest string `json:"digest"`
 Rows int `json:"rows"`
 Upload uint64 `json:"upload_bytes"`
 Download uint64 `json:"download_bytes"`
}
type AccountingSummary struct{
 Phase string `json:"phase,omitempty"`
 RecoveryMachine int64 `json:"recovery_machine,omitempty"`
 Generation string `json:"generation,omitempty"`
 CheckpointDigest string `json:"checkpoint_digest,omitempty"`
 CheckpointUpload uint64 `json:"generation_checkpoint_upload_bytes"`
 CheckpointDownload uint64 `json:"generation_checkpoint_download_bytes"`
 PendingReports int `json:"pending_reports"`
 PendingDetails []PendingSummary `json:"pending_details"`
 PendingUpload uint64 `json:"pending_upload_bytes"`
 PendingDownload uint64 `json:"pending_download_bytes"`
 // Recovery identity is returned to the local Machine supervisor only.
 ReviewedFaultTask string `json:"-"`
 ReviewedFaultDigest string `json:"-"`
 RetiredGrants int `json:"retired_grants,omitempty"`
 BlockedGrants int `json:"blocked_grants"`
 DrainProofs int `json:"drain_proofs"`
 QuotaAdmissions int `json:"quota_admissions"`
 QuotaClean bool `json:"quota_clean"`
 QuotaInstancePresent bool `json:"quota_instance_present"`
 BootID string `json:"boot_id,omitempty"`
 LastCaptureBootNanos int64 `json:"last_capture_boot_nanos,omitempty"`
 LastCaptureAt int64 `json:"last_capture_at_unix_nano,omitempty"`
 CaptureSequence uint64 `json:"capture_sequence,omitempty"`
 CaptureClockRegressed bool `json:"capture_clock_regressed,omitempty"`
 CheckpointWatermarkKnown bool `json:"checkpoint_watermark_known"`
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
 if len(raw)>maxAccountingState||decodeCheckpoint(raw,&s)!=nil||s.Origin!=strings.TrimSuffix(origin,"/")||
  s.ScopeID!=scope||s.NodeID!=node||!s.Billing||!reportIDPattern.MatchString(s.Generation)||
  s.Totals==nil||len(s.Pending)>maxAccountingPending||len(s.Blocked)>maxBlockedGrants||
  len(s.DrainProofs)>maxBlockedGrants||len(s.QuotaAdmissions)>maxBlockedGrants||!validCaptureWatermark(s.BootID,s.LastCaptureBootNanos,s.LastCaptureAt,s.CaptureSequence,s.CaptureClockRegressed){return bad()}
 result.Phase="legacy";result.Generation=s.Generation
 result.RetiredGrants=len(s.Retired)
 if x:=s.Retirement;x!=nil&&x.Generation==s.Generation&&(s.Life.Phase=="clean"||s.Life.Phase=="prepared"){result.ReviewedFaultTask=x.FaultTask;result.ReviewedFaultDigest=x.PreviousDigest}
 if s.Life!=nil{result.Phase=s.Life.Phase;result.RecoveryMachine=s.Life.Machine;result.CheckpointDigest=s.Life.Digest}
 for id,v:=range s.Totals{
  if id<=0||!addInspect(&result.CheckpointUpload,v[0])||!addInspect(&result.CheckpointDownload,v[1]){return bad()}
 }
 for grant,uid:=range s.Blocked{if uid<=0||!controlTokenPattern.MatchString(grant){return bad()}}
 for grant,uid:=range s.DrainProofs{if uid<=0||s.Blocked[grant]!=uid{return bad()}}
 seen:=map[string]bool{}
 for _,r:=range s.Pending{
  digest,e:=reportDigest(r);if e!=nil||r.NodeID!=node||r.Grants==nil||seen[r.ReportID]{return bad()}
  seen[r.ReportID]=true
  p:=PendingSummary{ReportID:r.ReportID,Digest:digest,Rows:len(r.Rows)}
  for _,row:=range r.Rows{if !addInspect(&result.PendingUpload,row.Upload)||!addInspect(&result.PendingDownload,row.Download)||
    !addInspect(&p.Upload,row.Upload)||!addInspect(&p.Download,row.Download){return bad()}}
  result.PendingDetails=append(result.PendingDetails,p)
 }
 if result.PendingDetails==nil{result.PendingDetails=[]PendingSummary{}}
 result.PendingReports=len(s.Pending);result.BlockedGrants=len(s.Blocked);result.DrainProofs=len(s.DrainProofs)
 result.QuotaAdmissions=len(s.QuotaAdmissions);result.QuotaClean=s.QuotaClean;result.QuotaInstancePresent=s.QuotaInstance!=""
 result.BootID=s.BootID;result.LastCaptureBootNanos=s.LastCaptureBootNanos;result.LastCaptureAt=s.LastCaptureAt
 result.CaptureSequence=s.CaptureSequence;result.CaptureClockRegressed=s.CaptureClockRegressed;result.CheckpointWatermarkKnown=s.BootID!=""
 return result,nil
}


func AccountingCheckpointAge(s AccountingSummary)(time.Duration,bool,error){
 if !s.CheckpointWatermarkKnown{return 0,false,nil}
 bootID,err:=currentLinuxBootID();if err!=nil{return 0,false,err}
 if bootID!=s.BootID{return 0,false,nil}
 now,err:=currentLinuxBootNanos();if err!=nil{return 0,false,err}
 if now<s.LastCaptureBootNanos{return 0,false,errors.New("snell: current boot clock precedes persisted capture watermark")}
 return time.Duration(now-s.LastCaptureBootNanos),true,nil
}

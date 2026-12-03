//go:build linux

package snell

import (
 "encoding/json"
 "strings"
 "testing"
)
func TestAccountingSummaryDoesNotExposeGrant(t *testing.T){
 key:=strings.Repeat("a",64)
 s:=accountingState{Origin:"https://panel.example.invalid",ScopeID:1,NodeID:11,Billing:true,Generation:strings.Repeat("b",32),
  Totals:map[int64][2]int64{1:{100,200}},Pending:[]TrafficReport{{NodeID:11,ReportID:strings.Repeat("c",32),
   Rows:[]TrafficRow{{UserID:1,Upload:10,Download:20}},Grants:map[int64]string{1:key}}},Blocked:map[string]int64{key:1}}
 b,_:=json.Marshal(s)
 got,e:=SummarizeAccounting(b,s.Origin,1,11)
 wantDigest,_:=reportDigest(s.Pending[0])
 if e!=nil||got.PendingUpload!=10||got.PendingDownload!=20||got.CheckpointUpload!=100||got.PendingReports!=1||len(got.PendingDetails)!=1||got.PendingDetails[0].Rows!=1||got.PendingDetails[0].Upload!=10||got.PendingDetails[0].Digest!=wantDigest||got.BlockedGrants!=1{t.Fatal(got,e)}
 output,_:=json.Marshal(got);if strings.Contains(string(output),key){t.Fatal("grant leaked")}
 if _,e=SummarizeAccounting(b,s.Origin,1,12);e==nil{t.Fatal("wrong binding")}
 s.Pending=append(s.Pending,s.Pending[0]);b,_=json.Marshal(s)
 if _,e=SummarizeAccounting(b,s.Origin,1,11);e==nil{t.Fatal("duplicate pending accepted")}
}

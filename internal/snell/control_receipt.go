package snell

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "sort"
)

type TrafficRow struct {
 UserID int64 `json:"user_id"`
 Upload int64 `json:"upload"`
 Download int64 `json:"download"`
}
type TrafficReport struct{
 NodeID int64 `json:"node_id"`
 ReportID string `json:"report_id"`
 Rows []TrafficRow `json:"rows"`
 Grants map[int64]string `json:"grants,omitempty"`
}
type Receipt struct{
 NodeID int64 `json:"node_id"`
 ReportID string `json:"report_id"`
 Digest string `json:"digest"`
 Status string `json:"status"`
 Charged bool `json:"charged"`
 IsolatedUsers []int64 `json:"isolated_users,omitempty"`
}
func reportDigest(r TrafficReport)(string,error){
 if r.NodeID<=0||!reportIDPattern.MatchString(r.ReportID)||len(r.Rows)<1||len(r.Rows)>2000{return "",errors.New("snell: invalid report")}
 rows:=append([]TrafficRow(nil),r.Rows...)
 sort.Slice(rows,func(i,j int)bool{return rows[i].UserID<rows[j].UserID})
 var last int64
 for _,row:=range rows{
  if row.UserID<=last||row.Upload<0||row.Download<0||row.Upload>1<<40||row.Download>1<<40||(row.Upload==0&&row.Download==0){return "",errors.New("snell: invalid report row")}
  last=row.UserID
 }
 var data []byte
 var e error
 if r.Grants==nil {data,e=json.Marshal(rows)}else{
  type billingRow struct{TrafficRow;GrantID string `json:"grant_id"`}
  if len(r.Grants)!=len(rows){return "",errors.New("snell: grant count mismatch")}
  billed:=make([]billingRow,0,len(rows))
  for _,row:=range rows{g:=r.Grants[row.UserID];if !controlTokenPattern.MatchString(g){return "",errors.New("snell: invalid report grant")};billed=append(billed,billingRow{row,g})}
  data,e=json.Marshal(billed)
 }
 if e!=nil{return "",e}
 h:=sha256.Sum256(data);return hex.EncodeToString(h[:]),nil
}
func NewTrafficReport(nodeID int64,rows []TrafficRow)(TrafficReport,error){
 id,e:=randomID();if e!=nil{return TrafficReport{},e}
 r:=TrafficReport{NodeID:nodeID,ReportID:id,Rows:append([]TrafficRow(nil),rows...)}
 if _,e=reportDigest(r);e!=nil{return TrafficReport{},e}
 return r,nil
}
// ReceiptDigest is the cross-language canonical report digest.
func ReceiptDigest(r TrafficReport)(string,error){return reportDigest(r)}
func verifyReceipt(r TrafficReport,a Receipt)error{return verifyReceiptMode(r,a,false)}
func verifyReceiptMode(r TrafficReport,a Receipt,isolate bool)error{
 digest,e:=reportDigest(r);if e!=nil{return e}
 if a.NodeID!=r.NodeID||a.ReportID!=r.ReportID||a.Digest!=digest{return errors.New("snell: mismatched receipt identity")}
 if a.Status=="isolated"{
  if !isolate||r.Grants==nil||a.Charged||len(a.IsolatedUsers)==0||len(a.IsolatedUsers)>len(r.Rows){return errors.New("snell: invalid isolated receipt")}
  var last int64
  for _,id:=range a.IsolatedUsers{
   if id<=last||!controlTokenPattern.MatchString(r.Grants[id]){return errors.New("snell: invalid isolated user identity")}
   last=id
  }
  return nil
 }
 if len(a.IsolatedUsers)!=0||a.Charged!=(r.Grants!=nil)||(a.Status!="recorded"&&a.Status!="duplicate"){return errors.New("snell: mismatched receipt outcome")}
 return nil
}
func(c *ControlClient) Report(ctx context.Context,r TrafficReport)(Receipt,error){
 if r.NodeID!=c.nodeID||c.billing!=(r.Grants!=nil){return Receipt{},errors.New("snell: report outside node scope or accounting mode")}
 if _,e:=reportDigest(r);e!=nil{return Receipt{},e}
 var a Receipt
 path:="report";if c.billing{path="settle"}
 var body any=r
 if c.isolate{body=struct{TrafficReport;Isolate bool `json:"isolate"`}{r,true}}
 if e:=c.post(ctx,path,body,&a);e!=nil{return Receipt{},e}
 if e:=verifyReceiptMode(r,a,c.isolate);e!=nil{return Receipt{},e}
 return a,nil
}

// Single-writer, single pending report for a trusted local state directory.
// Caller owns locking and must never share this directory between nodes.
// Does not yet atomically checkpoint Tracker counters or recover pre-stage
// traffic on a crash. Retrying a persisted report retains its exact ID/body.
type Outbox struct{ dir string }
func OpenOutbox(dir string)(*Outbox,error){
 if !filepath.IsAbs(dir){return nil,errors.New("snell: absolute state directory required")}
 if e:=os.MkdirAll(dir,0700);e!=nil{return nil,e}
 info,e:=os.Lstat(dir)
 if e!=nil||!info.IsDir()||info.Mode().Perm()&0077!=0{return nil,errors.New("snell: private state directory required")}
 return &Outbox{dir},nil
}
func(o *Outbox) path()string{return filepath.Join(o.dir,"pending.json")}
func(o *Outbox) syncDir()error{d,e:=os.Open(o.dir);if e!=nil{return e};defer d.Close();return d.Sync()}
func(o *Outbox) Stage(r TrafficReport)error{
 if _,e:=reportDigest(r);e!=nil{return e}
 if _,e:=os.Lstat(o.path());!os.IsNotExist(e){return errors.New("snell: pending report exists or inaccessible")}
 b,e:=json.Marshal(r);if e!=nil{return e}
 f,e:=os.CreateTemp(o.dir,".pending-");if e!=nil{return e}
 defer os.Remove(f.Name())
 if _,e=f.Write(b);e!=nil{f.Close();return e}
 if e=f.Sync();e!=nil{f.Close();return e}
 if e=f.Close();e!=nil{return e}
 // Link publishes atomically without overwriting an unacknowledged file.
 if e=os.Link(f.Name(),o.path());e!=nil{return e}
 return o.syncDir()
}
func(o *Outbox) Load()(TrafficReport,error){
 info,e:=os.Lstat(o.path());if e!=nil{return TrafficReport{},e}
 if !info.Mode().IsRegular()||info.Mode().Perm()&0077!=0||info.Size()>524288{return TrafficReport{},errors.New("snell: unsafe pending report")}
 b,e:=os.ReadFile(o.path());if e!=nil{return TrafficReport{},e}
 var r TrafficReport
 if e=json.Unmarshal(b,&r);e!=nil{return TrafficReport{},errors.New("snell: invalid pending report")}
 if _,e=reportDigest(r);e!=nil{return TrafficReport{},e}
 return r,nil
}
func(o *Outbox) Acknowledge(a Receipt)error{
 r,e:=o.Load();if e!=nil{return e}
 if e=verifyReceipt(r,a);e!=nil{return e}
 if e=os.Remove(o.path());e!=nil{return e}
 return o.syncDir()
}

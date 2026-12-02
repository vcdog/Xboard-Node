package snell

import (
 "context"
 "encoding/json"
 "net/http"
 "strings"
 "sync/atomic"
 "testing"
)

func TestM53NativeDeviceSyncContract(t *testing.T){
 var mode,calls atomic.Int32
 c,_:=testControl(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  calls.Add(1)
  var req struct{NodeID int64 `json:"node_id"`;Rows []DeviceRow `json:"rows"`}
  if r.URL.Path!="/api/v2/server/snell/native/devices"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64)||json.NewDecoder(r.Body).Decode(&req)!=nil||req.NodeID!=11||len(req.Rows)!=1||req.Rows[0].UserID!=701||len(req.Rows[0].IPs)!=1||req.Rows[0].IPs[0]!="192.0.2.1"{t.Error("invalid scoped device request");w.WriteHeader(400);return}
  scope,uid:=int64(1),int64(701)
  if mode.Load()==1{scope=2}
  if mode.Load()==2{uid=702}
  ips:=[]string{"192.0.2.1","2001:db8::1"}
  if mode.Load()==3{ips=[]string{"not-an-ip"}}
  _=json.NewEncoder(w).Encode(map[string]any{"scope_id":scope,"node_id":11,"devices":[]deviceView{{UserID:uid,IPs:ips}}})
 }))
 c=c.NativeCompatibleDevicesPreview()
 rows:=[]DeviceRow{{UserID:701,GrantID:strings.Repeat("b",64),IPs:[]string{"192.0.2.1","::ffff:192.0.2.1"}}}
 result,e:=c.SyncDevices(context.Background(),rows)
 if e!=nil||len(result[701])!=2{t.Fatal("scoped device sync",e)}
 for i:=int32(1);i<=3;i++{mode.Store(i);if _,e=c.SyncDevices(context.Background(),rows);e==nil{t.Fatal("malformed device response accepted",i)}}
 before:=calls.Load()
 if _,e=c.QuotaReservationPreview().SyncDevices(context.Background(),rows);e==nil{t.Fatal("strict quota client accepted device preview")}
 if _,e=c.SyncDevices(context.Background(),append(rows,rows[0]));e==nil{t.Fatal("duplicate user accepted")}
 if calls.Load()!=before{t.Fatal("invalid local request sent")}
}

//go:build xboard_snell_preview && linux

package singbox

import(
 "reflect"
 "strings"
 "testing"

 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
)

func TestSnellPreviewDeviceProjectionRealUIDAndEpochMerge(t *testing.T){
 a,b:=strings.Repeat("a",64),strings.Repeat("b",64)
 users:=[]model.UserSpec{{ID:701,SnellAccountingSlot:3},{ID:702,SnellAccountingSlot:2}}
 bindings:=map[int]snellcfg.AccountingBinding{1:{UserID:701,GrantID:a},3:{UserID:701,GrantID:b},2:{UserID:702,GrantID:a},4:{UserID:703,GrantID:b}}
 alive:=map[int]map[string]bool{1:{"192.0.2.1":true},3:{"192.0.2.1":true,"2001:db8::1":true},4:{"192.0.2.4":true}}
 rows,e:=snellDeviceRows(users,bindings,alive)
 want:=[]snellcfg.DeviceRow{{UserID:701,GrantID:b,IPs:[]string{"192.0.2.1","2001:db8::1"}},{UserID:702,GrantID:a,IPs:[]string{}}}
 if e!=nil||!reflect.DeepEqual(rows,want){t.Fatal("incorrect actual UID projection",rows,e)}
 slots:=snellDeviceSlots(users,map[int64][]string{701:{"192.0.2.10"},702:{"192.0.2.20"}})
 if !reflect.DeepEqual(slots,map[int][]string{3:{"192.0.2.10"},2:{"192.0.2.20"}}){t.Fatal("wrong global device slot mapping")}
 if _,e=snellDeviceRows(users,map[int]snellcfg.AccountingBinding{},alive);e==nil{t.Fatal("unknown binding accepted")}
}

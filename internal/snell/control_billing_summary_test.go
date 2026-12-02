package snell

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)
func TestScopedNativeMonthlyStatistics(t *testing.T){
 start:=time.Date(2026,12,1,0,0,0,0,time.UTC)
 for _,bad:=range []string{"","scope","node","month","period","negative"}{
  t.Run("response-"+bad,func(t *testing.T){
   srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    if r.URL.Path!="/api/v2/server/snell/native/billing/summary"||r.Header.Get("Authorization")!="Bearer "+strings.Repeat("a",64){w.WriteHeader(403);return}
    var q struct{NodeIDs []int64 `json:"node_ids"`;Month string `json:"month"`}
    if json.NewDecoder(r.Body).Decode(&q)!=nil||len(q.NodeIDs)!=1||q.NodeIDs[0]!=11||q.Month!="2026-12"{w.WriteHeader(400);return}
    v:=BillingMonthSummary{ScopeID:1,Month:"2026-12",PeriodStart:start.Unix(),PeriodEnd:start.AddDate(0,1,0).Unix(),Timezone:"UTC",
     Nodes:[]NativeMonthlyNode{{NodeID:11,Upload:12,Download:34}}}
    switch bad{case "scope":v.ScopeID=2;case "node":v.Nodes[0].NodeID=12;case "month":v.Month="2026-11";case "period":v.PeriodEnd++;case "negative":v.Nodes[0].Upload=-1}
    _=json.NewEncoder(w).Encode(v)
   }));defer srv.Close()
   roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
   c,e:=NewControlClientWithRoots(srv.URL,strings.Repeat("a",64),1,11,roots);if e!=nil{t.Fatal(e)}
   v,e:=c.BillingMonth(context.Background(),[]int64{11},"2026-12")
   if (e==nil)!=(bad==""){t.Fatal("wrong validation",e)}
   if bad==""&&v.Nodes[0].Upload!=12{t.Fatal("missing native stats")}
   for _,ids:=range [][]int64{{},{12},{11,11}}{if _,e=c.BillingMonth(context.Background(),ids,"2026-12");e==nil{t.Fatal("invalid selector")}}
  })
 }
}

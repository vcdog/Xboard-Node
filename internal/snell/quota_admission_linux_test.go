//go:build linux

package snell

import (
 "context"
 "os"
 "strings"
 "testing"
)

func TestM53QuotaAdmissionCannotRecreateAfterRestart(t *testing.T){
 c,e:=NewControlClient("https://example.invalid",strings.Repeat("a",64),1,11);if e!=nil{t.Fatal(e)}
 c=c.QuotaReservationPreview()
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 a,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer a.Close()
 ctx:=context.Background();if e=a.Begin(ctx);e!=nil{t.Fatal(e)}
 bound,e:=a.QuotaControlForRun();if e!=nil||bound.quotaInstance!=a.state.Generation{t.Fatal("missing durable instance binding",e)}
 g:=strings.Repeat("b",64)
 if e=a.PrepareQuotaAdmission(1,g,100);e!=nil{t.Fatal(e)}
 if e=a.PrepareQuotaAdmission(1,g,120);e!=nil{t.Fatal(e)}
 if e=a.PrepareQuotaAdmission(1,g,120);e!=nil{t.Fatal(e)}
 if e=a.PrepareQuotaAdmission(1,g,119);e==nil{t.Fatal("quota rollback accepted")}
 if e=a.PrepareQuotaAdmission(2,g,121);e==nil{t.Fatal("foreign user accepted")}
 if e=a.Close();e!=nil{t.Fatal(e)}
 b,e:=OpenAccountingReporter(c,dir);if e!=nil{t.Fatal(e)}
 defer b.Close()
 if e=b.Begin(ctx);e!=nil{t.Fatal(e)}
 next,e:=b.QuotaControlForRun();if e!=nil||next.quotaInstance==bound.quotaInstance{t.Fatal("restart reused instance",e)}
 if b.state.QuotaAdmissions[g].RawLimit!=120{t.Fatal("durable ceiling lost")}
 if e=b.PrepareQuotaAdmission(1,g,120);e==nil{t.Fatal("previous generation allowance silently reused")}
 if e=b.PrepareQuotaAdmission(1,strings.Repeat("c",64),120);e==nil{t.Fatal("unreviewed reopened directory accepted new quota")}
 if e=b.Close();e!=nil{t.Fatal(e)}
 legacy:=*c;legacy.quotaReservation=false
 if a,e:=OpenAccountingReporter(&legacy,dir);e==nil{a.Close();t.Fatal("quota state silently downgraded")}
 if _,e=c.Fetch(ctx);e==nil{t.Fatal("unbound quota client fetched snapshot")}
}

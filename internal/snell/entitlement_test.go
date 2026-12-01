package snell

import (
	"math"
	"testing"
	"time"
)

func TestM4EntitlementSnapshot(t *testing.T){
	now:=time.Unix(1800000000,0)
	a:=Entitlement{User:User{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"},ExpiresAt:now.Add(time.Hour),QuotaBytes:100,UploadBytes:20,DownloadBytes:30,SpeedLimit:300,DeviceLimit:3}
	b:=a;b.User=User{ID:2,UUID:"bbbbbbbb-5555-6666-7777-888888888888"}
	for name,mutate:=range map[string]func(*Entitlement){
		"expired":func(r *Entitlement){r.ExpiresAt=now.Add(-time.Second)},
		"banned":func(r *Entitlement){r.Banned=true},
		"quota":func(r *Entitlement){r.UploadBytes=70;r.DownloadBytes=30},
		"overflow":func(r *Entitlement){r.QuotaBytes=math.MaxInt64;r.UploadBytes=math.MaxInt64-1;r.DownloadBytes=math.MaxInt64},
		"zero quota":func(r *Entitlement){r.QuotaBytes=0},
	}{
		t.Run(name,func(t *testing.T){
			bad:=b;mutate(&bad)
			got,err:=EligibleEntitlements(now,[]Entitlement{a,bad})
			if err!=nil||len(got)!=1||got[0]!=a{t.Fatalf("incorrect entitlement %v %v",got,err)}
		})
	}
	if _,err:=EligibleEntitlements(now,[]Entitlement{a,a});err==nil{t.Fatal("duplicate accepted")}
	negative:=b;negative.DownloadBytes=-1
	if _,err:=EligibleEntitlements(now,[]Entitlement{a,negative});err==nil{t.Fatal("negative accepted")}
}

func TestM4NativeExpirySemantics(t *testing.T){
	now:=time.Unix(1800000000,500000000)
	a:=Entitlement{User:User{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"},ExpiresAt:time.Unix(now.Unix(),0),QuotaBytes:100}
	b:=a;b.User=User{ID:2,UUID:"bbbbbbbb-5555-6666-7777-888888888888"};b.ExpiresAt=time.Time{};b.Lifetime=true
	got,err:=EligibleEntitlements(now,[]Entitlement{a,b})
	if err!=nil||len(got)!=2{t.Fatal("native inclusive Unix-second or NULL lifetime semantics")}
	b.Lifetime=false
	if _,err=EligibleEntitlements(now,[]Entitlement{b});err==nil{t.Fatal("ambiguous absent expiry accepted")}
}

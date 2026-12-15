package snell

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestIndependentPSKContract(t *testing.T) {
	const uuid="123e4567-e89b-42d3-a456-426614174000"
	secret:=strings.Repeat("ab",32)
	key,err:=IndependentPSK(60,1,uuid,secret)
	if err!=nil||key!="4d62b2cb2729a9854ff0bb95345fe04b799be004b6624ecbf22a1c20808e0010" {
		t.Fatal("Go/PHP independent PSK contract mismatch")
	}
	for _,v:=range []struct{node,id int64;uuid,key string}{
		{61,1,uuid,secret},{60,2,uuid,secret},{60,1,"123e4567-e89b-42d3-a456-426614174001",secret},{60,1,uuid,strings.Repeat("cd",32)},
	}{
		got,e:=IndependentPSK(v.node,v.id,v.uuid,v.key)
		if e!=nil||got==key { t.Fatal("credential scope or rotation failed") }
	}
	for _,bad:=range []string{"",strings.Repeat("g",64),strings.ToUpper(secret)} {
		if _,e:=IndependentPSK(60,1,uuid,bad);e==nil { t.Fatal("invalid secret accepted") }
	}
}

func TestIndependentPSKPreviewConfig(t *testing.T) {
	secret:=strings.Repeat("ab",32)
	c:=PSKConfig{NodeID:60,Port:42302,Version:6,DerivationKey:secret}
	users:=make([]User,2000)
	for i:=range users { users[i]=User{ID:int64(i+1),UUID:fmt.Sprintf("123e4567-e89b-42d3-a456-%012x",i+1)} }
	in,err:=BuildPSKPreview(c,users)
	if err!=nil||len(in.Users)!=2000||in.Listen!="127.0.0.1"||in.MultiUserAuthentication!="psk"||in.ListenPort!=42302 {
		t.Fatal("bad PSK inbound",err)
	}
	encoded,_:=json.Marshal(in)
	var decoded map[string]any
	if err=json.Unmarshal(encoded,&decoded);err!=nil{t.Fatal(err)}
	if _,ok:=decoded["psk"];ok||strings.Contains(string(encoded),secret)||strings.Contains(string(encoded),"userkey") {
		t.Fatal("shared credential or UserKey leaked into PSK config")
	}
	seen:=map[string]bool{}
	for _,u:=range in.Users { if seen[u.PSK]{t.Fatal("duplicate credential")};seen[u.PSK]=true }
	for _,invalid:=range [][]User{nil,{users[0],users[0]},append(users,User{ID:2001,UUID:"123e4567-e89b-42d3-a456-426614174000"})} {
		if _,e:=BuildPSKPreview(c,invalid);e==nil{t.Fatal("invalid snapshot accepted")}
	}
}

func TestManagedV45ObfsProjection(t *testing.T) {
  const testKey = "1111111111111111111111111111111111111111111111111111111111111111"
  users := []User{{ID: 1, UUID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"}}
  for _, v := range []int{4,5} {
    for _, obfs := range []string{"","http"} {
      got, err := BuildPSKPreview(PSKConfig{NodeID: 1, Port: 43311, Version: v, DerivationKey: testKey, Obfs: obfs}, users)
      if err != nil || got.Version != v || got.Obfs != obfs || got.Mode != "" || len(got.Users) != 1 { t.Fatalf("v%d %q: incorrect projection: %v",v,obfs,err) }
    }
  }
  for _, tc := range []struct{v int; obfs string}{{6,"http"},{4,"tls"},{5,"none"}} {
    if _,err := BuildPSKPreview(PSKConfig{NodeID:1,Port:43311,Version:tc.v,DerivationKey:testKey,Obfs:tc.obfs},users);err==nil {t.Fatalf("v%d %q: unexpected acceptance",tc.v,tc.obfs)}
  }
}

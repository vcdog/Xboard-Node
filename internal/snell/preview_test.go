package snell

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testUUID = "123e4567-e89b-42d3-a456-426614174000"
const expectedKey = "6c1e53af0c5406f7ebfd0b9a65b2b439d8a9f11bb764a838a47189e4a8d17b12"

func TestUserKeyContract(t *testing.T) {
	key, err := UserKey(60, testUUID)
	if err != nil || key != expectedKey {
		t.Fatal("cross-language key contract mismatch")
	}
	other, _ := UserKey(61, testUUID)
	if other == key {
		t.Fatal("node scope missing")
	}
	rotated, _ := UserKey(60, "123e4567-e89b-42d3-a456-426614174001")
	if rotated == key {
		t.Fatal("credential rotation missing")
	}
	for _, bad := range []string{"", "invalid", strings.ToUpper(testUUID)} {
		if _, err := UserKey(60, bad); err == nil {
			t.Fatal("invalid UUID accepted")
		}
	}
}

func sampleConfig() Config {
	return Config{NodeID: 60, Port: 42302, Version: 6, ServerPSK: strings.Repeat("a", 64)}
}

func TestOnePortForTwoThousandUsers(t *testing.T) {
	users := make([]User, 2000)
	for i := range users {
		users[i] = User{ID: int64(i + 1), UUID: fmt.Sprintf("123e4567-e89b-42d3-a456-%012x", i+1)}
	}
	in, err := BuildPreview(sampleConfig(), users)
	if err != nil || len(in.Users) != 2000 || in.ListenPort != 42302 || !in.RequireUsers || in.Listen != "127.0.0.1" {
		t.Fatal("invalid preview config")
	}
	keys := map[string]bool{}
	for _, u := range in.Users {
		if keys[u.UserKey] {
			t.Fatal("duplicate derived user key")
		}
		keys[u.UserKey] = true
	}
	// The result remains deterministic when the panel changes user order.
	users[0], users[1] = users[1], users[0]
	again, err := BuildPreview(sampleConfig(), users)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(in)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("non-deterministic preview config")
	}
}

func TestBuildPreviewFailsClosed(t *testing.T) {
	c := sampleConfig()
	u := User{ID: 1, UUID: testUUID}
	for _, users := range [][]User{nil, {u, u}, {{ID: 0, UUID: testUUID}}, {u, {ID: 2, UUID: testUUID}}} {
		if _, err := BuildPreview(c, users); err == nil {
			t.Fatal("invalid user snapshot accepted")
		}
	}
	c.Mode = "unsafe-raw"
	if _, err := BuildPreview(c, []User{u}); err == nil {
		t.Fatal("unsafe mode accepted")
	}
	c.Mode = "default"
	c.Version = 5
	in, err := BuildPreview(c, []User{u})
	if err != nil || in.Mode != "" {
		t.Fatal("v5 preview mode mismatch")
	}
	c.Version = 4
	if _, err := BuildPreview(c, []User{u}); err == nil {
		t.Fatal("unsupported inbound version accepted")
	}
}

package snell

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInventoryListenerEvidenceOptIn(t *testing.T) {
	challenge := strings.Repeat("b", 64)
	ack := RetiredListener{NodeID: 21, Port: 42302, Revision: 7, Challenge: challenge}
	requestNumber := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestNumber++
		var q map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			t.Error("invalid request JSON")
			w.WriteHeader(400)
			return
		}
		switch requestNumber {
		case 1:
			if _, ok := q["listener_probe"]; ok {
				t.Error("legacy inventory opted in")
			}
			_, _ = w.Write([]byte(`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[11]}`))
		case 2:
			if string(q["listener_probe"]) != "1" {
				t.Error("listener feature not requested")
			}
			if _, ok := q["stopped_listeners"]; ok {
				t.Error("empty evidence was serialized")
			}
			_, _ = w.Write([]byte(`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[11],"retired_listeners":"malformed"}`))
		case 3:
			var stopped []RetiredListener
			if json.Unmarshal(q["stopped_listeners"], &stopped) != nil || len(stopped) != 1 || stopped[0] != ack {
				t.Error("listener evidence changed")
			}
			_, _ = w.Write([]byte(`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[11],"retired_listeners":[{"node_id":22,"port":42303,"revision":8,"challenge":"` + strings.Repeat("c", 64) + `"}]}`))
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c, e := NewMachineControlClientWithRoots(srv.URL, strings.Repeat("a", 64), 7, roots)
	if e != nil {
		t.Fatal(e)
	}
	if ids, e := c.MachineInventory(context.Background(), 8); e != nil || len(ids) != 1 {
		t.Fatal("legacy inventory", ids, e)
	}
	ids, retired, e := c.MachineInventoryWithListenerEvidence(context.Background(), 8, nil)
	if e != nil || len(ids) != 1 || len(retired) != 0 {
		t.Fatal("malformed optional evidence disrupted inventory", ids, retired, e)
	}
	ids, retired, e = c.MachineInventoryWithListenerEvidence(context.Background(), 8, []RetiredListener{ack})
	if e != nil || len(ids) != 1 || len(retired) != 1 || retired[0].NodeID != 22 {
		t.Fatal("valid listener evidence", ids, retired, e)
	}
}

func TestInventoryListenerEvidenceValidation(t *testing.T) {
	good := RetiredListener{NodeID: 21, Port: 42302, Revision: 7, Challenge: strings.Repeat("b", 64)}
	if got := validStoppedListeners([]RetiredListener{good}); len(got) != 1 {
		t.Fatal("valid evidence rejected")
	}
	for _, bad := range []RetiredListener{
		{NodeID: 0, Port: good.Port, Revision: good.Revision, Challenge: good.Challenge},
		{NodeID: good.NodeID, Port: 0, Revision: good.Revision, Challenge: good.Challenge},
		{NodeID: good.NodeID, Port: good.Port, Revision: 0, Challenge: good.Challenge},
		{NodeID: good.NodeID, Port: good.Port, Revision: good.Revision, Challenge: strings.Repeat("B", 64)},
	} {
		if got := validStoppedListeners([]RetiredListener{bad}); got != nil {
			t.Fatal("invalid evidence accepted", bad)
		}
	}
	raw, _ := json.Marshal([]RetiredListener{good, good})
	if _, ok := decodeRetiredListeners(raw); ok {
		t.Fatal("duplicate retired node accepted")
	}
}

func TestMachineRuntimeBuildObservation(t *testing.T) {
	want := RuntimeBuild{Tag: "m6.9-uat-r5-rc3", Node: strings.Repeat("a", 40), Core: strings.Repeat("b", 40)}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Build *RuntimeBuild `json:"runtime_build"`
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Build == nil || *q.Build != want {
			t.Error("runtime build observation missing")
		}
		w.Write([]byte(`{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[11]}`))
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c, e := NewMachineControlClientWithRoots(srv.URL, strings.Repeat("a", 64), 7, roots)
	if e != nil {
		t.Fatal(e)
	}
	updated := c.WithRuntimeBuild(want)
	if c.runtimeBuild != nil {
		t.Fatal("client mutated")
	}
	if ids, _, e := updated.MachineInventoryWithFaults(context.Background(), 8, nil, nil); e != nil || len(ids) != 1 {
		t.Fatal(ids, e)
	}
}

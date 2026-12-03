//go:build linux

package snell

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM69CaptureWatermarkAdvancesOnZeroDeltaSamples(t *testing.T) {
	client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("zero-delta capture must not call the panel: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	client = client.BillingPreview()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil { t.Fatal(err) }
	reporter, err := OpenAccountingReporter(client, dir)
	if err != nil { t.Fatal(err) }
	defer reporter.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = reporter.Begin(ctx); err != nil { t.Fatal(err) }
	first := reporter.state
	if !validCaptureWatermark(first.BootID, first.LastCaptureBootNanos, first.LastCaptureAt, first.CaptureSequence, first.CaptureClockRegressed) || first.CaptureSequence != 1 {
		t.Fatal("Begin did not persist initial watermark", first)
	}
	time.Sleep(2*time.Millisecond)
	totals := map[int][2]int64{14: {0, 0}}
	grants := map[int64]string{14: strings.Repeat("a", 64)}
	if err = reporter.Capture(totals, grants); err != nil { t.Fatal(err) }
	second := reporter.state
	if second.CaptureSequence != 2 || second.LastCaptureBootNanos <= first.LastCaptureBootNanos {
		t.Fatal("zero-delta sample did not advance watermark", first, second)
	}
	time.Sleep(2*time.Millisecond)
	if err = reporter.Capture(totals, grants); err != nil { t.Fatal(err) }
	third := reporter.state
	if third.CaptureSequence != 3 || third.LastCaptureBootNanos <= second.LastCaptureBootNanos {
		t.Fatal("second zero-delta sample did not advance watermark", second, third)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic-state.json"))
	if err != nil { t.Fatal(err) }
	var persisted accountingState
	if json.Unmarshal(raw, &persisted) != nil || persisted.CaptureSequence != 3 ||
		persisted.BootID != third.BootID || persisted.LastCaptureBootNanos != third.LastCaptureBootNanos {
		t.Fatal("watermark was not durably committed with checkpoint", persisted)
	}
	summary, err := SummarizeAccounting(raw, client.origin, client.scopeID, client.nodeID)
	if err != nil || !summary.CheckpointWatermarkKnown || summary.CaptureSequence != 3 {
		t.Fatal("inspection lost watermark", summary, err)
	}
	age, sameBoot, err := AccountingCheckpointAge(summary)
	if err != nil || !sameBoot || age < 0 { t.Fatal("same-boot age unavailable", age, sameBoot, err) }
	previous := summary
	if previous.BootID[0] == '0' { previous.BootID = "1" + previous.BootID[1:] } else { previous.BootID = "0" + previous.BootID[1:] }
	if _, sameBoot, err = AccountingCheckpointAge(previous); err != nil || sameBoot {
		t.Fatal("previous-boot watermark was treated as measurable", sameBoot, err)
	}
}

func TestM69CaptureWatermarkDetectsWallClockRegression(t *testing.T) {
	client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("zero-delta capture must not call the panel: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	client = client.BillingPreview()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil { t.Fatal(err) }
	reporter, err := OpenAccountingReporter(client, dir)
	if err != nil { t.Fatal(err) }
	defer reporter.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = reporter.Begin(ctx); err != nil { t.Fatal(err) }
	reporter.state.LastCaptureAt = time.Now().Add(time.Hour).UnixNano()
	if err = reporter.Capture(map[int][2]int64{14: {0, 0}}, map[int64]string{14: strings.Repeat("a", 64)}); err != nil { t.Fatal(err) }
	if !reporter.state.CaptureClockRegressed { t.Fatal("wall-clock regression was not detected") }
	raw, err := os.ReadFile(filepath.Join(dir, "traffic-state.json"))
	if err != nil { t.Fatal(err) }
	summary, err := SummarizeAccounting(raw, client.origin, client.scopeID, client.nodeID)
	if err != nil || !summary.CaptureClockRegressed { t.Fatal("clock regression evidence not persisted", summary, err) }
	if age, sameBoot, ageErr := AccountingCheckpointAge(summary); ageErr != nil || !sameBoot || age < 0 {
		t.Fatal("monotonic watermark should remain usable after wall-clock regression", age, sameBoot, ageErr)
	}
}

func TestM69BeginRefusesLegacyAndPreviousBootCheckpoints(t *testing.T) {
	client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("Begin safety check should not need network: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	client = client.BillingPreview()
	currentBoot, err := currentLinuxBootID()
	if err != nil { t.Fatal(err) }
	cases := []struct{name string; bootID string; bootNanos int64; wallNanos int64; seq uint64}{
		{name: "legacy", bootID: "", bootNanos: 0, wallNanos: 0, seq: 0},
		{name: "previous-boot", bootID: func() string { if currentBoot[0]=='0' { return "1"+currentBoot[1:] }; return "0"+currentBoot[1:] }(), bootNanos: 1, wallNanos: time.Now().UnixNano(), seq: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil { t.Fatal(err) }
			state := accountingState{
				Origin: client.origin, ScopeID: client.scopeID, NodeID: client.nodeID,
				Billing: true, Generation: strings.Repeat("b", 32),
				Totals: map[int64][2]int64{}, Pending: []TrafficReport{}, Blocked: map[string]int64{},
				BootID: tc.bootID, LastCaptureBootNanos: tc.bootNanos,
				LastCaptureAt: tc.wallNanos, CaptureSequence: tc.seq,
			}
			raw, err := json.Marshal(state)
			if err != nil { t.Fatal(err) }
			if err = os.WriteFile(filepath.Join(dir, "traffic-state.json"), raw, 0600); err != nil { t.Fatal(err) }
			reporter, err := OpenAccountingReporter(client, dir)
			if err != nil { t.Fatal(err) }
			defer reporter.Close()
			if err = reporter.Begin(context.Background()); err == nil {
				t.Fatal("Begin accepted checkpoint without a trustworthy same-boot watermark")
			}
		})
	}
}

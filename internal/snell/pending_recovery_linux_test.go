//go:build linux

package snell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReviewedPendingRecoveryCheckpoint(t *testing.T) {
	active := strings.Repeat("a", 64)
	retired := strings.Repeat("b", 64)
	for _, scenario := range []string{"empty approval", "stale grant", "valid", "preserve deny set"} {
		t.Run(scenario, func(t *testing.T) {
			var sends atomic.Int32
			client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/settle") {
					sends.Add(1)
					var report TrafficReport
					if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
						t.Error(err)
						return
					}
					digest, err := reportDigest(report)
					if err != nil {
						t.Error(err)
						return
					}
					_ = json.NewEncoder(w).Encode(Receipt{
						NodeID: report.NodeID, ReportID: report.ReportID, Digest: digest, Status: "recorded", Charged: true,
					})
					return
				}
				var req struct{ Nonce string }
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
					return
				}
				_ = json.NewEncoder(w).Encode(Snapshot{
					ScopeID: 1, NodeID: 11, Nonce: req.Nonce, LeaseSeconds: 45, Version: 6, Mode: "default", Port: 41802,
					DerivationKey: strings.Repeat("c", 64),
					Users:         []SnapshotUser{{ID: 7, UUID: "123e4567-e89b-42d3-a456-000000000007", GrantID: active}},
				})
			}))
			client.billing = true
			client.isolate = true
			client.recoveryMachine = 13
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			a, err := OpenAccountingReporter(client, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if a != nil {
					a.Close()
				}
			}()
			st := a.state
			st.Generation = strings.Repeat("d", 32)
			st.Life = &lifecycle{Schema: 1, Machine: 13, Phase: "final_captured", Final: true}
			st.Totals = map[int64][2]int64{1: {2, 3}}
			r, err := NewTrafficReport(11, []TrafficRow{{UserID: 7, Upload: 2, Download: 3}})
			if err != nil {
				t.Fatal(err)
			}
			r.Grants = map[int64]string{7: active}
			if scenario == "stale grant" {
				r.Grants[7] = strings.Repeat("9", 64)
			}
			st.Pending = []TrafficReport{r}
			if scenario == "preserve deny set" {
				st.Retired = map[string]int64{retired: 7}
				st.Retirement = &grantRetirementEvidence{Generation: strings.Repeat("0", 32),
					FaultTask: strings.Repeat("1", 32), PreviousDigest: strings.Repeat("2", 64),
					SourceSHA256: strings.Repeat("3", 64), ReviewSHA256: strings.Repeat("4", 64),
					OldGrant: retired, SuccessorGrant: active, User: 7}
			}
			if err = advanceCaptureWatermark(&st); err != nil {
				t.Fatal(err)
			}
			if err = a.save(st); err != nil {
				t.Fatal(err)
			}
			a.fresh = false
			raw, err := os.ReadFile(a.path())
			if err != nil {
				t.Fatal(err)
			}
			digest, err := reportDigest(r)
			if err != nil {
				t.Fatal(err)
			}
			until := time.Now().Add(time.Minute)
			review := BatchRecoveryReview{Decision: "reconciled_batch", Origin: client.origin, Scope: 1, Machine: 13, Node: 11,
				CheckpointSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), FaultTask: strings.Repeat("e", 32),
				FaultDigest: a.state.Life.Digest, ReviewSHA256: strings.Repeat("f", 64), Expires: until.Unix(),
				Grants: []ReviewedGrantChange{}, Reports: []ReviewedReport{{ID: r.ReportID, Digest: digest}}}
			if scenario == "empty approval" {
				review.Reports = nil
			}
			err = a.RecoverReviewedBatch(t.Context(), review, until)
			if scenario == "empty approval" || scenario == "stale grant" {
				after, readErr := os.ReadFile(a.path())
				if err == nil || readErr != nil || sends.Load() != 0 || !bytes.Equal(raw, after) {
					t.Fatal("rejected approval sent traffic or changed its ledger")
				}
				return
			}
			if err != nil || sends.Load() != 1 {
				t.Fatal("reviewed pending report was not committed once", err)
			}
			archive := filepath.Join(dir, "sealed-"+st.Generation+"-"+review.CheckpointSHA256+".json")
			original, err := os.ReadFile(archive)
			if err != nil || !bytes.Equal(raw, original) {
				t.Fatal("original ledger was not retained byte for byte")
			}
			clean, err := os.ReadFile(a.path())
			if err != nil {
				t.Fatal(err)
			}
			sum, err := SummarizeAccounting(clean, client.origin, 1, 11)
			if err != nil || sum.Phase != "clean" || sum.PendingReports != 0 || sum.BlockedGrants != 0 ||
				sum.RetiredGrants != len(st.Retired) || sum.ReviewedFaultTask != review.FaultTask {
				t.Fatal("new checkpoint did not bind the reviewed fault", err)
			}
			invalid := a.state
			evidence := *invalid.Retirement
			evidence.AwaitingSuccessor = false
			invalid.Retirement = &evidence
			if err = stamp(&invalid); err != nil {
				t.Fatal(err)
			}
			bypass, err := encodeCheckpoint(invalid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = SummarizeAccounting(bypass, client.origin, 1, 11); err == nil {
				t.Fatal("same-generation checkpoint skipped the pending runtime snapshot gate")
			}
			if err = a.Close(); err != nil {
				t.Fatal(err)
			}
			ordinary := *client
			ordinary.isolate = false
			if unexpected, err := OpenAccountingReporter(&ordinary, dir); err == nil {
				unexpected.Close()
				t.Fatal("non-isolation client opened a reviewed checkpoint")
			}
			a, err = OpenAccountingReporter(client, dir)
			if err != nil {
				t.Fatal(err)
			}
			if err = a.RecoverReviewedBatch(t.Context(), review, until); err != nil || sends.Load() != 1 {
				t.Fatal("resubmitting committed approval sent another report", err)
			}
			if err = os.Rename(archive, archive+".saved"); err != nil {
				t.Fatal(err)
			}
			if err = a.Begin(context.Background()); err == nil {
				t.Fatal("listener preparation accepted a missing sealed ledger")
			}
			if err = os.Rename(archive+".saved", archive); err != nil {
				t.Fatal(err)
			}
			if _, err = a.prepare(strings.Repeat("8", 32)); err != nil {
				t.Fatal(err)
			}
			a.Close()
			a, err = OpenAccountingReporter(client, dir)
			if err != nil {
				t.Fatal(err)
			}
			gate := a.ReviewedSnapshotGate()
			if gate == nil || gate(Snapshot{}) == nil {
				t.Fatal("prepared restart lost the runtime snapshot gate")
			}
			if err = a.Begin(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err = gate(Snapshot{Users: []SnapshotUser{{ID: 7, GrantID: active}}}); err != nil || a.ReviewedSnapshotGate() != nil {
				t.Fatal("runtime snapshot did not consume the review gate", err)
			}
			if a.IsGrantRetired(retired) != (scenario == "preserve deny set") || a.IsGrantRetired(active) || sends.Load() != 1 {
				t.Fatal("existing deny set or settlement count changed during reactivation")
			}
			activeCheckpoint, err := os.ReadFile(a.path())
			if err != nil {
				t.Fatal(err)
			}
			if active, err := SummarizeAccounting(activeCheckpoint, client.origin, 1, 11); err != nil ||
				active.Phase != "dirty" || active.ReviewedFaultTask != "" {
				t.Fatal("active successor could not be re-read after consuming the review gate", err)
			}
		})
	}
}

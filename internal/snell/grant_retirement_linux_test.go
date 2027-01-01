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
	"testing"
	"time"
)

func TestReviewedGrantRecoveryCheckpoint(t *testing.T) {
	old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, mode := range []string{"success", "wrong digest", "expired approval", "denied snapshot", "old grant", "wrong owner", "pending", "archive failure", "concurrent writer"} {
		t.Run(mode, func(t *testing.T) {
			snapshots, settlements := 0, 0
			client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "settle") {
					settlements++
					w.WriteHeader(500)
					return
				}
				snapshots++
				if mode == "denied snapshot" {
					w.WriteHeader(403)
					return
				}
				var q struct{ Nonce string }
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
					t.Error(err)
					return
				}
				user := SnapshotUser{ID: 7, UUID: "123e4567-e89b-42d3-a456-000000000007", GrantID: next}
				if mode == "old grant" {
					user.GrantID = old
				}
				if mode == "wrong owner" {
					user.ID = 8
				}
				_ = json.NewEncoder(w).Encode(Snapshot{ScopeID: 1, NodeID: 11, Nonce: q.Nonce, LeaseSeconds: 45,
					Version: 6, Mode: "default", Port: 41685, DerivationKey: strings.Repeat("c", 64), Users: []SnapshotUser{user}})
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
			defer a.Close()
			fixture := a.state
			fixture.Generation = strings.Repeat("d", 32)
			fixture.Life = &lifecycle{Schema: 1, Machine: 13, Phase: "final_captured", Final: true}
			fixture.Totals = map[int64][2]int64{1: {17, 23}}
			fixture.Blocked = map[string]int64{old: 7}
			if mode == "pending" {
				report, err := NewTrafficReport(11, []TrafficRow{{UserID: 7, Upload: 17, Download: 23}})
				if err != nil {
					t.Fatal(err)
				}
				report.Grants = map[int64]string{7: old}
				fixture.Pending = []TrafficReport{report}
			}
			if err = advanceCaptureWatermark(&fixture); err != nil {
				t.Fatal(err)
			}
			if err = a.save(fixture); err != nil {
				t.Fatal(err)
			}
			a.fresh = false
			raw, err := os.ReadFile(a.path())
			if err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(raw))
			review := GrantRetirementReview{Decision: "reconciled_stale_grant", Origin: client.origin, Scope: 1, Machine: 13, Node: 11, User: 7,
				CheckpointSHA256: digest, FaultTask: strings.Repeat("e", 32), FaultDigest: a.state.Life.Digest,
				ReviewSHA256: strings.Repeat("f", 64), OldGrant: old, SuccessorGrant: next, Expires: time.Now().Add(time.Minute).Unix()}
			archived := filepath.Join(dir, "sealed-"+fixture.Generation+"-"+digest+".json")
			switch mode {
			case "wrong digest":
				review.CheckpointSHA256 = strings.Repeat("1", 64)
			case "expired approval":
				review.Expires = time.Now().Unix()
			case "archive failure":
				if err = os.WriteFile(archived, []byte("different inode"), 0600); err != nil {
					t.Fatal(err)
				}
			case "concurrent writer":
				if b, e := OpenAccountingReporter(client, dir); e == nil {
					b.Close()
					t.Fatal("concurrent writer accepted")
				}
			}
			allowed := func(context.Context) (time.Time, error) { return time.Now().Add(30 * time.Second), nil }
			if a.RetireReviewedGrant(context.Background(), review, nil) == nil {
				t.Fatal("missing authenticated inventory accepted")
			}
			err = a.RetireReviewedGrant(context.Background(), review, allowed)
			if mode != "success" && mode != "concurrent writer" {
				if err == nil {
					t.Fatal("unexpected approval")
				}
				after, e := os.ReadFile(a.path())
				if e != nil || !bytes.Equal(raw, after) || settlements != 0 {
					t.Fatal("failed recovery changed checkpoint or billed")
				}
				if mode == "wrong digest" || mode == "expired approval" || mode == "pending" {
					if snapshots != 0 {
						t.Fatal("invalid checkpoint reached network")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			archivedRaw, e := os.ReadFile(archived)
			if e != nil || !bytes.Equal(archivedRaw, raw) {
				t.Fatal("original checkpoint missing or modified")
			}
			if a.state.Totals[1] != [2]int64{17, 23} || a.state.CaptureSequence != fixture.CaptureSequence || a.state.Life.Phase != "clean" || settlements != 0 {
				t.Fatal("checkpoint totals, watermark or billing changed")
			}
			if !a.IsGrantBlocked(9, old) || a.IsGrantBlocked(7, next) {
				t.Fatal("retired grant not fenced globally")
			}
			committed, e := os.ReadFile(a.path())
			if e != nil {
				t.Fatal(e)
			}
			if err = a.Close(); err != nil {
				t.Fatal(err)
			}
			a, err = OpenAccountingReporter(client, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			if err = a.RetireReviewedGrant(context.Background(), review, allowed); err != nil {
				t.Fatal(err)
			}
			after, e := os.ReadFile(a.path())
			if e != nil || !bytes.Equal(after, committed) || snapshots != 1 {
				t.Fatal("duplicate approval modified evidence or repeated network calls")
			}
			if err = os.Rename(archived, archived+".moved"); err != nil {
				t.Fatal(err)
			}
			if err = a.Begin(context.Background()); err == nil {
				t.Fatal("missing archival evidence was accepted")
			}
			if err = os.Rename(archived+".moved", archived); err != nil {
				t.Fatal(err)
			}
			gate := a.ReviewedSnapshotGate()
			if gate == nil || gate(Snapshot{Users: []SnapshotUser{{ID: 7, GrantID: old}}}) == nil {
				t.Fatal("old snapshot accepted")
			}
			if err = a.Begin(context.Background()); err != nil {
				t.Fatal(err)
			}
			if a.ReviewedSnapshotGate() == nil || !a.IsGrantBlocked(7, old) || len(a.state.Totals) != 0 {
				t.Fatal("successor generation lost retirement or carried old counters")
			}
			if err = a.CaptureEpochs(map[int][2]int64{}, map[int]AccountingBinding{}, true); err != nil {
				t.Fatal(err)
			}
			if err = a.SealFinal(); err != nil {
				t.Fatal(err)
			}
			a.Close()
			a, err = OpenAccountingReporter(client, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			gate = a.ReviewedSnapshotGate()
			if gate == nil || gate(Snapshot{Users: []SnapshotUser{{ID: 7, GrantID: strings.Repeat("8", 64)}}}) == nil {
				t.Fatal("a stop before the first runtime snapshot bypassed successor approval")
			}
			if err = a.Begin(context.Background()); err != nil {
				t.Fatal(err)
			}
			if gate(Snapshot{Users: []SnapshotUser{{ID: 7, GrantID: next}}}) != nil || a.ReviewedSnapshotGate() != nil {
				t.Fatal("valid successor was not consumed")
			}
			if err = a.CaptureEpochs(map[int][2]int64{1: {1, 1}}, map[int]AccountingBinding{1: {UserID: 7, GrantID: old}}, false); err == nil {
				t.Fatal("retired grant was captured")
			}
		})
	}
}

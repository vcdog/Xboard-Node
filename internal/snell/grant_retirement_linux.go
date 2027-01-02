//go:build linux

package snell

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

// GrantRetirementReview is supplied from a private root-owned file by the
// Machine command. It binds the operator's reconciliation to exactly one
// stopped child, fault instance, and immutable checkpoint.
type GrantRetirementReview struct {
	Decision                                               string
	Origin                                                 string
	Scope, Machine, Node, User                             int64
	CheckpointSHA256, FaultTask, FaultDigest, ReviewSHA256 string
	OldGrant, SuccessorGrant                               string
	Expires                                                int64
}

type grantRetirementEvidence struct {
	AwaitingSuccessor                                                 bool
	Generation, FaultTask, PreviousDigest, SourceSHA256, ReviewSHA256 string
	OldGrant, SuccessorGrant                                          string
	User                                                              int64
	BatchFingerprint                                                  string                `json:"batch_fingerprint,omitempty"`
	Batch                                                             []ReviewedGrantChange `json:"batch,omitempty"`
	PendingOnlyReports                                                int                   `json:"pending_only_reports,omitempty"`
}

func validRetiredGrants(s accountingState) bool {
	x := s.Retirement
	if x == nil {
		return len(s.Retired) == 0
	}
	if len(s.Retired) > maxBlockedGrants ||
		!reportIDPattern.MatchString(x.Generation) || !reportIDPattern.MatchString(x.FaultTask) ||
		!controlTokenPattern.MatchString(x.PreviousDigest) || !controlTokenPattern.MatchString(x.SourceSHA256) ||
		!controlTokenPattern.MatchString(x.ReviewSHA256) {
		return false
	}
	if x.PendingOnlyReports != 0 {
		if x.PendingOnlyReports < 1 || x.PendingOnlyReports > maxAccountingPending ||
			len(x.Batch) != 0 || !controlTokenPattern.MatchString(x.BatchFingerprint) ||
			x.OldGrant != "" || x.SuccessorGrant != "" || x.User != 0 {
			return false
		}
		if x.Generation == s.Generation &&
			(!x.AwaitingSuccessor || s.Life == nil || s.Life.Phase != "clean" && s.Life.Phase != "prepared") {
			return false
		}
	} else if len(s.Retired) == 0 {
		return false
	} else if len(x.Batch) > 0 {
		old, ok := validatedChanges(x.Batch)
		if !ok || !controlTokenPattern.MatchString(x.BatchFingerprint) || x.OldGrant != "" || x.SuccessorGrant != "" || x.User != 0 {
			return false
		}
		for g, uid := range old {
			if s.Retired[g] != uid {
				return false
			}
		}
	} else if x.BatchFingerprint != "" || !controlTokenPattern.MatchString(x.SuccessorGrant) ||
		x.User <= 0 || s.Retired[x.OldGrant] != x.User || x.OldGrant == x.SuccessorGrant {
		return false
	}
	for grant, uid := range s.Retired {
		if !controlTokenPattern.MatchString(grant) || uid <= 0 || s.Blocked[grant] != 0 {
			return false
		}
	}
	for _, report := range s.Pending {
		for _, grant := range report.Grants {
			if s.Retired[grant] != 0 {
				return false
			}
		}
	}
	return true
}

// RetireReviewedGrant does not replay or settle anything. The original inode
// is linked and synced before publishing the new checkpoint. Its old counters
// and exact report history remain available. Only a later authenticated
// Machine start may use the clean checkpoint.
func (a *AccountingReporter) RetireReviewedGrant(ctx context.Context, r GrantRetirementReview, authorizedInventory func(context.Context) (time.Time, error)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.state
	now := time.Now()
	if authorizedInventory == nil || a.lock == nil || a.poisoned || a.begun || a.starting || a.fresh || !a.ManagedRecovery() ||
		!a.client.billing || !a.client.isolate || a.client.resetDrain || a.client.quotaReservation ||
		r.Origin != s.Origin || r.Scope != s.ScopeID || r.Node != s.NodeID || r.Machine != a.client.recoveryMachine ||
		r.Decision != "reconciled_stale_grant" || r.User <= 0 || !controlTokenPattern.MatchString(r.CheckpointSHA256) || !controlTokenPattern.MatchString(r.FaultDigest) ||
		!controlTokenPattern.MatchString(r.ReviewSHA256) || !reportIDPattern.MatchString(r.FaultTask) ||
		!controlTokenPattern.MatchString(r.OldGrant) || !controlTokenPattern.MatchString(r.SuccessorGrant) ||
		r.OldGrant == r.SuccessorGrant || r.Expires <= now.Unix() || r.Expires > now.Add(time.Hour).Unix() ||
		s.Life == nil || s.Life.Machine != r.Machine || s.Life.Updated > now.UnixNano() || !s.Life.Final ||
		s.CaptureClockRegressed || len(s.Pending) != 0 || s.Life.Pending != 0 || s.QuotaInstance != "" ||
		s.QuotaClean || s.QuotaHandoff != nil || len(s.QuotaAdmissions) != 0 || len(s.DrainProofs) != 0 {
		return ErrRecoveryReview
	}
	evidence := grantRetirementEvidence{AwaitingSuccessor: true, Generation: s.Generation, FaultTask: r.FaultTask,
		PreviousDigest: r.FaultDigest, SourceSHA256: r.CheckpointSHA256, ReviewSHA256: r.ReviewSHA256,
		OldGrant: r.OldGrant, SuccessorGrant: r.SuccessorGrant, User: r.User}
	if s.Life.Phase == "clean" && s.Retirement != nil && reflect.DeepEqual(*s.Retirement, evidence) && s.Retired[r.OldGrant] == r.User {
		return a.validateRetirementArchive()
	}
	if s.Life.Phase != "final_captured" || s.Life.Digest != r.FaultDigest || len(s.Blocked) != 1 ||
		s.Blocked[r.OldGrant] != r.User || s.Retired[r.SuccessorGrant] != 0 || len(s.Retired) >= maxBlockedGrants {
		return ErrRecoveryReview
	}
	raw, err := os.ReadFile(a.path())
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != r.CheckpointSHA256 {
		return ErrRecoveryReview
	}
	{
		until, e := authorizedInventory(ctx)
		if e != nil || !time.Now().Before(until) {
			return ErrRecoveryReview
		}
		bounded, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		ctx = bounded
	}
	snapshot, err := a.client.Fetch(ctx)
	if err != nil || !successorInSnapshot(snapshot, r.User, r.OldGrant, r.SuccessorGrant) {
		return ErrRecoveryReview
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.Expires <= time.Now().Unix() || !time.Now().Before(snapshot.Deadline) {
		return ErrRecoveryReview
	}
	if err = a.budget(0); err != nil {
		return err
	}
	if err = a.archive(); err != nil {
		return err
	}
	next := s
	next.Blocked = nil
	next.Retired = copyBlocked(s.Retired)
	next.Retired[r.OldGrant] = r.User
	next.Retirement = &evidence
	life := *s.Life
	life.Phase = "clean"
	next.Life = &life
	return a.save(next)
}

func successorInSnapshot(s Snapshot, uid int64, old, next string) bool {
	found := false
	for _, u := range s.Users {
		if u.GrantID == old || (u.GrantID == next && u.ID != uid) {
			return false
		}
		if u.ID == uid && u.GrantID == next {
			found = true
		}
	}
	return found
}

// validateRetirementArchive is required before the new writer can start.
// A missing original checkpoint must not be converted into a new session.
func (a *AccountingReporter) validateRetirementArchive() error {
	x := a.state.Retirement
	if x == nil || !x.AwaitingSuccessor {
		return nil
	}
	path := filepath.Join(a.dir, fmt.Sprintf("sealed-%s-%s.json", x.Generation, x.SourceSHA256))
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxAccountingState {
		return ErrRecoveryReview
	}
	raw, err := os.ReadFile(path)
	var old accountingState
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != x.SourceSHA256 || decodeCheckpoint(raw, &old) != nil ||
		old.Generation != x.Generation || old.Life == nil || old.Life.Digest != x.PreviousDigest ||
		old.ScopeID != a.state.ScopeID || old.NodeID != a.state.NodeID || old.Origin != a.state.Origin {
		return ErrRecoveryReview
	}
	if x.PendingOnlyReports > 0 {
		if !old.Billing || old.Life.Machine != a.client.recoveryMachine ||
			old.Life.Phase != "final_captured" || !old.Life.Final || len(old.Blocked) != 0 ||
			len(old.Pending) != x.PendingOnlyReports || !maps.Equal(old.Retired, a.state.Retired) {
			return ErrRecoveryReview
		}
	} else if len(x.Batch) > 0 {
		if len(old.Blocked) != len(x.Batch) {
			return ErrRecoveryReview
		}
		for _, g := range x.Batch {
			if old.Blocked[g.Old] != g.User {
				return ErrRecoveryReview
			}
		}
	} else if old.Blocked[x.OldGrant] != x.User {
		return ErrRecoveryReview
	}
	return nil
}

// ReviewedSnapshotGate keeps the one-time review active until runtime
// applies a fresh authenticated snapshot, including any reviewed replacements.
func (a *AccountingReporter) ReviewedSnapshotGate() func(Snapshot) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	x := a.state.Retirement
	if x == nil || !x.AwaitingSuccessor {
		return nil
	}
	return func(s Snapshot) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.begun || a.poisoned || a.lock == nil || a.state.Retirement == nil || !reflect.DeepEqual(a.state.Retirement, x) {
			return ErrRecoveryReview
		}
		if x.PendingOnlyReports == 0 {
			if len(x.Batch) > 0 && !reviewedSnapshot(s, x.Batch) ||
				len(x.Batch) == 0 && !successorInSnapshot(s, x.User, x.OldGrant, x.SuccessorGrant) {
				return ErrRecoveryReview
			}
		}
		next := a.state
		reviewed := *x
		reviewed.AwaitingSuccessor = false
		next.Retirement = &reviewed
		return a.save(next)
	}
}

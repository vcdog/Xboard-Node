//go:build linux

package snell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

const maxReviewedGrants = 64

// A blank successor is an explicit retirement for a user absent from the
// authenticated snapshot. It is not a wildcard.
type ReviewedGrantChange struct {
	Old, Successor string
	User           int64
}

// Require an explicit successor value in an approval. An omitted or null
// value must never be interpreted as permission to retire an absent user.
func (g *ReviewedGrantChange) UnmarshalJSON(raw []byte) error {
	var v struct {
		Old       string
		Successor *string
		User      int64
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Successor == nil {
		return ErrRecoveryReview
	}
	*g = ReviewedGrantChange{Old: v.Old, Successor: *v.Successor, User: v.User}
	return nil
}

type ReviewedReport struct {
	ID, Digest string
}

type BatchRecoveryReview struct {
	Decision, Origin                                       string
	Scope, Machine, Node                                   int64
	CheckpointSHA256, FaultTask, FaultDigest, ReviewSHA256 string
	Expires                                                int64
	Grants                                                 []ReviewedGrantChange
	Reports                                                []ReviewedReport
}

func validatedChanges(changes []ReviewedGrantChange) (map[string]int64, bool) {
	if len(changes) == 0 || len(changes) > maxReviewedGrants {
		return nil, false
	}
	old := map[string]int64{}
	successors := map[int64]string{}
	owners := map[string]int64{}
	for _, g := range changes {
		if g.User <= 0 || !controlTokenPattern.MatchString(g.Old) || old[g.Old] != 0 ||
			(g.Successor != "" && !controlTokenPattern.MatchString(g.Successor)) {
			return nil, false
		}
		if prior, ok := successors[g.User]; ok && prior != g.Successor {
			return nil, false
		}
		if g.Successor != "" {
			if other := owners[g.Successor]; other != 0 && other != g.User {
				return nil, false
			}
			owners[g.Successor] = g.User
		}
		old[g.Old] = g.User
		successors[g.User] = g.Successor
	}
	for g := range owners {
		if old[g] != 0 {
			return nil, false
		}
	}
	return old, true
}

func reviewedSnapshot(s Snapshot, changes []ReviewedGrantChange) bool {
	old := map[string]bool{}
	live := map[int64]string{}
	owner := map[string]int64{}
	for _, g := range changes {
		old[g.Old] = true
		live[g.User] = g.Successor
		if g.Successor != "" {
			owner[g.Successor] = g.User
		}
	}
	found := map[int64]bool{}
	for _, u := range s.Users {
		want, reviewed := live[u.ID]
		if old[u.GrantID] || (owner[u.GrantID] != 0 && owner[u.GrantID] != u.ID) || (reviewed && (want == "" || want != u.GrantID)) {
			return false
		}
		if reviewed {
			found[u.ID] = true
		}
	}
	for uid, want := range live {
		if want != "" && !found[uid] {
			return false
		}
	}
	return true
}

// RecoverReviewedBatch settles only frozen reports with the initial IDs and
// content. The entire original queue remains intact until every ACK has
// been validated. If a request fails after an earlier commit, the panel
// idempotency key makes the unchanged queue safe to review and retry.
func (a *AccountingReporter) RecoverReviewedBatch(ctx context.Context, r BatchRecoveryReview, until time.Time) error {
	a.drainMu.Lock()
	defer a.drainMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.state
	now := time.Now()
	if a.lock == nil || a.poisoned || a.begun || a.starting || a.fresh || !a.ManagedRecovery() ||
		!a.client.billing || !a.client.isolate || a.client.resetDrain || a.client.quotaReservation ||
		r.Decision != "reconciled_batch" || r.Origin != s.Origin || r.Scope != s.ScopeID || r.Node != s.NodeID || r.Machine != a.client.recoveryMachine ||
		!controlTokenPattern.MatchString(r.CheckpointSHA256) || !controlTokenPattern.MatchString(r.FaultDigest) ||
		!controlTokenPattern.MatchString(r.ReviewSHA256) || !reportIDPattern.MatchString(r.FaultTask) ||
		r.Expires <= now.Unix() || r.Expires > now.Add(time.Hour).Unix() || !now.Before(until) ||
		s.Life == nil || s.Life.Machine != r.Machine || s.Life.Updated > now.UnixNano() || !s.Life.Final || s.CaptureClockRegressed ||
		s.QuotaInstance != "" || s.QuotaClean || s.QuotaHandoff != nil || len(s.QuotaAdmissions) != 0 || len(s.DrainProofs) != 0 {
		return ErrRecoveryReview
	}
	// An explicit empty grant list reviews the outbox only. Omitted or null
	// grants, and an approval that reviews neither grants nor reports, fail.
	pendingOnly := r.Grants != nil && len(r.Grants) == 0 && len(r.Reports) > 0
	old, valid := validatedChanges(r.Grants)
	if !valid && !pendingOnly {
		return ErrRecoveryReview
	}
	encoded, e := json.Marshal(r)
	if e != nil {
		return ErrRecoveryReview
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(encoded))
	if s.Life.Phase == "clean" && s.Retirement != nil && s.Retirement.BatchFingerprint == fingerprint {
		return a.validateRetirementArchive()
	}
	if pendingOnly && s.Retirement != nil && s.Retirement.AwaitingSuccessor {
		return ErrRecoveryReview
	}
	if s.Life.Phase != "final_captured" || s.Life.Digest != r.FaultDigest || len(s.Blocked) != len(old) ||
		len(s.Retired)+len(old) > maxBlockedGrants || len(r.Reports) != len(s.Pending) || s.Life.Pending != len(s.Pending) {
		return ErrRecoveryReview
	}
	for _, g := range r.Grants {
		if s.Blocked[g.Old] != g.User || s.Retired[g.Successor] != 0 {
			return ErrRecoveryReview
		}
	}
	for i, p := range s.Pending {
		d, e := reportDigest(p)
		if e != nil || r.Reports[i] != (ReviewedReport{p.ReportID, d}) {
			return ErrRecoveryReview
		}
	}
	raw, e := os.ReadFile(a.path())
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != r.CheckpointSHA256 {
		return ErrRecoveryReview
	}
	deadline := minTime(until, time.Unix(r.Expires, 0))
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	snapshot, e := a.client.Fetch(bounded)
	if e != nil || !reviewedSnapshot(snapshot, r.Grants) {
		return ErrRecoveryReview
	}
	deadline = minTime(deadline, snapshot.Deadline)
	replay, stop := context.WithDeadline(bounded, deadline)
	defer stop()
	active := map[int64]string{}
	for _, u := range snapshot.Users {
		active[u.ID] = u.GrantID
	}
	// A stale pending grant may require a separate historical settlement.
	// Refuse the entire queue before sending any reports in that case.
	for _, p := range s.Pending {
		for uid, g := range p.Grants {
			if active[uid] != g || old[g] != 0 || s.Retired[g] != 0 {
				return ErrRecoveryReview
			}
		}
	}
	if e = a.budget(0); e != nil {
		return e
	}
	if e = a.archive(); e != nil {
		return e
	}
	for _, p := range s.Pending {
		if e = replay.Err(); e != nil {
			return e
		}
		receipt, e := a.client.Report(replay, p)
		if e != nil {
			return e
		}
		if !receipt.Charged || (receipt.Status != "recorded" && receipt.Status != "duplicate") {
			return ErrRecoveryReview
		}
	}
	if e = replay.Err(); e != nil {
		return e
	}
	next := s
	next.Retired = copyBlocked(s.Retired)
	for g, uid := range old {
		next.Retired[g] = uid
	}
	next.Blocked = nil
	next.Pending = nil
	next.Retirement = &grantRetirementEvidence{
		AwaitingSuccessor: true, Generation: s.Generation, FaultTask: r.FaultTask, PreviousDigest: r.FaultDigest,
		SourceSHA256: r.CheckpointSHA256, ReviewSHA256: r.ReviewSHA256, BatchFingerprint: fingerprint,
		Batch: append([]ReviewedGrantChange(nil), r.Grants...),
	}
	if pendingOnly {
		next.Retirement.PendingOnlyReports = len(r.Reports)
	}
	life := *s.Life
	life.Phase = "clean"
	next.Life = &life
	return a.save(next)
}

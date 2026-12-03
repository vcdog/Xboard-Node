package snell

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"
)

type BillingPendingReportRef struct {
	NodeID   int64  `json:"node_id"`
	ReportID string `json:"report_id"`
	Digest   string `json:"digest"`
}

type BillingPendingReportStatus struct {
	NodeID       int64   `json:"node_id"`
	ReportID     string  `json:"report_id"`
	Digest       string  `json:"digest"`
	Status       string  `json:"status"`
	PanelDigest  string  `json:"panel_digest"`
	Charged      bool    `json:"charged"`
	IsolatedUsers []int64 `json:"isolated_users"`
	Archived     bool    `json:"archived"`
	ReceivedAt   int64   `json:"received_at"`
}

type BillingReceiptCounts struct {
	Total          int `json:"total"`
	ChargedFull    int `json:"charged_full"`
	ChargedPartial int `json:"charged_partial"`
	IsolatedOnly   int `json:"isolated_only"`
	Observational  int `json:"observational"`
	Archived       int `json:"archived"`
}

type BillingReconciliationNode struct {
	NodeID                    int64                `json:"node_id"`
	Status                    string               `json:"status"`
	EvidenceComplete          bool                 `json:"evidence_complete"`
	EvidenceError             string               `json:"evidence_error"`
	ReceiptUpload             int64                `json:"receipt_upload"`
	ReceiptDownload           int64                `json:"receipt_download"`
	ReviewUpload              int64                `json:"review_upload"`
	ReviewDownload            int64                `json:"review_download"`
	ExpectedUpload            int64                `json:"expected_upload"`
	ExpectedDownload          int64                `json:"expected_download"`
	NativeUpload              int64                `json:"native_upload"`
	NativeDownload            int64                `json:"native_download"`
	DifferenceUpload          int64                `json:"difference_upload"`
	DifferenceDownload        int64                `json:"difference_download"`
	PendingReconciliation     int                  `json:"pending_reconciliation"`
	PendingReconciliationMonth int                 `json:"pending_reconciliation_month"`
	ReceiptCounts              BillingReceiptCounts `json:"receipt_counts"`
	ReviewDecisions            int                  `json:"review_decisions"`
	ReviewWaived               int                  `json:"review_waived"`
}

type BillingReconciliationSummary struct {
	ScopeID       int64                       `json:"scope_id"`
	Month         string                      `json:"month"`
	PeriodStart   int64                       `json:"period_start"`
	PeriodEnd     int64                       `json:"period_end"`
	Timezone      string                      `json:"timezone"`
	Status        string                      `json:"status"`
	Nodes         []BillingReconciliationNode `json:"nodes"`
	PendingReports []BillingPendingReportStatus `json:"pending_reports"`
}

type billingReconcileRequest struct {
	NodeIDs       []int64                    `json:"node_ids"`
	Month         string                     `json:"month,omitempty"`
	PendingReports []BillingPendingReportRef `json:"pending_reports,omitempty"`
}

func (c *ControlClient) BillingReconcile(ctx context.Context, ids []int64, month string, pending []BillingPendingReportRef) (BillingReconciliationSummary, error) {
	var result BillingReconciliationSummary
	bad := func() (BillingReconciliationSummary, error) {
		return BillingReconciliationSummary{}, errors.New("snell: invalid scoped billing reconciliation")
	}
	if c.scopeID <= 0 || len(ids) < 1 || len(ids) > 16 ||
		(month != "" && !billingMonthPattern.MatchString(month)) || len(pending) > 128 {
		return bad()
	}
	wanted := append([]int64(nil), ids...)
	sort.Slice(wanted, func(i, j int) bool { return wanted[i] < wanted[j] })
	for i, id := range wanted {
		if id <= 0 || (i > 0 && id == wanted[i-1]) || (c.nodeID > 0 && id != c.nodeID) {
			return bad()
		}
	}
	pendingWanted := append([]BillingPendingReportRef(nil), pending...)
	sort.Slice(pendingWanted, func(i, j int) bool {
		if pendingWanted[i].NodeID == pendingWanted[j].NodeID {
			return pendingWanted[i].ReportID < pendingWanted[j].ReportID
		}
		return pendingWanted[i].NodeID < pendingWanted[j].NodeID
	})
	seen := make(map[string]bool, len(pendingWanted))
	for _, p := range pendingWanted {
		if p.NodeID <= 0 || !containsNode(wanted, p.NodeID) ||
			!reportIDPattern.MatchString(p.ReportID) || !controlTokenPattern.MatchString(p.Digest) {
			return bad()
		}
		key := strconv.FormatInt(p.NodeID, 10) + ":" + p.ReportID
		if seen[key] {
			return bad()
		}
		seen[key] = true
	}
	request := billingReconcileRequest{NodeIDs: wanted, Month: month, PendingReports: pendingWanted}
	if err := c.post(ctx, "billing/reconcile", request, &result); err != nil {
		return BillingReconciliationSummary{}, err
	}
	if result.ScopeID != c.scopeID || !billingMonthPattern.MatchString(result.Month) ||
		(month != "" && result.Month != month) || !billingTimezonePattern.MatchString(result.Timezone) ||
		result.PeriodStart <= 0 || result.PeriodEnd <= result.PeriodStart ||
		result.PeriodEnd-result.PeriodStart < 27*86400 || result.PeriodEnd-result.PeriodStart > 32*86400 ||
		len(result.Nodes) != len(wanted) || len(result.PendingReports) != len(pendingWanted) {
		return bad()
	}
	if loc, err := time.LoadLocation(result.Timezone); err == nil {
		start, parseErr := time.ParseInLocation("2006-01", result.Month, loc)
		if parseErr != nil || start.Unix() != result.PeriodStart || start.AddDate(0, 1, 0).Unix() != result.PeriodEnd {
			return bad()
		}
	}
	overallIncomplete, overallMismatch := false, false
	for i, node := range result.Nodes {
		if node.NodeID != wanted[i] || node.Status == "" ||
			node.ReceiptUpload < 0 || node.ReceiptDownload < 0 ||
			node.ReviewUpload < 0 || node.ReviewDownload < 0 ||
			node.ExpectedUpload < 0 || node.ExpectedDownload < 0 ||
			node.NativeUpload < 0 || node.NativeDownload < 0 ||
			node.PendingReconciliation < 0 || node.PendingReconciliationMonth < 0 ||
			node.ReviewDecisions < 0 || node.ReviewWaived < 0 ||
			node.ReceiptCounts.Total < 0 || node.ReceiptCounts.ChargedFull < 0 ||
			node.ReceiptCounts.ChargedPartial < 0 || node.ReceiptCounts.IsolatedOnly < 0 ||
			node.ReceiptCounts.Observational < 0 || node.ReceiptCounts.Archived < 0 {
			return bad()
		}
		if node.ReceiptUpload > int64(1<<63-1)-node.ReviewUpload ||
			node.ReceiptDownload > int64(1<<63-1)-node.ReviewDownload ||
			node.ExpectedUpload != node.ReceiptUpload+node.ReviewUpload ||
			node.ExpectedDownload != node.ReceiptDownload+node.ReviewDownload ||
			node.DifferenceUpload != node.NativeUpload-node.ExpectedUpload ||
			node.DifferenceDownload != node.NativeDownload-node.ExpectedDownload ||
			node.ReceiptCounts.Total != node.ReceiptCounts.ChargedFull+node.ReceiptCounts.ChargedPartial+
				node.ReceiptCounts.IsolatedOnly+node.ReceiptCounts.Observational ||
			node.ReceiptCounts.Archived > node.ReceiptCounts.Total {
			return bad()
		}
		switch node.Status {
		case "balanced":
			if !node.EvidenceComplete || node.DifferenceUpload != 0 || node.DifferenceDownload != 0 {
				return bad()
			}
		case "mismatch":
			if !node.EvidenceComplete || (node.DifferenceUpload == 0 && node.DifferenceDownload == 0) {
				return bad()
			}
			overallMismatch = true
		case "incomplete":
			if node.EvidenceComplete {
				return bad()
			}
			overallIncomplete = true
		default:
			return bad()
		}
	}
	for i, p := range result.PendingReports {
		want := pendingWanted[i]
		if p.NodeID != want.NodeID || p.ReportID != want.ReportID || p.Digest != want.Digest ||
			p.ReceivedAt < 0 || !validIsolatedUserList(p.IsolatedUsers) {
			return bad()
		}
		switch p.Status {
		case "awaiting_receipt":
			if p.PanelDigest != "" || p.Charged || len(p.IsolatedUsers) != 0 || p.ReceivedAt != 0 {
				return bad()
			}
			overallIncomplete = true
		case "committed_charged":
			if p.PanelDigest != want.Digest || !p.Charged || len(p.IsolatedUsers) != 0 || p.ReceivedAt <= 0 {
				return bad()
			}
		case "committed_isolated":
			if p.PanelDigest != want.Digest || p.Charged || len(p.IsolatedUsers) == 0 || p.ReceivedAt <= 0 {
				return bad()
			}
		case "identity_conflict", "unexpected_unbilled", "evidence_incomplete":
			if p.ReceivedAt <= 0 {
				return bad()
			}
			overallIncomplete = true
		default:
			return bad()
		}
	}
	expectedStatus := "balanced"
	if overallMismatch {
		expectedStatus = "mismatch"
	}
	if overallIncomplete {
		expectedStatus = "incomplete"
	}
	if result.Status != expectedStatus {
		return bad()
	}
	return result, nil
}

func containsNode(ids []int64, id int64) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func validIsolatedUserList(ids []int64) bool {
	var last int64
	for _, id := range ids {
		if id <= last {
			return false
		}
		last = id
	}
	return true
}

package snell

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScopedBillingReconciliationAndPendingReceiptIdentity(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	reportID := strings.Repeat("b", 32)
	digest := strings.Repeat("c", 64)
	for _, bad := range []string{"", "scope", "month", "period", "delta", "pending"} {
		t.Run("response-"+bad, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v2/server/snell/native/billing/reconcile" ||
					r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
					w.WriteHeader(403)
					return
				}
				var request billingReconcileRequest
				if json.NewDecoder(r.Body).Decode(&request) != nil ||
					len(request.NodeIDs) != 1 || request.NodeIDs[0] != 11 ||
					request.Month != "2026-12" || len(request.PendingReports) != 1 ||
					request.PendingReports[0].NodeID != 11 ||
					request.PendingReports[0].ReportID != reportID ||
					request.PendingReports[0].Digest != digest {
					w.WriteHeader(400)
					return
				}
				v := BillingReconciliationSummary{
					ScopeID: 1, Month: "2026-12", PeriodStart: start.Unix(),
					PeriodEnd: start.AddDate(0, 1, 0).Unix(), Timezone: "UTC", Status: "balanced",
					Nodes: []BillingReconciliationNode{{
						NodeID: 11, Status: "balanced", EvidenceComplete: true,
						ReceiptUpload: 10, ReceiptDownload: 20,
						ExpectedUpload: 10, ExpectedDownload: 20,
						NativeUpload: 10, NativeDownload: 20,
						ReceiptCounts: BillingReceiptCounts{Total: 1, ChargedFull: 1},
					}},
					PendingReports: []BillingPendingReportStatus{{
						NodeID: 11, ReportID: reportID, Digest: digest,
						Status: "committed_charged", PanelDigest: digest,
						Charged: true, IsolatedUsers: []int64{}, ReceivedAt: start.Unix() + 10,
					}},
				}
				switch bad {
				case "scope":
					v.ScopeID = 2
				case "month":
					v.Month = "2026-11"
				case "period":
					v.PeriodEnd++
				case "delta":
					v.Nodes[0].DifferenceUpload = 1
				case "pending":
					v.PendingReports[0].PanelDigest = strings.Repeat("d", 64)
				}
				_ = json.NewEncoder(w).Encode(v)
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			client, err := NewControlClientWithRoots(srv.URL, strings.Repeat("a", 64), 1, 11, roots)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.BillingReconcile(context.Background(), []int64{11}, "2026-12",
				[]BillingPendingReportRef{{NodeID: 11, ReportID: reportID, Digest: digest}})
			if (err == nil) != (bad == "") {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if bad == "" {
				if got.Status != "balanced" || got.Nodes[0].ExpectedUpload != 10 ||
					got.PendingReports[0].Status != "committed_charged" {
					t.Fatal("missing reconciliation result", got)
				}
			}
			for _, ids := range [][]int64{{}, {12}, {11, 11}} {
				if _, err := client.BillingReconcile(context.Background(), ids, "2026-12", nil); err == nil {
					t.Fatal("invalid node selector accepted")
				}
			}
			if _, err := client.BillingReconcile(context.Background(), []int64{11}, "2026-12",
				[]BillingPendingReportRef{{NodeID: 12, ReportID: reportID, Digest: digest}}); err == nil {
				t.Fatal("pending report outside selected node accepted")
			}
		})
	}
}

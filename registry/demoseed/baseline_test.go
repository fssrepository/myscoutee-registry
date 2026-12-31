package demoseed

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
	"github.com/fssrepository/myscoutee-registry/registry/store/sqlite"
)

var errUnavailable = errors.New("demo dependency unavailable")

type demoMock struct {
	fail                                  string
	calls                                 map[string]int
	complete, settled, duplicate, wrongID bool
	token                                 string
	existing                              map[string]bool
	batches                               []protocol.BatchRequest
	revenues                              []protocol.RevenueBatchRequest
	approvals                             []service.OperatorClaimApproval
	actions                               []protocol.OperatorActionRequest
	marker                                sqlite.DemoSeedExpectedState
}

func (m *demoMock) step(op string) error {
	if m.calls == nil {
		m.calls = map[string]int{}
	}
	m.calls[op]++
	if m.fail == fmt.Sprintf("%s/%d", op, m.calls[op]) {
		return errUnavailable
	}
	return nil
}
func (m *demoMock) run(t *testing.T) (Summary, error) {
	t.Helper()
	return (baseline{m, m, "demo:myscoutee"}).seed(t.Context(), &mutableClock{seedTime})
}
func (m *demoMock) BeginDemoSeed(context.Context, string, string, string, string) (bool, error) {
	return m.complete, m.step("begin")
}
func (m *demoMock) CompleteDemoSeed(_ context.Context, _, _, _, _ string, marker sqlite.DemoSeedExpectedState) error {
	if err := m.step("complete"); err != nil {
		return err
	}
	m.complete = true
	m.marker = marker
	return nil
}
func (m *demoMock) LedgerHead(context.Context) (store.LedgerHead, error) {
	return store.LedgerHead{EntryCount: 36}, m.step("head")
}
func (m *demoMock) HasQualifiedMAU(_ context.Context, id, period string) (bool, error) {
	return m.existing[id+"/"+period], m.step("exists")
}
func (m *demoMock) VerifyState(context.Context) error                  { return m.step("verify") }
func (m *demoMock) FinalizeCompletedCheckpoints(context.Context) error { return m.step("checkpoint") }
func (m *demoMock) RegisterDeployment(context.Context, protocol.RegistrationRequest) (protocol.RegistrationResponse, error) {
	err := m.step("register")
	id := deterministicID("dep_", int64(m.calls["register"]))
	if m.wrongID {
		id = "unknown"
	}
	return protocol.RegistrationResponse{DeploymentID: id}, err
}
func (m *demoMock) SubmitBatch(_ context.Context, q protocol.BatchRequest) (protocol.BatchResponse, error) {
	m.batches = append(m.batches, q)
	return protocol.BatchResponse{}, m.step("batch")
}
func (m *demoMock) SubmitRevenueBatch(_ context.Context, q protocol.RevenueBatchRequest) (protocol.RevenueBatchResponse, error) {
	m.revenues = append(m.revenues, q)
	return protocol.RevenueBatchResponse{}, m.step("revenue")
}
func (m *demoMock) ApplyOperatorAction(_ context.Context, q protocol.OperatorActionRequest) (protocol.OperatorActionResponse, error) {
	m.actions = append(m.actions, q)
	return protocol.OperatorActionResponse{Receipt: protocol.OperatorActionReceipt{ActionID: "primary", GroupID: "group", ClientToken: m.token}}, m.step("action")
}
func (m *demoMock) ApproveOperatorClaim(_ context.Context, q service.OperatorClaimApproval) (protocol.OperatorClaimReviewResult, error) {
	m.approvals = append(m.approvals, q)
	return protocol.OperatorClaimReviewResult{}, m.step("approve")
}
func (m *demoMock) OperatorClaimForReview(context.Context, string) (protocol.OperatorClaimReviewDetail, error) {
	var detail protocol.OperatorClaimReviewDetail
	detail.ClaimActionID, detail.GroupID, detail.LegalName = "linked", "group", "Company"
	return detail, m.step("claim")
}
func (m *demoMock) PublishAnnouncement(context.Context, protocol.AnnouncementDraft) (protocol.AnnouncementPublishResult, error) {
	return protocol.AnnouncementPublishResult{}, m.step("publish")
}
func (m *demoMock) SettlementHistoryForAdmin(context.Context, store.SettlementHistoryQuery) (store.SettlementHistoryPage, error) {
	var h store.SettlementHistoryPage
	if m.settled {
		h.Items = []protocol.SettlementHistoryItem{{SettlementID: "settled"}}
	}
	return h, m.step("history")
}
func (m *demoMock) RevenueSummary(_ context.Context, period, _, _, _ string) (protocol.RevenueSummary, error) {
	var summary protocol.RevenueSummary
	if m.existing[period] {
		summary.ActiveBatchCount = 1
	}
	return summary, m.step("summary")
}
func (m *demoMock) CalculateSettlement(context.Context, string, string) (protocol.SettlementCalculationResult, error) {
	err := m.step("settle")
	m.settled = err == nil
	return protocol.SettlementCalculationResult{Duplicate: m.duplicate}, err
}

func TestSeedBaselineAndIdempotentRetry(t *testing.T) {
	m := &demoMock{}
	first, err := m.run(t)
	if err != nil || first.AlreadySeeded || first.LedgerEntries != 36 || len(first.DeploymentIDs) != 4 || m.marker.LedgerEntries != 32 || len(m.batches) != 28 || len(m.revenues) != 7 || m.calls["publish"] != 2 {
		t.Fatal(first, err, m.calls)
	}
	if len(m.actions) != 4 || m.actions[2].ClientToken != deterministicID("opc_", 1) || len(m.approvals) != 2 || m.approvals[1].ClaimActionID != "linked" {
		t.Fatal("missing linked operator approval")
	}
	for i, id := range first.DeploymentIDs {
		if id != deterministicID("dep_", int64(i+1)) {
			t.Fatal(id)
		}
		for j, q := range m.batches[i*7 : i*7+7] {
			if q.DeploymentID != id || q.Signature == "" || q.RegistryScope != first.RegistryScope || j > 0 && q.Period != qmauPeriods[j-1] {
				t.Fatal(i, j, q)
			}
		}
	}
	again, err := m.run(t)
	if err != nil || !again.AlreadySeeded || again.LedgerEntries != first.LedgerEntries || m.calls["settle"] != 1 || m.calls["register"] != 4 || len(m.revenues) != 7 {
		t.Fatal(again, err, m.calls)
	}
}

func TestSeedFailureStopsAtFirstUnacknowledgedOperation(t *testing.T) {
	for _, fail := range []string{"begin/1", "register/3", "batch/1", "batch/4", "revenue/2", "action/1", "action/2", "action/3", "action/4", "approve/1", "approve/2", "claim/1", "publish/2", "checkpoint/1", "verify/1", "complete/1", "history/1", "summary/2", "revenue/6", "settle/1", "verify/2", "head/1"} {
		t.Run(fail, func(t *testing.T) {
			m := &demoMock{fail: fail}
			if _, err := m.run(t); !errors.Is(err, errUnavailable) {
				t.Fatal(fail, err)
			}
			if !m.complete && m.calls["history"] > 0 {
				t.Fatal("attempted settlement before marker was committed")
			}
		})
	}
	for name, m := range map[string]*demoMock{"conflicting deployment": {wrongID: true}, "wrong code": {token: "wrong"}, "duplicate": {duplicate: true}, "settlement after resume": {complete: true, fail: "settle/1"}, "audit": {complete: true, fail: "verify/1"}, "head": {complete: true, settled: true, fail: "head/1"}} {
		t.Run(name, func(t *testing.T) {
			if _, err := m.run(t); err == nil {
				t.Fatal("accepted invalid seed")
			}
		})
	}
}

func TestSeedResumesAfterMarkerBeforeSettlement(t *testing.T) {
	m := &demoMock{fail: "settle/1"}
	if _, err := m.run(t); !errors.Is(err, errUnavailable) || !m.complete || m.settled {
		t.Fatal(err)
	}
	m.existing = map[string]bool{"2025-10-31": true, "2026-01-31": true, "2026-06-30": true}
	result, err := m.run(t)
	if err != nil || !result.AlreadySeeded || !m.settled || len(m.revenues) != 7 || len(m.batches) != 28 || m.calls["settle"] != 2 {
		t.Fatal("incomplete settlement or repeated revenue", err, m.calls)
	}
}

func TestRefreshAppendsOnlyMissingClosedPeriods(t *testing.T) {
	now := time.Date(2027, 2, 3, 12, 0, 0, 0, time.UTC)
	m := &demoMock{complete: true, settled: true, existing: map[string]bool{deterministicID("dep_", 1) + "/2027-01": true}}
	result, err := (baseline{m, m, "demo:myscoutee"}).refresh(t.Context(), now)
	if err != nil || result.ThroughPeriod != "2027-01" || result.AddedSnapshots != 23 || len(m.batches) != 23 || m.calls["exists"] != 24 {
		t.Fatal(result, err, m.calls)
	}
	for _, q := range m.batches {
		if q.Period < "2026-08" || q.Period > "2027-01" || q.Timestamp != now.Format(time.RFC3339) || m.existing[q.DeploymentID+"/"+q.Period] {
			t.Fatal(q)
		}
	}
	for _, fail := range []string{"begin/1", "history/1", "exists/5", "batch/3", "verify/1", "incomplete"} {
		m := &demoMock{complete: fail != "incomplete", settled: true, fail: fail}
		if _, err := (baseline{m, m, "demo:myscoutee"}).refresh(t.Context(), now); err == nil {
			t.Fatal(fail)
		}
	}
}

func TestRegistrationStopsBeforeSendingAnUnencodableKey(t *testing.T) {
	mock := &demoMock{}
	got, err := seedDeployments(t.Context(), mock, "scope", func(ed25519.PublicKey) (string, []byte, error) { return "", nil, errUnavailable })
	if !errors.Is(err, errUnavailable) || got != nil || len(mock.calls) != 0 {
		t.Fatal(got, err, mock.calls)
	}
}

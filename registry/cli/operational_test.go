package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/app"
	"github.com/fssrepository/myscoutee-registry/registry/config"
	"github.com/fssrepository/myscoutee-registry/registry/demoseed"
	"github.com/fssrepository/myscoutee-registry/registry/globalidentity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func assertExitLifecycleCLIErrorContains(
	t *testing.T,
	runner func([]string, io.Writer) error,
	args []string,
	want string,
) {
	t.Helper()
	var output bytes.Buffer
	err := runner(args, &output)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf(
			"lifecycle CLI error for %v = %v, want substring %q; output=%s",
			args,
			err,
			want,
			output.String(),
		)
	}
}

func TestCommandRejectsInvalidQueries(t *testing.T) {
	f := newExitLifecycleFixture(t)
	reviews := reviewCommands(func(op func(context.Context, reviewService) error) error { return op(t.Context(), f.svc) })
	for _, tc := range []struct {
		run          func([]string, io.Writer) error
		args, reason string
	}{
		{reviews.runFlagRegistryCase, "--subject-type bad --subject-id bad --category bad --severity bad --reference case --actor-id reviewer --idempotency-key case-001", "flag registry case"},
		{reviews.runClearRegistryCase, "--case-id bad --reference case --actor-id reviewer --idempotency-key case-001", "clear registry case"},
		{reviews.runApproveOperatorClaim, "--deployment-id bad --claim-action-id bad --group-id bad --legal-name company --reviewer-id reviewer --review-reference case --idempotency-key case-001", "approve operator claim"},
		{f.runDecideOwnershipTransfer, "--transfer-id bad --decision approve --effective-date 2026-07-26 --manager-id manager --reference case --idempotency-key case-001", "decide ownership transfer"},
		{f.runRevenue, "--period invalid --currency EUR", "query revenue"},
		{f.runCalculateSettlement, "--period invalid --currency EUR", "calculate settlement"},
		{f.runSettlements, "--deployment-id invalid", "query settlements"},
		{reviews.runLeaderboard, "--limit -1", "query leaderboard"},
		{reviews.runLeaderboard, "--group-id bad", "query group leaderboard"},
		{reviews.runListOperatorClaims, "--limit -1", "list operator claims"},
		{reviews.runShowOperatorClaim, "--deployment-id bad", "show operator claim"},
		{reviews.runListRegistryCases, "--limit -1", "list registry cases"},
		{reviews.runShowRegistryCase, "--case-id bad", "show registry case"},
		{f.runListExitReviews, "--limit -1", "list exit reviews"},
		{f.runShowExitReview, "--review-id bad", "show exit review"},
		{f.runListOwnershipTransfers, "--limit -1", "list ownership transfers"},
		{f.runShowOwnershipTransfer, "--transfer-id bad", "show ownership transfer"},
		{f.runListExitAllocations, "--limit -1", "list final exit allocations"},
		{f.runShowExitAllocation, "--allocation-id bad", "show final exit allocation"},
	} {
		t.Run(tc.reason, func(t *testing.T) { assertExitLifecycleCLIErrorContains(t, tc.run, strings.Fields(tc.args), tc.reason) })
	}
}

func TestComponentRegistryCommandStartupFailures(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	logger := slog.New(slog.DiscardHandler)
	if err := runHealthcheck(); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
		t.Fatal(err)
	}
	if err := runRotateGlobalIdentityKey(nil, io.Discard, logger); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
		t.Fatal(err)
	}
	if err := runRotateGlobalIdentityKey([]string{"extra"}, io.Discard, logger); err == nil || !strings.Contains(err.Error(), "positional") {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_SCOPE", "example:startup")
	t.Setenv("REGISTRY_DEMO_SEED", "false")
	t.Setenv("REGISTRY_HEALTHCHECK_URL", "://")
	if err := runHealthcheck(); err == nil || !strings.Contains(err.Error(), "build health-check") {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "identity.pem")
	t.Setenv("REGISTRY_SIGNING_KEY_PATH", key)
	t.Setenv("REGISTRY_DATABASE_PATH", filepath.Join(dir, "registry.db"))
	t.Setenv("REGISTRY_GLOBAL_IDENTITY_VOPRF_KEYRING_PATH", filepath.Join(dir, "keys.json"))
	t.Setenv("REGISTRY_GENERATE_SIGNING_KEY", "true")
	if err := runInitialize(logger); err == nil || !strings.Contains(err.Error(), "REGISTRY_GENERATE_SIGNING_KEY=false") {
		t.Fatal(err)
	}
	if err := runDemoServer(logger); err == nil || !strings.Contains(err.Error(), "REGISTRY_DEMO_SEED=true") {
		t.Fatal(err)
	}
	if err := runRotateGlobalIdentityKey(nil, io.Discard, logger); err == nil || !strings.Contains(err.Error(), "verify registry") {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("unexpected state", entries, err)
	}
	t.Setenv("REGISTRY_GENERATE_SIGNING_KEY", "false")
	// The parent path is a file, so opening the registry must fail before
	// any database connection or listener can be created.
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_DATABASE_PATH", filepath.Join(blocked, "state.db"))
	if err := runServer(logger); err == nil || !strings.Contains(err.Error(), "bootstrap registry") {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	provision := func(ctx context.Context, got config.Config, options app.Options) (string, error) {
		if _, ok := ctx.Deadline(); !ok || got.SigningKeyPath != key || got.GenerateSigningKey || options.Logger != log {
			t.Fatal("invalid provisioning request")
		}
		return "provisioned-key", nil
	}
	if err := initialize(cfg, log, provision); err != nil || !strings.Contains(out.String(), "registry_key_id=provisioned-key") {
		t.Fatal(err, out.String())
	}
	f := newExitLifecycleFixture(t)
	fault := errors.New("cannot listen")
	if err := serveHTTP(t.Context(), cfg, logger, f.svc, func(string, string) (net.Listener, error) { return nil, fault }); !errors.Is(err, fault) || !strings.Contains(err.Error(), "listen on") {
		t.Fatal(err)
	}

}

func TestPublicationRejectsInvalidFilesAndOutput(t *testing.T) {
	for _, args := range [][]string{nil, {"--bad"}, {"--file", "-", "extra"}, {"--file", filepath.Join(t.TempDir(), "absent")}} {
		if err := runPublishAnnouncement(args, strings.NewReader("{}"), io.Discard); err == nil {
			t.Error("accepted", args)
		}
	}
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	if err := runPublishAnnouncement([]string{"--file", "-"}, strings.NewReader("{}"), io.Discard); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
		t.Error(err)
	}
	var out bytes.Buffer
	if err := writeCLIJSON(&out, make(chan int)); err == nil || !strings.Contains(err.Error(), "write JSON result") {
		t.Fatal(err)
	}
	if err := runPublishAnnouncement([]string{"--file", "-"}, strings.NewReader(""), io.Discard); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestOperationalChecksAfterSettlement(t *testing.T) {
	f := newExitLifecycleFixture(t)
	today, err := time.Parse(time.DateOnly, f.effectiveDate)
	if err != nil {
		t.Fatal(err)
	}
	period := time.Date(today.Year(), today.Month()-1, 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly)
	summary := runExitLifecycleCLI[protocol.RevenueSummary](t, f.runRevenue, []string{"--period", period, "--currency", "EUR", "--deployment-id", f.source.deploymentID})
	if summary.CurrencyCode != "EUR" || summary.DeploymentID != f.source.deploymentID || summary.Period != period || summary.NetMinor != 200000 || summary.ActiveBatchCount != 1 {
		t.Fatalf("revenue: %+v", summary)
	}
	before := f.svc.FullVerificationRuns()
	args := []string{"--deployment-id", f.source.deploymentID, "--claim-action-id", f.source.claimActionID, "--group-id", f.source.groupID, "--legal-name", f.source.legalName, "--actor-id", "registry-review", "--decision-reference", "case:eligibility", "--idempotency-key", "suspend_test_001", "--reason-code", "review"}
	// A separate CLI invocation audits its own service. Only the revision
	// change should be visible to the reader that already loaded the ledger.
	writer := newExitLifecycleFixture(t)
	suspended := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, writer.runSuspendOperatorClaim, args)
	if suspended.Receipt.EligibilityIndex != 1 {
		t.Fatal("missing initial suspension")
	}
	f.db.revision++
	if _, err := f.svc.RevenueSummary(t.Context(), period, "EUR", f.source.deploymentID, ""); err != nil {
		t.Fatal(err)
	}
	if f.db.boundaries != 2 || f.svc.FullVerificationRuns() != before {
		t.Fatalf("boundary checks %d, full audits %d -> %d", f.db.boundaries, before, f.svc.FullVerificationRuns())
	}
}

func TestServerStopsCheckpointWorkerBeforeStoreClose(t *testing.T) {
	failed := errors.New("mock transport failed")
	cfg := config.Config{CheckpointInterval: time.Hour, ShutdownTimeout: time.Minute}
	for _, tc := range []struct {
		name                        string
		cancel                      bool
		serveErr, shutdownErr, want error
	}{
		{"listener error", false, failed, nil, failed},
		{"closed", false, http.ErrServerClosed, nil, nil},
		{"shutdown", true, http.ErrServerClosed, nil, nil},
		{"clean", true, nil, nil, nil},
		{"interrupted", true, failed, nil, failed},
		{"shutdown error", true, http.ErrServerClosed, failed, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started, workerDone, shutdown := make(chan struct{}), make(chan struct{}), make(chan struct{})
			checkpoints := func(ctx context.Context, d time.Duration) {
				if d != cfg.CheckpointInterval {
					t.Error("wrong checkpoint interval")
				}
				close(started)
				<-ctx.Done()
				close(workerDone)
			}
			serve := func() error {
				<-started
				if tc.cancel {
					cancel()
					<-shutdown
				}
				return tc.serveErr
			}
			stop := func(ctx context.Context) error {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Error("shutdown needs a fresh deadline")
				}
				close(shutdown)
				return tc.shutdownErr
			}
			err := runServerTasks(ctx, cfg, slog.New(slog.DiscardHandler), checkpoints, serve, stop)
			if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			select {
			case <-workerDone:
			default:
				t.Fatal("worker still using store")
			}
			select {
			case <-shutdown:
				if !tc.cancel {
					t.Fatal("unexpected shutdown")
				}
			default:
				if tc.cancel {
					t.Fatal("missing shutdown")
				}
			}
		})
	}
}

func TestRegistryQueryCommands(t *testing.T) {
	f := newExitLifecycleFixture(t)
	for _, tc := range []struct {
		name        string
		run         func([]string, io.Writer) error
		args, field string
		want        any
	}{
		{"inclusion", f.runMerkleProof, "--ledger-index 1 --tree-size 1", "ledger_index", float64(1)},
		{"consistency", f.runMerkleConsistency, "--old-tree-size 0 --new-tree-size 0", "old_tree_size", float64(0)},
		{"dedup", f.runGlobalIdentityDedup, "--period 2026-06", "period", "2026-06"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			args := strings.Fields(tc.args)
			failure := errors.New("store unavailable")
			f.db.nextErr = failure
			if err := tc.run(args, &out); !errors.Is(err, failure) || out.Len() != 0 {
				t.Fatal(out.String(), err)
			}
			if err := tc.run(args, &out); err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result[tc.field] != tc.want {
				t.Fatal(result, err)
			}
		})
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func TestRotateGlobalIdentityKey(t *testing.T) {
	fault := errors.New("rotation fault")
	for _, fail := range []string{"verify", "close verified", "rotate", "persist", "close persisted", ""} {
		t.Run("fail "+fail, func(t *testing.T) {
			steps := []string{"verify", "close verified", "rotate", "persist", "close persisted"}
			step := func(name string) error {
				if len(steps) == 0 || steps[0] != name {
					t.Fatalf("unexpected %s, remaining %v", name, steps)
				}
				steps = steps[1:]
				if name == fail {
					steps = nil
					return fault
				}
				return nil
			}
			rotated := false
			open := func() (io.Closer, error) {
				start, finish := "verify", "close verified"
				if rotated {
					start, finish = "persist", "close persisted"
				}
				return closeFunc(func() error { return step(finish) }), step(start)
			}
			rotate := func(path string, now func() time.Time) (globalidentity.PublicKey, error) {
				if path != "keys.json" || now != nil {
					t.Fatal(path)
				}
				rotated = true
				return globalidentity.PublicKey{Version: 3, Suite: "suite", PublicKey: []byte("key"), ActivatedAt: "time"}, step("rotate")
			}
			var buf bytes.Buffer
			err := rotateGlobalIdentityKey(&buf, open, "keys.json", rotate)
			if len(steps) != 0 {
				t.Fatal(steps)
			}
			if fail != "" {
				if !errors.Is(err, fault) || buf.Len() != 0 {
					t.Fatal(err, buf.String())
				}
				return
			}
			var out globalIdentityKeyRotationOutput
			if err != nil || json.Unmarshal(buf.Bytes(), &out) != nil || out != (globalIdentityKeyRotationOutput{3, "suite", "a2V5", "time", true}) {
				t.Fatal(err, buf.String())
			}
		})
	}
}

func (s *lifecycleStore) AppendAnnouncement(_ context.Context, in store.AnnouncementInput, _ store.AnnouncementSigner) (protocol.AnnouncementEntry, bool, error) {
	return protocol.AnnouncementEntry{PublicationID: in.PublicationID}, false, s.failure()
}

func TestPublicationReportsOnlyVerifiedResult(t *testing.T) {
	f := newExitLifecycleFixture(t)
	draft := protocol.AnnouncementDraft{ProtocolVersion: protocol.Version, PublicationID: "publication_cli_test_0001", Kind: protocol.AnnouncementKindGeneral, Severity: protocol.AnnouncementSeverityNotice, PublishedAt: "2026-07-28T11:00:00Z", TitleKey: "operator.notice.title", BodyKey: "operator.notice.body"}
	result, err := f.publishLocal(draft)
	if err != nil || result.Announcement.PublicationID != draft.PublicationID {
		t.Fatal(result, err)
	}
	f.db.nextErr = store.ErrAnnouncementConflict
	if _, err := f.publishLocal(draft); err == nil || !strings.Contains(err.Error(), "publication_id") {
		t.Fatal(err)
	}
	f.db.auditErr = errors.New("failed audit")
	if result, err := f.publishLocal(draft); err == nil || !strings.Contains(err.Error(), "verify registry after") || result.Announcement.PublicationID != "" {
		t.Fatal(result, err)
	}
}

func TestProofFileDecodeAndSettlementAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proof.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runVerifyMerkleProof([]string{"--file", path}, nil, io.Discard); err == nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	f := newExitLifecycleFixture(t)
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.db.auditErr = store.ErrInconsistentState
	assertExitLifecycleCLIErrorContains(t, f.runCalculateSettlement, []string{"--period", "2026-06", "--currency", "EUR"}, "verify registry after settlement")
}

func TestDemoStartup(t *testing.T) {
	fault := errors.New("startup fault")
	for _, failure := range []string{"refresh", "serve"} {
		t.Run(failure, func(t *testing.T) {
			var out bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&out, nil))
			cfg := config.Config{RegistryScope: "example:demo"}
			var seedCtx context.Context
			seed := func(ctx context.Context, got config.Config, log *slog.Logger) (demoseed.Summary, error) {
				if _, ok := ctx.Deadline(); !ok || got.RegistryScope != cfg.RegistryScope || log != logger {
					t.Fatal("unexpected demo seed config")
				}
				seedCtx = ctx
				return demoseed.Summary{RegistryScope: got.RegistryScope, LedgerEntries: 17}, nil
			}
			refresh := func(ctx context.Context, got config.Config, log *slog.Logger, now time.Time) (demoseed.RefreshSummary, error) {
				if ctx != seedCtx || ctx.Err() != nil || now.IsZero() || got.RegistryScope != cfg.RegistryScope || log != logger {
					t.Fatal("unexpected demo refresh config")
				}
				if failure == "refresh" {
					return demoseed.RefreshSummary{}, fault
				}
				return demoseed.RefreshSummary{AddedSnapshots: 5}, nil
			}
			serve := func(log *slog.Logger, got config.Config) error {
				if failure != "serve" || log != logger || got.RegistryScope != cfg.RegistryScope || seedCtx.Err() == nil {
					t.Fatal("unexpected demo server start")
				}
				return fault
			}
			err := startDemo(logger, cfg, seed, refresh, serve)
			if !errors.Is(err, fault) || seedCtx.Err() == nil {
				t.Fatal(err)
			}
			if failure == "refresh" {
				if out.Len() != 0 || !strings.Contains(err.Error(), "refresh isolated demo") {
					t.Fatal(err, out.String())
				}
			} else if !strings.Contains(out.String(), "qmau_snapshots_added=5") || !strings.Contains(out.String(), "ledger_entries=17") {
				t.Fatal(out.String())
			}
		})
	}
}

type failedListener struct {
	err    error
	closed int
}

func (l *failedListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *failedListener) Close() error              { l.closed++; return nil }
func (l *failedListener) Addr() net.Addr            { return &net.TCPAddr{Port: 8172} }

func (*lifecycleStore) FinalizeCompletedCheckpoints(context.Context, time.Time, string, string, store.CheckpointSigner) ([]store.CheckpointRecord, error) {
	return nil, nil
}

func TestServeHTTPReportsAcceptFailureAndClosesListenerOnce(t *testing.T) {
	f := newExitLifecycleFixture(t)
	var out bytes.Buffer
	l := &failedListener{err: errors.New("accept failed")}
	cfg := config.Config{ListenAddress: ":8172", CheckpointInterval: time.Hour}
	err := serveHTTP(t.Context(), cfg, slog.New(slog.NewTextHandler(&out, nil)), f.svc, func(network, addr string) (net.Listener, error) {
		if network != "tcp" || addr != cfg.ListenAddress {
			t.Fatal(network, addr)
		}
		return l, nil
	})
	if !errors.Is(err, l.err) || l.closed != 1 || !strings.Contains(out.String(), f.key.KeyID()) {
		t.Fatal(err, l.closed, out.String())
	}
}

type cliRuntimeStore struct {
	app.RuntimeStore
	closes int
}

func (s *cliRuntimeStore) Close() error { s.closes++; return nil }

func TestRegistryCommandLifecycle(t *testing.T) {
	f := newExitLifecycleFixture(t)
	fault := errors.New("operation failed")
	db := &cliRuntimeStore{}
	cfg := config.Config{RegistryScope: "example:cli"}
	open := func(ctx context.Context, got config.Config, o app.Options) (*app.Runtime, error) {
		if got.RegistryScope != cfg.RegistryScope {
			t.Fatal(got)
		}
		return &app.Runtime{Store: db, Service: f.svc}, nil
	}
	commands := registryCommands(func(op func(context.Context, *service.Service) error) error { return runLocal(cfg, open, op) })
	err := commands.review(func(ctx context.Context, s reviewService) error {
		if _, ok := ctx.Deadline(); !ok || s != f.svc {
			t.Fatal("missing deadline or wrong service")
		}
		return fault
	})
	if !errors.Is(err, fault) || db.closes != 1 {
		t.Fatal(db.closes, err)
	}
	if err := serveRuntime(t.Context(), cfg, slog.Default(), open, func(string, string) (net.Listener, error) { return nil, fault }); !errors.Is(err, fault) || db.closes != 2 {
		t.Fatal(db.closes, err)
	}
	missing := func(context.Context, config.Config, app.Options) (*app.Runtime, error) { return nil, fault }
	if err := runLocal(cfg, missing, nil); !errors.Is(err, fault) {
		t.Fatal(err)
	}
}

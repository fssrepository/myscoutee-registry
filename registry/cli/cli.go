package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/announcementfile"
	"github.com/fssrepository/myscoutee-registry/registry/app"
	"github.com/fssrepository/myscoutee-registry/registry/buildinfo"
	"github.com/fssrepository/myscoutee-registry/registry/config"
	"github.com/fssrepository/myscoutee-registry/registry/demoseed"
	"github.com/fssrepository/myscoutee-registry/registry/httpapi"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
)

type registryCommands func(func(context.Context, *service.Service) error) error

// Main runs the registry command and exits with status 1 on failure.
func Main() {
	runCLI(os.Args, os.Stdin, os.Stdout, os.Exit)
}

func runCLI(args []string, stdin io.Reader, stdout io.Writer, exit func(int)) {
	logger := slog.New(slog.NewJSONHandler(stdout, nil))
	if err := dispatch(args, stdin, stdout, logger); err != nil {
		logger.Error("registry stopped", "error", err)
		exit(1)
	}
}

func dispatch(args []string, stdin io.Reader, stdout io.Writer, logger *slog.Logger) error {
	if len(args) <= 1 {
		return runServer(logger)
	}
	if len(args) == 2 {
		switch args[1] {
		case "version":
			return runVersion(stdout)
		case "healthcheck":
			return runHealthcheck()
		case "initialize":
			return runInitialize(logger)
		case "start-demo":
			return runDemoServer(logger)
		}
	}
	commands := registryCommands(withRegistryService)
	reviews := reviewCommands(localReviews)
	switch args[1] {
	case "publish-announcement":
		return runPublishAnnouncement(
			args[2:],
			stdin,
			stdout,
		)
	case "list-operator-claims":
		return reviews.runListOperatorClaims(args[2:], stdout)
	case "show-operator-claim":
		return reviews.runShowOperatorClaim(args[2:], stdout)
	case "approve-operator-claim":
		return reviews.runApproveOperatorClaim(args[2:], stdout)
	case "reject-operator-claim":
		return reviews.runRejectOperatorClaim(args[2:], stdout)
	case "suspend-operator-claim":
		return commands.runSuspendOperatorClaim(args[2:], stdout)
	case "reinstate-operator-claim":
		return commands.runReinstateOperatorClaim(args[2:], stdout)
	case "list-registry-cases":
		return reviews.runListRegistryCases(args[2:], stdout)
	case "show-registry-case":
		return reviews.runShowRegistryCase(args[2:], stdout)
	case "flag-registry-case":
		return reviews.runFlagRegistryCase(args[2:], stdout)
	case "clear-registry-case":
		return reviews.runClearRegistryCase(args[2:], stdout)
	case "freeze-exit-review":
		return commands.runFreezeExitReview(args[2:], stdout)
	case "decide-exit-review":
		return commands.runDecideExitReview(args[2:], stdout)
	case "dispute-exit-review":
		return commands.runDisputeExitReview(args[2:], stdout)
	case "withdraw-exit-review":
		return commands.runWithdrawExitReview(args[2:], stdout)
	case "list-exit-reviews":
		return commands.runListExitReviews(args[2:], stdout)
	case "show-exit-review":
		return commands.runShowExitReview(args[2:], stdout)
	case "prepare-ownership-transfer":
		return commands.runPrepareOwnershipTransfer(args[2:], stdout)
	case "decide-ownership-transfer":
		return commands.runDecideOwnershipTransfer(args[2:], stdout)
	case "cancel-ownership-transfer":
		return commands.runCancelOwnershipTransfer(args[2:], stdout)
	case "complete-ownership-transfer":
		return commands.runCompleteOwnershipTransfer(args[2:], stdout)
	case "list-ownership-transfers":
		return commands.runListOwnershipTransfers(args[2:], stdout)
	case "show-ownership-transfer":
		return commands.runShowOwnershipTransfer(args[2:], stdout)
	case "create-exit-allocation":
		return commands.runCreateExitAllocation(args[2:], stdout)
	case "verify-exit-allocation":
		return commands.runVerifyExitAllocation(args[2:], stdout)
	case "list-exit-allocations":
		return commands.runListExitAllocations(args[2:], stdout)
	case "show-exit-allocation":
		return commands.runShowExitAllocation(args[2:], stdout)
	case "leaderboard":
		return reviews.runLeaderboard(args[2:], stdout)
	case "revenue":
		return commands.runRevenue(args[2:], stdout)
	case "global-identity-dedup":
		return commands.runGlobalIdentityDedup(args[2:], stdout)
	case "rotate-global-identity-key":
		return runRotateGlobalIdentityKey(
			args[2:],
			stdout,
			logger,
		)
	case "calculate-settlement":
		return commands.runCalculateSettlement(args[2:], stdout)
	case "settlements":
		return commands.runSettlements(args[2:], stdout)
	case "merkle-proof":
		return commands.runMerkleProof(args[2:], stdout)
	case "merkle-consistency":
		return commands.runMerkleConsistency(args[2:], stdout)
	case "verify-merkle-proof":
		return runVerifyMerkleProof(args[2:], stdin, stdout)
	case "verify-merkle-consistency":
		return runVerifyMerkleConsistency(args[2:], stdin, stdout)
	default:
		return fmt.Errorf(
			"usage: %s [version|healthcheck|initialize|start-demo|publish-announcement|list-operator-claims|show-operator-claim|approve-operator-claim|reject-operator-claim|suspend-operator-claim|reinstate-operator-claim|list-registry-cases|show-registry-case|flag-registry-case|clear-registry-case|freeze-exit-review|decide-exit-review|dispute-exit-review|withdraw-exit-review|list-exit-reviews|show-exit-review|prepare-ownership-transfer|decide-ownership-transfer|cancel-ownership-transfer|complete-ownership-transfer|list-ownership-transfers|show-ownership-transfer|create-exit-allocation|verify-exit-allocation|list-exit-allocations|show-exit-allocation|leaderboard|revenue|global-identity-dedup|rotate-global-identity-key|calculate-settlement|settlements|merkle-proof|merkle-consistency|verify-merkle-proof|verify-merkle-consistency]",
			args[0],
		)
	}
}

func runVersion(stdout io.Writer) error {
	return json.NewEncoder(stdout).Encode(struct {
		Service         string `json:"service"`
		Version         string `json:"version"`
		ProtocolVersion string `json:"protocol_version"`
	}{
		Service:         buildinfo.Service,
		Version:         buildinfo.Version,
		ProtocolVersion: protocol.Version,
	})
}

func (commands registryCommands) runRevenue(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("revenue", flag.ContinueOnError)
	flags.SetOutput(stdout)
	period := flags.String(
		"period",
		"",
		"exact original revenue UTC day in YYYY-MM-DD",
	)
	currency := flags.String(
		"currency",
		"",
		"one supported uppercase ISO-4217 settlement currency",
	)
	deploymentID := flags.String(
		"deployment-id",
		"",
		"optional exact deployment ID breakdown",
	)
	groupID := flags.String(
		"group-id",
		"",
		"optional current claimed operator group breakdown",
	)
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry revenue --period YYYY-MM-DD --currency CODE [--deployment-id ID|--group-id ID]",
		)
		fmt.Fprintln(
			stdout,
			"Reads immutable active revenue rows from the local registry database. Currencies are never combined.",
		)
		fmt.Fprintln(
			stdout,
			"network_commission_pool_minor is the registry-wide period/currency floor(overall active commission basis × 500 / 10000), even for a filtered breakdown.",
		)
		flags.PrintDefaults()
	}
	help, err := parseCLIFlags(flags, args)
	if err != nil {
		return err
	}
	if help {
		return nil
	}
	if *period == "" || *currency == "" {
		flags.Usage()
		return errors.New("revenue requires --period and --currency")
	}
	if *deploymentID != "" && *groupID != "" {
		return errors.New(
			"revenue --deployment-id and --group-id are mutually exclusive",
		)
	}
	return commands(func(
		ctx context.Context,
		registryService *service.Service,
	) error {
		summary, err := registryService.RevenueSummary(
			ctx,
			*period,
			*currency,
			*deploymentID,
			*groupID,
		)
		if err != nil {
			return fmt.Errorf("query revenue: %w", err)
		}
		return writeCLIJSON(stdout, summary)
	})
}

func (run reviewCommands) runListOperatorClaims(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("list-operator-claims", flag.ContinueOnError)
	flags.SetOutput(stdout)
	status := flags.String(
		"status",
		"PENDING_REVIEW",
		"PENDING_REVIEW, APPROVED, REJECTED, or WITHDRAWN",
	)
	limit := flags.Int("limit", 50, "number of summary rows (1-200)")
	afterDeploymentID := flags.String(
		"after-deployment-id",
		"",
		"exclusive deployment cursor copied from next_deployment_id",
	)
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry list-operator-claims [--status STATUS] [--limit N] [--after-deployment-id DEPLOYMENT_ID]",
		)
		fmt.Fprintln(stdout, "Outputs review-safe summaries only; pagination cursors are opaque.")
		flags.PrintDefaults()
	}
	help, err := parseCLIFlags(flags, args)
	if err != nil {
		return err
	}
	if help {
		return nil
	}
	return run(func(
		ctx context.Context,
		registryService reviewService,
	) error {
		page, err := registryService.OperatorClaimsForReview(
			ctx,
			*status,
			*limit,
			*afterDeploymentID,
		)
		if err != nil {
			return fmt.Errorf("list operator claims: %w", err)
		}
		return writeCLIJSON(stdout, page)
	})
}

func (run reviewCommands) runShowOperatorClaim(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("show-operator-claim", flag.ContinueOnError)
	flags.SetOutput(stdout)
	deploymentID := flags.String("deployment-id", "", "exact deployment ID")
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry show-operator-claim --deployment-id DEPLOYMENT_ID",
		)
		fmt.Fprintln(
			stdout,
			"WARNING: output contains private address and verification-contact data; do not send it to shared logs.",
		)
		flags.PrintDefaults()
	}
	help, err := parseCLIFlags(flags, args)
	if err != nil {
		return err
	}
	if help {
		return nil
	}
	if *deploymentID == "" {
		flags.Usage()
		return errors.New("show-operator-claim requires --deployment-id")
	}
	return run(func(
		ctx context.Context,
		registryService reviewService,
	) error {
		detail, err := registryService.OperatorClaimForReview(ctx, *deploymentID)
		if err != nil {
			return fmt.Errorf("show operator claim: %w", err)
		}
		return writeCLIJSON(stdout, detail)
	})
}

func (run reviewCommands) runApproveOperatorClaim(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("approve-operator-claim", flag.ContinueOnError)
	flags.SetOutput(stdout)
	deploymentID := flags.String("deployment-id", "", "exact deployment ID from show")
	claimActionID := flags.String("claim-action-id", "", "exact current claim action ID from show")
	groupID := flags.String("group-id", "", "exact operator group ID from show")
	legalName := flags.String("legal-name", "", "exact legal name from show")
	reviewerID := flags.String(
		"reviewer-id",
		"",
		"bounded non-empty legal audit actor identifier",
	)
	reviewReference := flags.String(
		"review-reference",
		"",
		"bounded non-empty external review/case reference",
	)
	idempotencyKey := flags.String(
		"idempotency-key",
		"",
		"8-128 character printable ASCII retry key",
	)
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry approve-operator-claim --deployment-id ID --claim-action-id ID --group-id ID --legal-name NAME --reviewer-id ID --review-reference REF --idempotency-key KEY",
		)
		fmt.Fprintln(
			stdout,
			"All claim identity fields must be copied from show-operator-claim; stale targets fail closed.",
		)
		flags.PrintDefaults()
	}
	help, err := parseCLIFlags(flags, args)
	if err != nil {
		return err
	}
	if help {
		return nil
	}
	if *deploymentID == "" ||
		*claimActionID == "" ||
		*groupID == "" ||
		*legalName == "" ||
		*reviewerID == "" ||
		*reviewReference == "" ||
		*idempotencyKey == "" {
		flags.Usage()
		return errors.New("approve-operator-claim requires every documented argument")
	}
	return run(func(
		ctx context.Context,
		registryService reviewService,
	) error {
		result, err := registryService.ApproveOperatorClaim(
			ctx,
			service.OperatorClaimApproval{
				DeploymentID:    *deploymentID,
				ClaimActionID:   *claimActionID,
				GroupID:         *groupID,
				LegalName:       *legalName,
				ReviewerID:      *reviewerID,
				ReviewReference: *reviewReference,
				IdempotencyKey:  *idempotencyKey,
			},
		)
		if err != nil {
			return fmt.Errorf("approve operator claim: %w", err)
		}
		return writeCLIJSON(stdout, result)
	})
}

func (run reviewCommands) runLeaderboard(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("leaderboard", flag.ContinueOnError)
	flags.SetOutput(stdout)
	view := flags.String("view", "claimed", "founder, claimed, or unclaimed")
	groupID := flags.String(
		"group-id",
		"",
		"return deployments for this group instead of leaderboard rows",
	)
	throughPeriod := flags.String(
		"through-period",
		"",
		"completed UTC month in YYYY-MM format",
	)
	limit := flags.Int("limit", 20, "page size (1-100)")
	cursor := flags.String("cursor", "", "opaque next_cursor from the previous JSON page")
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry leaderboard [--view VIEW|--group-id GROUP_ID] [--through-period YYYY-MM] [--limit N] [--cursor OPAQUE]",
		)
		fmt.Fprintln(stdout, "Outputs the same signed snapshot/page shape as the HTTP leaderboard API.")
		flags.PrintDefaults()
	}
	help, err := parseCLIFlags(flags, args)
	if err != nil {
		return err
	}
	if help {
		return nil
	}
	viewExplicit := false
	flags.Visit(func(item *flag.Flag) {
		if item.Name == "view" {
			viewExplicit = true
		}
	})
	if *groupID != "" && viewExplicit {
		return errors.New("leaderboard --group-id cannot be combined with --view")
	}
	return run(func(
		ctx context.Context,
		registryService reviewService,
	) error {
		if *groupID != "" {
			page, err := registryService.LeaderboardDeployments(
				ctx,
				*groupID,
				*throughPeriod,
				*limit,
				*cursor,
			)
			if err != nil {
				return fmt.Errorf("query group leaderboard: %w", err)
			}
			return writeCLIJSON(stdout, page)
		}
		page, err := registryService.Leaderboard(
			ctx,
			*view,
			*throughPeriod,
			*limit,
			*cursor,
		)
		if err != nil {
			return fmt.Errorf("query leaderboard: %w", err)
		}
		return writeCLIJSON(stdout, page)
	})
}

func parseCLIFlags(flags *flag.FlagSet, args []string) (bool, error) {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, err
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return false, errors.New("unexpected positional arguments")
	}
	return false, nil
}

type openRuntime func(context.Context, config.Config, app.Options) (*app.Runtime, error)

func withRegistryService(
	operation func(context.Context, *service.Service) error,
) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return runLocal(cfg, app.BootstrapExisting, operation)
}

func runLocal(cfg config.Config, open openRuntime, operation func(context.Context, *service.Service) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runtime, err := open(ctx, cfg, app.Options{})
	if err != nil {
		return fmt.Errorf("open local registry: %w", err)
	}
	defer runtime.Close()
	return operation(ctx, runtime.Service)
}

func writeCLIJSON(stdout io.Writer, value any) error {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("write JSON result: %w", err)
	}
	return nil
}

type announcementPublisher func(protocol.AnnouncementDraft) (protocol.AnnouncementPublishResult, error)

func runPublishAnnouncement(args []string, stdin io.Reader, stdout io.Writer) error {
	return announcementPublisher(registryCommands(withRegistryService).publishLocal).runPublishAnnouncement(args, stdin, stdout)
}

func (publish announcementPublisher) runPublishAnnouncement(
	args []string,
	stdin io.Reader,
	stdout io.Writer,
) error {
	flags := flag.NewFlagSet("publish-announcement", flag.ContinueOnError)
	flags.SetOutput(stdout)
	filePath := flags.String(
		"file",
		"",
		"strict announcement JSON file, or - to read JSON from stdin",
	)
	flags.Usage = func() {
		fmt.Fprintln(
			stdout,
			"Usage: /registry publish-announcement --file PATH|-",
		)
		fmt.Fprintln(
			stdout,
			"Appends one registry-signed announcement directly to the local registry database.",
		)
		fmt.Fprintln(
			stdout,
			"Use --file - with docker compose exec -T to pipe a strict JSON document.",
		)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *filePath == "" {
		flags.Usage()
		return errors.New("publish-announcement requires exactly one --file value")
	}

	reader := stdin
	var file *os.File
	if *filePath != "-" {
		var err error
		file, err = os.Open(*filePath)
		if err != nil {
			return fmt.Errorf("open announcement file: %w", err)
		}
		defer file.Close()
		reader = file
	}
	draft, err := announcementfile.Decode(reader)
	if err != nil {
		return err
	}

	result, err := publish(draft)
	if err != nil {
		return err
	}
	return writeCLIJSON(stdout, result)
}

func (commands registryCommands) publishLocal(draft protocol.AnnouncementDraft) (protocol.AnnouncementPublishResult, error) {
	var result protocol.AnnouncementPublishResult
	err := commands(func(ctx context.Context, registry *service.Service) error {
		published, err := registry.PublishAnnouncement(ctx, draft)
		if err != nil {
			return fmt.Errorf("publish announcement: %w", err)
		}
		if err := registry.VerifyState(ctx); err != nil {
			return fmt.Errorf("verify registry after announcement publication: %w", err)
		}
		result = published
		return nil
	})
	return result, err
}

func runInitialize(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return initialize(cfg, logger, app.InitializeProvisioned)
}

func initialize(cfg config.Config, logger *slog.Logger, provision func(context.Context, config.Config, app.Options) (string, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	keyID, err := provision(ctx, cfg, app.Options{Logger: logger})
	if err != nil {
		return fmt.Errorf("initialize provisioned registry identity: %w", err)
	}
	logger.Info(
		"provisioned registry identity is initialized",
		"registry_scope", cfg.RegistryScope,
		"registry_key_id", keyID,
	)
	return nil
}

func runServer(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DemoSeedEnabled {
		return errors.New(
			"REGISTRY_DEMO_SEED=true is accepted only by the explicit start-demo command",
		)
	}
	return serveRegistry(logger, cfg)
}

func runDemoServer(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return startDemo(logger, cfg, demoseed.Seed, demoseed.RefreshQualifiedMAU, serveRegistry)
}

func startDemo(logger *slog.Logger, cfg config.Config,
	seed func(context.Context, config.Config, *slog.Logger) (demoseed.Summary, error),
	refreshMAU func(context.Context, config.Config, *slog.Logger, time.Time) (demoseed.RefreshSummary, error),
	serve func(*slog.Logger, config.Config) error,
) error {
	seedContext, cancelSeed := context.WithTimeout(
		context.Background(),
		2*time.Minute,
	)
	defer cancelSeed()
	summary, err := seed(seedContext, cfg, logger)
	if err != nil {
		return fmt.Errorf("seed isolated demo registry: %w", err)
	}
	refresh, err := refreshMAU(
		seedContext,
		cfg,
		logger,
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("refresh isolated demo QMAU window: %w", err)
	}
	logger.Info(
		"isolated demo registry is ready",
		"registry_scope", summary.RegistryScope,
		"seed_version", summary.SeedVersion,
		"already_seeded", summary.AlreadySeeded,
		"ledger_entries", summary.LedgerEntries,
		"qmau_through_period", refresh.ThroughPeriod,
		"qmau_snapshots_added", refresh.AddedSnapshots,
	)
	cancelSeed()
	return serve(logger, cfg)
}

func serveRegistry(logger *slog.Logger, cfg config.Config) error {
	rootContext, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	return serveRuntime(rootContext, cfg, logger, app.Bootstrap, net.Listen)
}

func serveRuntime(rootContext context.Context, cfg config.Config, logger *slog.Logger, open openRuntime, listen func(string, string) (net.Listener, error)) error {
	runtime, err := open(rootContext, cfg, app.Options{Logger: logger})
	if err != nil {
		return fmt.Errorf("bootstrap registry: %w", err)
	}
	defer runtime.Close()

	return serveHTTP(rootContext, cfg, logger, runtime.Service, listen)
}

func serveHTTP(rootContext context.Context, cfg config.Config, logger *slog.Logger,
	registry *service.Service, listen func(string, string) (net.Listener, error),
) error {
	listener, err := listen("tcp", cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.ListenAddress, err)
	}

	handler := httpapi.New(registry, httpapi.Options{
		MaxRequestBodyBytes: cfg.MaxRequestBodyBytes,
		Logger:              logger,
	})
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	return runServerTasks(rootContext, cfg, logger, registry.RunCheckpointWorker,
		func() error {
			logger.Info("registry is accepting requests", "address", listener.Addr().String(),
				"registry_key_id", registry.RegistryKeyID())
			return server.Serve(listener)
		}, server.Shutdown)
}

func runServerTasks(ctx context.Context, cfg config.Config, logger *slog.Logger,
	checkpoints func(context.Context, time.Duration),
	serve func() error,
	shutdown func(context.Context) error,
) error {
	workerContext, cancelWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		checkpoints(workerContext, cfg.CheckpointInterval)
	}()
	// The caller closes the store as soon as we return.
	defer func() {
		cancelWorker()
		<-workerDone
	}()

	serverErrors := make(chan error, 1)
	go func() { serverErrors <- serve() }()
	var serveErr error
	select {
	case serveErr = <-serverErrors:
	case <-ctx.Done():
		shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancelShutdown()
		if err := shutdown(shutdownContext); err != nil {
			return fmt.Errorf("shut down registry HTTP server: %w", err)
		}
		serveErr = <-serverErrors
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("serve registry HTTP: %w", serveErr)
	}
	logger.Info("registry shut down cleanly")
	return nil
}

func runHealthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return checkHealth(cfg.HealthcheckURL, &http.Client{Timeout: 3 * time.Second})
}

func checkHealth(url string, client *http.Client) error {
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build health-check request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("call registry health endpoint: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("registry health endpoint returned %s", response.Status)
	}
	return nil
}

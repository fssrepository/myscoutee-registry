package cli

import (
	"context"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
)

type reviewService interface {
	OperatorClaimsForReview(context.Context, string, int, string) (protocol.OperatorClaimReviewListPage, error)
	OperatorClaimForReview(context.Context, string) (protocol.OperatorClaimReviewDetail, error)
	ApproveOperatorClaim(context.Context, service.OperatorClaimApproval) (protocol.OperatorClaimReviewResult, error)
	RejectOperatorClaim(context.Context, service.OperatorClaimRejection) (protocol.OperatorClaimReviewResult, error)
	Leaderboard(context.Context, string, string, int, string) (protocol.LeaderboardPageDto, error)
	LeaderboardDeployments(context.Context, string, string, int, string) (protocol.LeaderboardDeploymentPageDto, error)
	RegistryCases(context.Context, string, int, int64) (protocol.RegistryCasePage, error)
	RegistryCase(context.Context, string) (protocol.RegistryCase, error)
	FlagRegistryCase(context.Context, service.RegistryCaseFlag) (protocol.RegistryCaseMutationResult, error)
	ClearRegistryCase(context.Context, service.RegistryCaseClear) (protocol.RegistryCaseMutationResult, error)
}

// Open the local registry only after the command has accepted its arguments.
type reviewCommands func(func(context.Context, reviewService) error) error

func localReviews(operation func(context.Context, reviewService) error) error {
	return registryCommands(withRegistryService).review(operation)
}

func (commands registryCommands) review(operation func(context.Context, reviewService) error) error {
	return commands(func(ctx context.Context, s *service.Service) error { return operation(ctx, s) })
}

package sqlite

import (
	"context"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func (sqliteStore *Store) verifyOperatorNetworkStateRows(
	ctx context.Context,
	ordered []store.OperatorAuditEvent,
) error {
	rows, err := sqliteStore.db.QueryContext(
		ctx,
		operatorNetworkStateSelect+" ORDER BY audit_index",
	)
	if err != nil {
		return inconsistent("read direct operator network state rows", err)
	}
	defer rows.Close()

	current := make(map[string]operatorNetworkStateRow)
	actualIndex := 0
	for rows.Next() {
		actual, err := scanOperatorNetworkState(rows)
		if err != nil {
			return inconsistent("scan direct operator network state row", err)
		}
		if actualIndex >= len(ordered) {
			return inconsistentMessage(
				"operator network state row %d has no matching audit event",
				actual.AuditIndex,
			)
		}
		event := ordered[actualIndex]
		state, exists := current[event.SubjectDeploymentID]
		if !exists {
			state = operatorNetworkStateRow{
				DeploymentID: event.SubjectDeploymentID,
				Active:       true,
			}
		}

		applyOperatorNetworkEvent(&state, event)
		current[event.SubjectDeploymentID] = state
		if actual != state {
			return inconsistentMessage(
				"operator network state row %d does not match audit event %s",
				actual.AuditIndex,
				event.ActionID,
			)
		}
		actualIndex++
	}
	if err := rows.Err(); err != nil {
		return inconsistent("iterate direct operator network state rows", err)
	}
	if actualIndex != len(ordered) {
		return inconsistentMessage(
			"operator network state row count is %d, expected %d",
			actualIndex,
			len(ordered),
		)
	}
	return nil
}

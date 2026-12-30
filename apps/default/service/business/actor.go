// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"

	"github.com/pitabwire/frame/v3/tenancy"
)

// SystemPrincipalService is this service's process-local system principal for
// callbacks, provider sync and event publishing. It is allow-listed in main.
const SystemPrincipalService = "service-mailbox"

// Actor is the authenticated caller as seen by the mailbox service. Service
// accounts act for a target profile and are bound to the grants they created.
type Actor struct {
	ProfileID      string
	Subject        string
	TenantID       string
	PartitionID    string
	AccessID       string
	ServiceAccount bool
}

// SystemScope elevates process-local work (OAuth callback, sync, event
// delivery) to the service's allow-listed system principal.
func SystemScope(ctx context.Context, reason string) context.Context {
	return tenancy.WithSystemPrincipal(ctx, tenancy.SystemPrincipal{
		ServiceName: SystemPrincipalService,
		Reason:      reason,
		AllowGlobal: true,
	})
}

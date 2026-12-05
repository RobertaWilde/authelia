// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec

import "context"

// TenantDirectory resolves whether a tenant scope exists. Authelia's core
// authentication backends are single-tenant; deployments with a tenant dimension
// provide an implementation (for example backed by their identity directory).
// The default AllowAllTenants keeps the historical single-tenant behavior.
type TenantDirectory interface {
	// TenantExists reports whether the given tenant identifier is known.
	TenantExists(ctx context.Context, tenant string) bool
}

// TenantDirectoryFunc adapts a function to a TenantDirectory.
type TenantDirectoryFunc func(ctx context.Context, tenant string) bool

// TenantExists implements TenantDirectory.
func (f TenantDirectoryFunc) TenantExists(ctx context.Context, tenant string) bool {
	return f(ctx, tenant)
}

// AllowAllTenants is the default directory which considers every non-empty
// tenant scope valid and treats an empty scope as the default tenant.
var AllowAllTenants TenantDirectory = TenantDirectoryFunc(func(context.Context, string) bool {
	return true
})

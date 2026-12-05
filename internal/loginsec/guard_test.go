// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/loginsec"
)

func TestGuard_TenantDirectoryBoundary(t *testing.T) {
	directory := loginsec.TenantDirectoryFunc(func(_ context.Context, tenant string) bool {
		return tenant == "acme"
	})

	guard := loginsec.NewGuard(loginsec.WithTenantDirectory(directory))

	assert.True(t, guard.TenantExists(context.Background(), "acme"))
	assert.False(t, guard.TenantExists(context.Background(), "ghost-tenant"))

	// An empty tenant denotes the default single tenant and is always accepted.
	assert.True(t, guard.TenantExists(context.Background(), ""))
	assert.True(t, guard.TenantExists(context.Background(), "   "))

	// The default guard keeps historical single-tenant behavior.
	assert.True(t, loginsec.DefaultGuard().TenantExists(context.Background(), "any-tenant"))
}

func TestGuard_EqualizePasswordCostInvokesComparerAndSwallowsResult(t *testing.T) {
	calls := 0

	guard := loginsec.NewGuard(
		loginsec.WithDummyHash("$2a$04$placeholderplaceholderplaceholderplaceholder"),
		loginsec.WithPasswordComparer(func(hashedPassword, password []byte) error {
			calls++
			assert.Equal(t, []byte("supplied-password"), password)
			return errors.New("mismatch is expected and discarded")
		}),
	)

	guard.EqualizePasswordCost("supplied-password")
	guard.EqualizePasswordCost("supplied-password")

	assert.Equal(t, 2, calls, "every non-resolved principal path must perform the equal-cost comparison")
}

func TestGuard_EqualizePasswordCostWithLowCostDummyHash(t *testing.T) {
	guard := loginsec.NewGuard(loginsec.WithDummyPasswordCost(4))

	require.NotEmpty(t, guard.CanonicalBody())

	// Must not panic and must perform a real bcrypt comparison.
	guard.EqualizePasswordCost("any-password")
}

func TestGuard_CanonicalBodyComesFromDeclaredTable(t *testing.T) {
	customTemplate := loginsec.NewResponseTemplate(401, "authentication_failed", "Authentication failed. Check your credentials.")
	row := loginsec.RoutePolicy{
		Method:      "POST",
		Path:        loginsec.LoginRoutePath,
		Name:        "custom",
		Template:    customTemplate,
		DelayTarget: loginsec.DefaultDelayTarget,
	}

	guard := loginsec.NewGuard(loginsec.WithRouteTable(loginsec.NewRouteTable(row)))

	rec := &recordingWriter{}
	guard.WriteFailure(rec)

	assert.Equal(t, customTemplate.Body(), rec.body)
	assert.Equal(t, 401, rec.status)
}

func TestDefaultGuard_IsReadyToUse(t *testing.T) {
	guard := loginsec.DefaultGuard()

	policy, ok := guard.Route()
	require.True(t, ok)
	assert.Equal(t, loginsec.LoginRoutePath, policy.Path)
	assert.NotNil(t, guard.Detector())

	rec := &recordingWriter{}
	guard.WriteFailure(rec)
	assert.NotEmpty(t, guard.CanonicalBody())
	assert.Contains(t, string(rec.body), `"status":"KO"`)
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestProvidersHealthChecksAuthorization(t *testing.T) {
	t.Run("not configured is reported", func(t *testing.T) {
		providers := Providers{}

		checks := providers.HealthChecks(clock.New(), []string{schema.ProviderNameAuthorization})

		require.Len(t, checks, 1)
		assert.Equal(t, schema.ProviderNameAuthorization, checks[0].Name)
		assert.ErrorIs(t, checks[0].Err, ErrHealthCheckProviderNotConfigured)
	})

	t.Run("healthy refresher passes", func(t *testing.T) {
		config := &schema.Configuration{AccessControl: schema.AccessControl{DefaultPolicy: "bypass"}}
		authorizer := authorization.NewAuthorizer(config)
		source := authorization.NewMemoryPolicySource("memory", "v1", config)
		refresher := authorization.NewPolicyRefresher(authorizer, source, 0, nil, clock.New())

		refresher.Refresh(context.Background())

		providers := Providers{Authorizer: authorizer, PolicyRefresher: refresher}

		checks := providers.HealthChecks(clock.New(), []string{schema.ProviderNameAuthorization})

		require.Len(t, checks, 1)
		assert.NoError(t, checks[0].Err)
	})

	t.Run("stale refresher is identifiable", func(t *testing.T) {
		config := &schema.Configuration{AccessControl: schema.AccessControl{DefaultPolicy: "bypass"}}
		authorizer := authorization.NewAuthorizer(config)
		source := authorization.NewMemoryPolicySource("memory", "v1", config)
		refresher := authorization.NewPolicyRefresher(authorizer, source, 0, nil, clock.New())

		refresher.Refresh(context.Background())

		source.Fail(errors.New("source down"))
		refresher.Refresh(context.Background())

		providers := Providers{Authorizer: authorizer, PolicyRefresher: refresher}

		checks := providers.HealthChecks(clock.New(), []string{schema.ProviderNameAuthorization})

		require.Len(t, checks, 1)
		assert.ErrorIs(t, checks[0].Err, authorization.ErrPolicySourceUnavailable)

		// The last good policy is still served even while the instance is flagged stale.
		assert.Equal(t, "v1", authorizer.Version())
	})
}

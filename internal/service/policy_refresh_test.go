// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func newPolicyRefreshTestConfig() *schema.Configuration {
	return &schema.Configuration{
		AccessControl: schema.AccessControl{
			DefaultPolicy: "bypass",
		},
	}
}

func TestProvisionPolicyRefresher(t *testing.T) {
	t.Run("no refresher is a no-op", func(t *testing.T) {
		ctx := newMockServiceCtx()

		service, err := ProvisionPolicyRefresher(ctx)
		require.NoError(t, err)
		assert.Nil(t, service)
	})

	t.Run("provisions when a refresher exists", func(t *testing.T) {
		ctx := newMockServiceCtx()

		config := newPolicyRefreshTestConfig()
		authorizer := authorization.NewAuthorizer(config)
		source := authorization.NewMemoryPolicySource("memory", "v1", config)
		ctx.providers.Authorizer = authorizer
		ctx.providers.PolicyRefresher = authorization.NewPolicyRefresher(authorizer, source, time.Second, nil, clock.New())

		service, err := ProvisionPolicyRefresher(ctx)
		require.NoError(t, err)
		require.NotNil(t, service)

		assert.Equal(t, serviceTypePolicyRefresh, service.ServiceType())
		assert.Equal(t, "authorization", service.ServiceName())
	})
}

func TestPolicyRefreshServiceLifecycle(t *testing.T) {
	config := newPolicyRefreshTestConfig()
	authorizer := authorization.NewAuthorizer(config)
	source := authorization.NewMemoryPolicySource("memory", "v1", config)
	refresher := authorization.NewPolicyRefresher(authorizer, source, time.Second, nil, clock.New())

	rootCtx, cancel := context.WithCancel(context.Background())

	service := NewPolicyRefreshService(refresher, rootCtx, newMockServiceCtx().GetLogger())

	done := make(chan struct{})

	go func() {
		_ = service.Run()
		close(done)
	}()

	require.Eventually(t, func() bool {
		return authorizer.Version() == "v1"
	}, time.Second, 10*time.Millisecond)

	service.Shutdown()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("policy refresh service did not stop after shutdown")
	}
}

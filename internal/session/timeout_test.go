// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestDefaultStrategy_TimeoutSeparatesIdleAndAbsolute(t *testing.T) {
	fixed := clock.NewFixed(time.Unix(1000000, 0))
	repository := newTestRepository()
	strategy := newTestTimeoutStrategy(t, fixed, repository, func(config *schema.SessionCookie) {
		config.Expiration = time.Minute
		config.Inactivity = time.Minute
		config.Idle = time.Second * 10
		config.Absolute = time.Second * 30
	})

	ctx := newTestContext()

	userSession := strategy.New(testUsername)
	userSession.SetOneFactorPassword(fixed.Now(), false)

	require.NoError(t, strategy.Save(ctx, &userSession))
	require.Equal(t, fixed.Now().Add(time.Second*30).Unix(), userSession.Expires)

	key := testPrimaryKey(t, strategy, ctx)

	require.Equal(t, time.Second*10, repository.expirations[key])

	timeout, err := strategy.GetTimeout(ctx)
	require.NoError(t, err)
	assert.Equal(t, TimeoutReasonIdle, timeout.Reason)
	assert.False(t, timeout.TimedOut)
	assert.Equal(t, time.Second*10, timeout.IdleTimeout)
	assert.Equal(t, time.Second*30, timeout.AbsoluteTimeout)
	assert.Equal(t, fixed.Now().Add(time.Second*30).UTC(), timeout.AbsoluteExpires)
	assert.Contains(t, timeout.String(), "idle timeout")
	assert.Contains(t, timeout.String(), "absolute timeout")

	advanceTestInactivity(fixed, repository, key, time.Second*5)

	activity, err := strategy.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, testUsername, activity.Username)
	assert.Equal(t, fixed.Now().Add(time.Second*25).Unix(), activity.Expires, "activity must not move the absolute deadline")
	assert.Equal(t, time.Second*10, repository.expirations[key], "activity must reset the idle deadline")

	require.NoError(t, strategy.Save(ctx, activity))
	assert.Equal(t, fixed.Now().Add(time.Second*25).Unix(), activity.Expires, "a save must not move the absolute deadline")

	fixed.Set(fixed.Now().Add(time.Second * 25))
	repository.expirations[key] = time.Second

	timeout, err = strategy.GetTimeout(ctx)
	require.NoError(t, err)
	assert.True(t, timeout.TimedOut)
	assert.Equal(t, TimeoutReasonAbsolute, timeout.Reason)
	assert.Equal(t, fixed.Now().UTC(), timeout.Expires)

	expired, err := strategy.Get(ctx)
	require.NoError(t, err)
	assert.True(t, expired.IsAnonymous())
}

func TestDefaultStrategy_TimeoutTriggersForAllAccessModes(t *testing.T) {
	testCases := []struct {
		name       string
		remember   bool
		get        func(t *testing.T, strategy Strategy, ctx, authz *testContext) *UserSession
		getTimeout func(t *testing.T, strategy Strategy, ctx, authz *testContext) SessionTimeout
	}{
		{
			"PortalSessionCookie",
			false,
			func(t *testing.T, strategy Strategy, ctx, _ *testContext) *UserSession {
				session, err := strategy.Get(ctx)
				require.NoError(t, err)

				return session
			},
			func(t *testing.T, strategy Strategy, ctx, _ *testContext) SessionTimeout {
				timeout, err := strategy.GetTimeout(ctx)
				require.NoError(t, err)

				return timeout
			},
		},
		{
			"AuthorizationCookie",
			false,
			func(t *testing.T, strategy Strategy, _, authz *testContext) *UserSession {
				session, err := strategy.Authz().Get(authz)
				require.NoError(t, err)

				return session
			},
			func(t *testing.T, strategy Strategy, _, authz *testContext) SessionTimeout {
				timeout, err := strategy.Authz().GetTimeout(authz)
				require.NoError(t, err)

				return timeout
			},
		},
		{
			"RememberMeSessionCookie",
			true,
			func(t *testing.T, strategy Strategy, ctx, _ *testContext) *UserSession {
				session, err := strategy.Get(ctx)
				require.NoError(t, err)

				return session
			},
			func(t *testing.T, strategy Strategy, ctx, _ *testContext) SessionTimeout {
				timeout, err := strategy.GetTimeout(ctx)
				require.NoError(t, err)

				return timeout
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixed := clock.NewFixed(time.Unix(1000000, 0))
			repository := newTestRepository()
			strategy := newTestTimeoutStrategy(t, fixed, repository, func(config *schema.SessionCookie) {
				config.Expiration = time.Minute
				config.Inactivity = time.Minute
				config.Idle = time.Second * 10
				config.Absolute = time.Second * 30
				config.RememberMe = time.Hour * 24
			})

			saved := newTestContext()

			userSession := strategy.New(testUsername)
			userSession.SetOneFactorPassword(fixed.Now(), tc.remember)

			require.NoError(t, strategy.Save(saved, &userSession))
			require.Equal(t, fixed.Now().Add(time.Second*30).Unix(), userSession.Expires)

			key := testPrimaryKey(t, strategy, saved)
			require.Equal(t, time.Second*10, repository.expirations[key])

			authz := newTestAuthzContext(saved)

			advanceTestInactivity(fixed, repository, key, time.Second*5)
			require.Equal(t, testUsername, tc.get(t, strategy, saved, authz).Username)
			require.Equal(t, time.Second*10, repository.expirations[key])

			fixed.Set(fixed.Now().Add(time.Second * 25))
			repository.expirations[key] = time.Second

			timeout := tc.getTimeout(t, strategy, saved, authz)
			require.True(t, timeout.TimedOut)
			require.Equal(t, TimeoutReasonAbsolute, timeout.Reason)

			require.True(t, tc.get(t, strategy, saved, authz).IsAnonymous())
		})
	}
}

func TestDefaultStrategy_TimeoutAbsoluteOverridesRememberMe(t *testing.T) {
	fixed := clock.NewFixed(time.Unix(1000000, 0))
	repository := newTestRepository()
	strategy := newTestTimeoutStrategy(t, fixed, repository, func(config *schema.SessionCookie) {
		config.Expiration = time.Minute
		config.Inactivity = time.Minute
		config.RememberMe = time.Hour * 24
		config.Idle = time.Second * 10
		config.Absolute = time.Second * 30
	})

	ctx := newTestContext()

	userSession := strategy.New(testUsername)
	userSession.SetOneFactorPassword(fixed.Now(), true)

	require.NoError(t, strategy.Save(ctx, &userSession))
	assert.Equal(t, fixed.Now().Add(time.Second*30).Unix(), userSession.Expires)
	assert.Equal(t, time.Second*10, repository.expirations[testPrimaryKey(t, strategy, ctx)])

	fixed.Set(fixed.Now().Add(time.Second * 30))

	timeout, err := strategy.GetTimeout(ctx)
	require.NoError(t, err)
	assert.True(t, timeout.TimedOut)
	assert.Equal(t, TimeoutReasonAbsolute, timeout.Reason)
	assert.Equal(t, time.Second*30, timeout.AbsoluteTimeout)
}

func newTestTimeoutStrategy(t *testing.T, fixed *clock.Fixed, repository Repository, modify func(config *schema.SessionCookie)) Strategy {
	t.Helper()

	config := schema.SessionCookie{
		SessionCookieCommon: schema.SessionCookieCommon{
			Name:       testName,
			SameSite:   "lax",
			Expiration: testExpiration,
			RememberMe: testRememberMe,

			AnonymousExpiration: testAnonymousExpiration,
		},
		Domain: testDomain,
	}

	modify(&config)

	return NewStrategy(config, fixed, newTestCodec(t), repository)
}

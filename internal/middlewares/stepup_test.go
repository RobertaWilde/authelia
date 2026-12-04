// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package middlewares_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/stepup"
)

func stepUpTestClock() time.Time {
	return time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)
}

func newStepUpTestManager(now time.Time) *stepup.Manager {
	clock := stepup.NewMutableClock(now)

	return stepup.NewManagerWithPolicies(stepup.Config{
		Clock:           clock,
		DefaultRequired: stepup.StrengthOneFactor,
		UpgradeTTL:      time.Hour,
		ChallengeTTL:    5 * time.Minute,
	}, []stepup.Policy{
		{Name: "dashboard-low", Keys: []string{"dashboard.view"}, Required: stepup.StrengthOneFactor},
		{Name: "credentials-export-all", Keys: []string{"credentials.export_all"}, Required: stepup.StrengthElevated},
	})
}

func setupStepUpMockCtx(t *testing.T, now time.Time) *mocks.MockAutheliaCtx {
	t.Helper()

	mock := mocks.NewMockAutheliaCtx(t)

	mock.Clock.Set(now)
	mock.Ctx.Providers.Clock = &mock.Clock
	mock.Ctx.Request.Header.Set(fasthttp.HeaderXForwardedFor, "127.0.0.1")

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	userSession.Username = john
	userSession.AuthenticationMethodRefs.UsernameAndPassword = true
	userSession.AuthenticationMethodRefs.KnowledgeBasedAuthentication = true

	require.NoError(t, mock.Ctx.SaveSession(&userSession))

	return mock
}

func TestRequireStepUpLowSensitivityAllowedAtLoginStrength(t *testing.T) {
	now := stepUpTestClock()
	manager := newStepUpTestManager(now)
	mock := setupStepUpMockCtx(t, now)

	defer mock.Close()

	handler := middlewares.RequireStepUp(manager, "dashboard.view")(NilHandler)

	handler(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
	assert.Equal(t, "Example Nil", string(mock.Ctx.Response.Body()))
}

func TestRequireStepUpSensitiveOperationChallengeThenAllow(t *testing.T) {
	now := stepUpTestClock()
	manager := newStepUpTestManager(now)
	mock := setupStepUpMockCtx(t, now)

	defer mock.Close()

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	sessionID := userSession.PublicID
	require.NotEmpty(t, sessionID)

	guard := middlewares.RequireStepUp(manager, "credentials.export_all")(NilHandler)

	// First request: the one-factor session is not strong enough; the guard
	// returns 403 with a coalesced session-bound challenge.
	guard(mock.Ctx)

	require.Equal(t, fasthttp.StatusForbidden, mock.Ctx.Response.StatusCode())

	var forbidden struct {
		Status string                              `json:"status"`
		Data   middlewares.StepUpForbiddenResponse `json:"data"`
	}

	require.NoError(t, json.Unmarshal(mock.Ctx.Response.Body(), &forbidden))
	assert.Equal(t, "KO", forbidden.Status)
	assert.True(t, forbidden.Data.StepUp)
	assert.True(t, forbidden.Data.Elevation)
	assert.Equal(t, "credentials.export_all", forbidden.Data.Operation)
	assert.Equal(t, "elevated", forbidden.Data.RequiredStrength)
	assert.Equal(t, "one_factor", forbidden.Data.CurrentStrength)
	assert.NotEmpty(t, forbidden.Data.ChallengeID)

	// Complete the upgrade exactly as the verified re-authentication flow
	// would, bound to the same session and challenge.
	result, err := manager.CompleteUpgrade(stepup.CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: forbidden.Data.ChallengeID,
		Strength:    stepup.StrengthElevated,
		Now:         now,
	})
	require.NoError(t, err)
	assert.True(t, result.Increased)

	// The next request on the same session is authorized. In production each
	// request gets a fresh RequestCtx; reset the reused mock response so the
	// previous 403 status does not linger.
	mock.Ctx.Response.Reset()

	guard(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode(), string(mock.Ctx.Response.Body()))
	assert.Equal(t, "Example Nil", string(mock.Ctx.Response.Body()))
}

func TestRequireStepUpAnonymousRejected(t *testing.T) {
	now := stepUpTestClock()
	manager := newStepUpTestManager(now)
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	mock.Clock.Set(now)
	mock.Ctx.Providers.Clock = &mock.Clock
	mock.Ctx.Request.Header.Set(fasthttp.HeaderXForwardedFor, "127.0.0.1")

	handler := middlewares.RequireStepUp(manager, "credentials.export_all")(NilHandler)

	handler(mock.Ctx)

	assert.Equal(t, fasthttp.StatusForbidden, mock.Ctx.Response.StatusCode())

	var forbidden struct {
		Data middlewares.StepUpForbiddenResponse `json:"data"`
	}

	require.NoError(t, json.Unmarshal(mock.Ctx.Response.Body(), &forbidden))
	assert.True(t, forbidden.Data.FirstFactor)
}

func TestRequireStepUpUsesSharedProviderManager(t *testing.T) {
	now := stepUpTestClock()
	mock := setupStepUpMockCtx(t, now)

	defer mock.Close()

	// Production wiring populates Providers.StepUp; the operation-only factory
	// must resolve it from the context.
	mock.Ctx.Providers.StepUp = newStepUpTestManager(now)

	handler := middlewares.RequireStepUpOperation("dashboard.view")(NilHandler)

	handler(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode(), string(mock.Ctx.Response.Body()))
}

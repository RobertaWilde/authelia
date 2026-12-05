// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/authelia/otp"
	otptotp "github.com/authelia/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/totp"
)

const handlerDriftTestSecret = "JBSWY3DPEHPK3PXP"

func handlerDriftCode(t *testing.T, at time.Time) string {
	t.Helper()

	code, err := otptotp.GenerateCodeCustom(handlerDriftTestSecret, at, otptotp.ValidateOpts{
		Period:    30,
		Digits:    otp.Digits(6),
		Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	return code
}

func setupSignTOTPDriftCtx(t *testing.T) (*mocks.MockAutheliaCtx, time.Time) {
	t.Helper()

	mock := mocks.NewMockAutheliaCtx(t)
	t.Cleanup(mock.Close)

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	userSession.Username = testUsername
	userSession.AuthenticationMethodRefs.UsernameAndPassword = true
	require.NoError(t, mock.Ctx.SaveSession(&userSession))

	now := time.Unix(1701295903, 0).UTC()
	mock.Clock.Set(now)
	mock.Ctx.Providers.Clock = &mock.Clock
	mock.Ctx.Configuration.TOTP = schema.DefaultTOTPConfiguration

	return mock, now
}

func handlerDriftConfig() model.TOTPConfiguration {
	return model.TOTPConfiguration{
		ID:        1,
		Username:  testUsername,
		Digits:    6,
		Algorithm: "SHA1",
		Period:    30,
		Secret:    []byte(handlerDriftTestSecret),
	}
}

func handlerDriftProvider(driftConfig schema.TOTPDrift) *totp.TimeBased {
	skew := 1

	return totp.NewTimeBasedProvider(schema.TOTP{
		Issuer:           "Authelia",
		DefaultAlgorithm: "SHA1",
		DefaultDigits:    6,
		DefaultPeriod:    30,
		Skew:             &skew,
		SecretSize:       32,
		Drift:            driftConfig,
	})
}

// TestSignTOTPPostDriftExceededReturnsExplicitClockPrompt verifies that a
// drift beyond the compensation window produces the dedicated stable error
// code and an actionable message instead of the generic validation failure.
func TestSignTOTPPostDriftExceededReturnsExplicitClockPrompt(t *testing.T) {
	mock, now := setupSignTOTPDriftCtx(t)

	enabled := true
	provider := handlerDriftProvider(schema.TOTPDrift{
		Enabled:     &enabled,
		MinSamples:  3,
		HighSamples: 10,
		WarnOffset:  time.Minute,
		MaxOffset:   2 * time.Minute,
	})

	for i := 0; i < 3; i++ {
		provider.DriftEstimator().Observe(testUsername, 180*time.Second, now.Add(-time.Duration(i)*time.Minute), 30*time.Second)
	}

	mock.Ctx.Providers.TOTP = provider

	// The phone is three minutes fast: its code is six steps ahead, outside
	// the four-step scan radius implied by the 120s maximum offset.
	code := handlerDriftCode(t, now.Add(180*time.Second))

	config := handlerDriftConfig()
	mock.StorageMock.EXPECT().LoadTOTPConfiguration(mock.Ctx, testUsername).Return(&config, nil)
	mock.StorageMock.EXPECT().AppendAuthenticationLog(gomock.Any(), gomock.Any()).Return(nil)

	body, err := json.Marshal(bodySignTOTPRequest{Token: code})
	require.NoError(t, err)
	mock.Ctx.Request.SetBody(body)

	TimeBasedOneTimePasswordPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusForbidden, mock.Ctx.Response.StatusCode())

	var response struct {
		Status  string `json:"status"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}

	require.NoError(t, json.Unmarshal(mock.Ctx.Response.Body(), &response))
	assert.Equal(t, "KO", response.Status)
	assert.Equal(t, "totp_clock_drift", response.Code)
	assert.Contains(t, response.Message, "beyond the allowed drift")
	assert.Contains(t, response.Message, "180")
	assert.Contains(t, response.Message, "ahead")

	entries := mock.Hook.AllEntries()
	require.NotEmpty(t, entries)

	var foundWarn bool

	for _, entry := range entries {
		if entry.Level >= 3 && strings.Contains(entry.Message, "drift exceeds") && strings.Contains(entry.Message, "compensation window") {
			foundWarn = true
		}
	}

	assert.True(t, foundWarn, "expected an explicit warn log for the exceeded drift, got %v", entries)
}

// TestSignTOTPPostCompensatedSlowPhoneSucceeds reproduces the user incident
// through the HTTP handler: a phone one minute slow is accepted via drift
// bootstrap compensation and completes the normal 2FA success flow.
func TestSignTOTPPostCompensatedSlowPhoneSucceeds(t *testing.T) {
	mock, now := setupSignTOTPDriftCtx(t)

	mock.Ctx.Providers.TOTP = handlerDriftProvider(schema.DefaultTOTPDrift)
	mock.Ctx.Configuration.Session.Cookies[0].DefaultRedirectionURL = testRedirectionURL

	serverStep := uint64(now.Unix()) / 30
	matchedHistoryStep := (serverStep - 2) * 30
	code := handlerDriftCode(t, now.Add(-60*time.Second))
	config := handlerDriftConfig()

	gomock.InOrder(
		mock.StorageMock.EXPECT().LoadTOTPConfiguration(mock.Ctx, testUsername).Return(&config, nil),
		mock.StorageMock.EXPECT().ExistsTOTPHistory(mock.Ctx, testUsername, matchedHistoryStep).Return(false, nil),
		mock.UserProviderMock.EXPECT().GetDetails(testUsername).Return(&authentication.UserDetails{
			Username:    testUsername,
			DisplayName: testDisplayName,
			Emails:      []string{testEmail},
		}, nil),
		mock.StorageMock.EXPECT().SaveTOTPHistory(mock.Ctx, testUsername, matchedHistoryStep).Return(nil),
		mock.StorageMock.EXPECT().AppendAuthenticationLog(gomock.Any(), gomock.Any()).Return(nil),
		mock.StorageMock.EXPECT().UpdateTOTPConfigurationSignIn(mock.Ctx, gomock.Any(), gomock.Any()).Return(nil),
	)

	body, err := json.Marshal(bodySignTOTPRequest{Token: code})
	require.NoError(t, err)
	mock.Ctx.Request.SetBody(body)

	TimeBasedOneTimePasswordPOST(mock.Ctx)

	mock.Assert200OK(t, redirectResponse{Redirect: testRedirectionURLString})

	var foundCompensationWarn bool

	for _, entry := range mock.Hook.AllEntries() {
		if entry.Level >= 3 && strings.Contains(entry.Message, "accepted with compensated device clock drift") {
			foundCompensationWarn = true
		}
	}

	assert.True(t, foundCompensationWarn, "expected an explicit compensation warning log for the slow phone")
}

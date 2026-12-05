// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"context"
	"testing"
	"time"

	"github.com/authelia/otp"
	otptotp "github.com/authelia/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/random"
	"github.com/authelia/authelia/v4/internal/totp/drift"
)

const driftTestSecret = "JBSWY3DPEHPK3PXP"

var driftTestNow = time.Unix(1701295903, 0).UTC()

func driftCodeAt(t *testing.T, at time.Time) string {
	t.Helper()

	code, err := otptotp.GenerateCodeCustom(driftTestSecret, at, otptotp.ValidateOpts{
		Period:    30,
		Digits:    otp.Digits(6),
		Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	return code
}

func driftTestConfig(username string) *model.TOTPConfiguration {
	return &model.TOTPConfiguration{
		Username:  username,
		Digits:    6,
		Algorithm: "SHA1",
		Period:    30,
		Secret:    []byte(driftTestSecret),
	}
}

func driftTestContext(now time.Time) Context {
	return NewContext(context.Background(), clock.NewFixed(now), random.New())
}

func driftTestProvider(t *testing.T, driftConfig schema.TOTPDrift) *TimeBased {
	t.Helper()

	skew := 1
	provider := NewTimeBasedProvider(schema.TOTP{
		Issuer:           "Authelia",
		DefaultAlgorithm: "SHA1",
		DefaultDigits:    6,
		DefaultPeriod:    30,
		Skew:             &skew,
		SecretSize:       32,
		Drift:            driftConfig,
	})

	return provider
}

func driftConfigWith(enabled *bool, minSamples, highSamples int, warn, max time.Duration) schema.TOTPDrift {
	return schema.TOTPDrift{
		Enabled:     enabled,
		MinSamples:  minSamples,
		HighSamples: highSamples,
		WarnOffset:  warn,
		MaxOffset:   max,
	}
}

func boolPtr(value bool) *bool {
	return &value
}

// TestTimeBasedValidateWithDriftBootstrapsSlowPhone reproduces the reported
// incident: a phone one minute slow generates a code two steps behind the
// server and fails the legacy skew=1 window. The drift-aware provider
// bootstraps the offset from the bounded scan and accepts the code.
func TestTimeBasedValidateWithDriftBootstrapsSlowPhone(t *testing.T) {
	serverStep := uint64(driftTestNow.Unix()) / 30
	phoneNow := driftTestNow.Add(-60 * time.Second)
	code := driftCodeAt(t, phoneNow)

	legacy := driftTestProvider(t, driftConfigWith(boolPtr(false), 0, 0, 0, 0))

	valid, step, err := legacy.Validate(driftTestContext(driftTestNow), code, driftTestConfig("slow-phone"))
	require.NoError(t, err)
	assert.False(t, valid, "legacy skew=1 validation must reject a code two periods behind")
	assert.Equal(t, uint64(0), step)

	provider := driftTestProvider(t, schema.DefaultTOTPDrift)

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig("slow-phone"))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Valid)
	assert.Equal(t, serverStep-2, result.Step)
	require.NotNil(t, result.Drift)
	assert.Equal(t, -60*time.Second, result.Drift.Offset)
	assert.Equal(t, drift.DirectionSlow, result.Drift.Direction)
	assert.Equal(t, 1, result.Drift.Samples)
	assert.True(t, result.Drift.Warning, "the -60s offset reaches the default 60s warn boundary")
	assert.False(t, result.Drift.Exceeded)

	// The ordinary Provider.Validate entry point stays compatible and returns
	// the same matched device step used by the reuse-history key.
	valid, step, err = provider.Validate(driftTestContext(driftTestNow), code, driftTestConfig("slow-phone"))
	require.NoError(t, err)
	assert.True(t, valid)
	assert.Equal(t, serverStep-2, step)

	record, ok := provider.DriftEstimator().Table().Get("slow-phone")
	require.True(t, ok)
	assert.Equal(t, 2, record.Samples)
	assert.Equal(t, -60*time.Second, record.Offset)
}

// TestTimeBasedValidateWithDriftAppliesTrustedNegativeCorrection verifies the
// steady-state path: after enough samples the recorded offset shifts the
// validation clock and the slow-phone code matches at the corrected base step.
func TestTimeBasedValidateWithDriftAppliesTrustedNegativeCorrection(t *testing.T) {
	const user = "corrected-slow"

	serverStep := uint64(driftTestNow.Unix()) / 30
	code := driftCodeAt(t, driftTestNow.Add(-60*time.Second))

	provider := driftTestProvider(t, driftConfigWith(boolPtr(true), 3, 10, time.Minute, 5*time.Minute))

	for i := 0; i < 3; i++ {
		provider.DriftEstimator().Observe(user, -60*time.Second, driftTestNow.Add(-time.Duration(i)*time.Minute), 30*time.Second)
	}

	decision := provider.DriftEstimator().Decision(user)
	require.True(t, decision.Apply)
	assert.Equal(t, drift.ReasonEstimated, decision.Reason)

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig(user))
	require.NoError(t, err)
	assert.True(t, result.Valid)
	assert.Equal(t, serverStep-2, result.Step)
	require.NotNil(t, result.Drift)
	assert.Equal(t, 4, result.Drift.Samples)

	// The legacy provider without compensation still rejects the same code.
	legacy := driftTestProvider(t, driftConfigWith(boolPtr(false), 0, 0, 0, 0))

	valid, _, err := legacy.Validate(driftTestContext(driftTestNow), code, driftTestConfig(user))
	require.NoError(t, err)
	assert.False(t, valid)
}

// TestTimeBasedValidateWithDriftPositiveOffset covers a fast device whose
// code is two periods ahead.
func TestTimeBasedValidateWithDriftPositiveOffset(t *testing.T) {
	const user = "fast-phone"

	serverStep := uint64(driftTestNow.Unix()) / 30
	code := driftCodeAt(t, driftTestNow.Add(60*time.Second))

	provider := driftTestProvider(t, driftConfigWith(boolPtr(true), 3, 10, 45*time.Second, 2*time.Minute))

	for i := 0; i < 3; i++ {
		provider.DriftEstimator().Observe(user, 60*time.Second, driftTestNow.Add(-time.Duration(i)*time.Minute), 30*time.Second)
	}

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig(user))
	require.NoError(t, err)
	assert.True(t, result.Valid)
	assert.Equal(t, serverStep+2, result.Step)
	require.NotNil(t, result.Drift)
	assert.Equal(t, 60*time.Second, result.Drift.Offset)
	assert.Equal(t, drift.DirectionFast, result.Drift.Direction)
	assert.True(t, result.Drift.Warning)
	assert.False(t, result.Drift.Exceeded)
	assert.Contains(t, result.Drift.Message, "ahead")
}

// TestTimeBasedValidateWithDriftInsufficientSamples keeps the wide bootstrap
// window active until the minimum sample count is reached.
func TestTimeBasedValidateWithDriftInsufficientSamples(t *testing.T) {
	const user = "few-samples"

	code := driftCodeAt(t, driftTestNow.Add(-60*time.Second))
	provider := driftTestProvider(t, driftConfigWith(boolPtr(true), 3, 10, time.Minute, 5*time.Minute))

	provider.DriftEstimator().Observe(user, -60*time.Second, driftTestNow, 30*time.Second)

	decision := provider.DriftEstimator().Decision(user)
	assert.False(t, decision.Apply)
	assert.Equal(t, drift.ReasonInsufficientSamples, decision.Reason)

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig(user))
	require.NoError(t, err)
	assert.True(t, result.Valid, "the bounded scan must still accept the drifted code while samples are insufficient")
	require.NotNil(t, result.Drift)
	assert.Equal(t, 2, result.Drift.Samples)
}

// TestTimeBasedValidateWithDriftExceededOffsetReturnsNotice covers a device
// drift strictly beyond the configured compensation window: the code cannot be
// verified and the result carries the explicit drift prompt.
func TestTimeBasedValidateWithDriftExceededOffsetReturnsNotice(t *testing.T) {
	const user = "way-off"

	provider := driftTestProvider(t, driftConfigWith(boolPtr(true), 3, 10, 60*time.Second, 120*time.Second))

	for i := 0; i < 3; i++ {
		provider.DriftEstimator().Observe(user, 180*time.Second, driftTestNow.Add(-time.Duration(i)*time.Minute), 30*time.Second)
	}

	// The phone is three minutes fast: its code sits six steps ahead, outside
	// the four-step scan radius derived from MaxOffset=120s.
	code := driftCodeAt(t, driftTestNow.Add(180*time.Second))

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig(user))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.Valid)
	assert.Equal(t, uint64(0), result.Step)
	require.NotNil(t, result.Drift)
	assert.True(t, result.Drift.Exceeded)
	assert.True(t, result.Drift.Warning)
	assert.Equal(t, 180*time.Second, result.Drift.AbsOffset)
	assert.Contains(t, result.Drift.Message, "beyond the allowed drift")
	assert.Contains(t, result.Drift.Message, "180")

	// A current-time code still validates through the bounded scan, so ordinary
	// users on a synced clock are unaffected by the stored exceedance.
	currentCode := driftCodeAt(t, driftTestNow)

	current, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), currentCode, driftTestConfig(user))
	require.NoError(t, err)
	assert.True(t, current.Valid)
}

// TestTimeBasedValidateDriftDisabledPreservesLegacyBehavior locks the
// compatibility switch: with drift disabled validation uses exactly the
// configured skew window and returns no notice.
func TestTimeBasedValidateDriftDisabledPreservesLegacyBehavior(t *testing.T) {
	provider := driftTestProvider(t, driftConfigWith(boolPtr(false), 0, 0, 0, 0))

	code := driftCodeAt(t, driftTestNow)

	result, err := provider.ValidateWithDrift(driftTestContext(driftTestNow), code, driftTestConfig("legacy"))
	require.NoError(t, err)
	assert.True(t, result.Valid)
	assert.Nil(t, result.Drift)

	drifted := driftCodeAt(t, driftTestNow.Add(-60*time.Second))

	result, err = provider.ValidateWithDrift(driftTestContext(driftTestNow), drifted, driftTestConfig("legacy"))
	require.NoError(t, err)
	assert.False(t, result.Valid)
	assert.Nil(t, result.Drift)
}

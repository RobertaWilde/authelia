// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func validateTOTPDriftConfig(t *testing.T, drift schema.TOTPDrift) (*schema.Configuration, []error) {
	t.Helper()

	validator := schema.NewStructValidator()
	config := &schema.Configuration{TOTP: schema.TOTP{Drift: drift}}

	ValidateTOTP(config, validator)

	return config, validator.Errors()
}

func TestValidateTOTPDriftDefaults(t *testing.T) {
	config, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{})

	require.Empty(t, errs)

	drift := config.TOTP.Drift
	require.NotNil(t, drift.Enabled)
	assert.True(t, *drift.Enabled)
	assert.Equal(t, 3, drift.MinSamples)
	assert.Equal(t, 10, drift.HighSamples)
	assert.Equal(t, time.Minute, drift.WarnOffset)
	assert.Equal(t, 5*time.Minute, drift.MaxOffset)
}

func TestValidateTOTPDriftPreservesExplicitDisabled(t *testing.T) {
	disabled := false

	config, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{Enabled: &disabled})

	require.Empty(t, errs)
	require.NotNil(t, config.TOTP.Drift.Enabled)
	assert.False(t, *config.TOTP.Drift.Enabled)
}

func TestValidateTOTPDriftAcceptsCustomValues(t *testing.T) {
	enabled := true

	config, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{
		Enabled:     &enabled,
		MinSamples:  5,
		HighSamples: 20,
		WarnOffset:  2 * time.Minute,
		MaxOffset:   10 * time.Minute,
	})

	require.Empty(t, errs)

	drift := config.TOTP.Drift
	assert.True(t, *drift.Enabled)
	assert.Equal(t, 5, drift.MinSamples)
	assert.Equal(t, 20, drift.HighSamples)
	assert.Equal(t, 2*time.Minute, drift.WarnOffset)
	assert.Equal(t, 10*time.Minute, drift.MaxOffset)
}

func TestValidateTOTPDriftRejectsInvalidSampleCounts(t *testing.T) {
	_, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{MinSamples: -1})
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "totp: drift: option 'min_samples' must be 1 or more")

	_, errs = validateTOTPDriftConfig(t, schema.TOTPDrift{MinSamples: 5, HighSamples: 3})
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "totp: drift: option 'high_samples' must be greater than 'min_samples'")
}

func TestValidateTOTPDriftRejectsOutOfRangeMaxOffset(t *testing.T) {
	_, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{
		WarnOffset: 5 * time.Second,
		MaxOffset:  10 * time.Second,
	})
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "totp: drift: option 'max_offset' must be between 15 seconds and 1 hour")

	_, errs = validateTOTPDriftConfig(t, schema.TOTPDrift{
		WarnOffset: 30 * time.Minute,
		MaxOffset:  2 * time.Hour,
	})
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "totp: drift: option 'max_offset' must be between 15 seconds and 1 hour")
}

func TestValidateTOTPDriftRejectsWarnAboveMax(t *testing.T) {
	_, errs := validateTOTPDriftConfig(t, schema.TOTPDrift{
		WarnOffset: 10 * time.Minute,
		MaxOffset:  5 * time.Minute,
	})
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "totp: drift: option 'warn_offset'")
	assert.Contains(t, errs[0].Error(), "must not be greater than 'max_offset'")
}

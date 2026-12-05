// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"encoding/base32"
	"fmt"
	"time"

	"github.com/authelia/otp"
	"github.com/authelia/otp/totp"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/totp/drift"
)

// NewTimeBasedProvider creates a new totp.TimeBased which implements the totp.Provider.
func NewTimeBasedProvider(config schema.TOTP) (provider *TimeBased) {
	provider = &TimeBased{
		opts:      NewTOTPOptionsFromSchema(config),
		issuer:    config.Issuer,
		algorithm: config.DefaultAlgorithm,
		digits:    uint32(config.DefaultDigits), //nolint:gosec // Validated at runtime.
		period:    uint(config.DefaultPeriod),
		size:      uint(config.SecretSize),
	}

	if config.Skew != nil && *config.Skew >= 0 {
		provider.skew = uint(*config.Skew)
	} else {
		provider.skew = 1
	}

	provider.configureDrift(config.Drift)

	return provider
}

// configureDrift attaches the per-user clock drift estimator used by the
// drift-aware validation path. Drift compensation is enabled by default; an
// explicit enabled=false disables it and restores the legacy validation
// behavior exactly.
func (p *TimeBased) configureDrift(config schema.TOTPDrift) {
	if config.Enabled != nil && !*config.Enabled {
		p.drift = nil

		return
	}

	p.drift = drift.NewEstimator(drift.Config{
		MinSamples:  config.MinSamples,
		HighSamples: config.HighSamples,
		WarnOffset:  config.WarnOffset,
		MaxOffset:   config.MaxOffset,
	})
}

// WithDriftEstimator overrides the drift estimator of the provider and
// returns the provider for fluent test and wiring setup.
func (p *TimeBased) WithDriftEstimator(estimator *drift.Estimator) *TimeBased {
	p.drift = estimator

	return p
}

// DriftEstimator returns the attached drift estimator, or nil when drift
// compensation is disabled.
func (p TimeBased) DriftEstimator() *drift.Estimator {
	return p.drift
}

// NewTOTPOptionsFromSchema returns the *model.TOTPOptions for the given TOTP configuration.
func NewTOTPOptionsFromSchema(config schema.TOTP) *model.TOTPOptions {
	return &model.TOTPOptions{
		Algorithm:  config.DefaultAlgorithm,
		Algorithms: config.AllowedAlgorithms,
		Period:     config.DefaultPeriod,
		Periods:    config.AllowedPeriods,
		Length:     config.DefaultDigits,
		Lengths:    config.AllowedDigits,
	}
}

// TimeBased totp.Provider for production use.
type TimeBased struct {
	opts *model.TOTPOptions

	issuer    string
	algorithm string
	digits    uint32
	period    uint
	skew      uint
	size      uint

	drift *drift.Estimator
}

// GenerateCustom generates a TOTP with custom options.
func (p TimeBased) GenerateCustom(ctx Context, username, algorithm, secret string, digits uint32, period, secretSize uint) (config *model.TOTPConfiguration, err error) {
	var key *otp.Key

	var secretData []byte

	if secret != "" {
		if secretData, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
			return nil, fmt.Errorf("totp generate failed: error decoding base32 string: %w", err)
		}
	}

	if secretSize == 0 {
		secretSize = p.size
	}

	opts := totp.GenerateOpts{
		Issuer:      p.issuer,
		AccountName: username,
		Period:      period,
		Secret:      secretData,
		SecretSize:  secretSize,
		Digits:      otp.Digits(digits),
		Algorithm:   otpStringToAlgo(algorithm),
		Rand:        ctx.GetRandom(),
	}

	if key, err = totp.Generate(opts); err != nil {
		return nil, fmt.Errorf("error generating totp: %w", err)
	}

	config = &model.TOTPConfiguration{
		CreatedAt: ctx.GetClock().Now(),
		Username:  username,
		Issuer:    p.issuer,
		Algorithm: algorithm,
		Digits:    digits,
		Secret:    []byte(key.Secret()),
		Period:    period,
	}

	return config, nil
}

// Generate generates a TOTP with default options.
func (p TimeBased) Generate(ctx Context, username string) (config *model.TOTPConfiguration, err error) {
	return p.GenerateCustom(ctx, username, p.algorithm, "", p.digits, p.period, p.size)
}

// Validate the token against the given configuration.
func (p TimeBased) Validate(ctx Context, token string, config *model.TOTPConfiguration) (valid bool, step uint64, err error) {
	if p.drift == nil {
		return p.validateAt(ctx, token, config, ctx.GetClock().Now().UTC(), p.skew)
	}

	result, err := p.ValidateWithDrift(ctx, token, config)
	if err != nil {
		return false, 0, err
	}

	return result.Valid, result.Step, nil
}

// validateAt runs the upstream TOTP check at the given time with the supplied
// step skew and returns the matched absolute step.
func (p TimeBased) validateAt(ctx Context, token string, config *model.TOTPConfiguration, at time.Time, skew uint) (valid bool, step uint64, err error) {
	opts := totp.ValidateOpts{
		Period:    config.Period,
		Skew:      skew,
		Digits:    otp.Digits(config.Digits),
		Algorithm: otpStringToAlgo(config.Algorithm),
	}

	return totp.ValidateCustomStep(token, string(config.Secret), at, opts)
}

// Options returns the configured options for this provider.
func (p TimeBased) Options() model.TOTPOptions {
	return *p.opts
}

var (
	_ Provider = (*TimeBased)(nil)
)

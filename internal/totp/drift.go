// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"time"

	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/totp/drift"
)

// ValidationResult is the result of a drift-aware TOTP validation.
type ValidationResult struct {
	// Valid reports whether the token matched.
	Valid bool
	// Step is the absolute TOTP counter that matched. It is the device
	// counter, which keeps the reuse-history key stable across drift
	// compensation.
	Step uint64
	// Drift is the explicit drift notice for the user, when drift tracking is
	// active and a row exists. It is nil for the legacy provider path.
	Drift *drift.Notice
}

// DriftAwareProvider is an optional Provider extension implemented by providers
// that estimate per-user clock drift and compensate the validation window.
// Handlers use a type assertion so mock providers and the legacy Validate
// contract keep working unchanged.
type DriftAwareProvider interface {
	Provider
	ValidateWithDrift(ctx Context, token string, config *model.TOTPConfiguration) (*ValidationResult, error)
}

var (
	_ DriftAwareProvider = (*TimeBased)(nil)
)

// ValidateWithDrift validates the token using the per-user drift table: a
// trusted estimate shifts the validation clock to the device clock, while a
// missing or insufficient sample record falls back to a bounded wide-window
// scan that bootstraps the estimate from the matched step. Every successful
// match records the observed offset, and offsets beyond the configured hard
// limit produce an explicit drift notice.
func (p TimeBased) ValidateWithDrift(ctx Context, token string, config *model.TOTPConfiguration) (*ValidationResult, error) {
	if p.drift == nil {
		valid, step, err := p.validateAt(ctx, token, config, ctx.GetClock().Now().UTC(), p.skew)
		if err != nil {
			return nil, err
		}

		return &ValidationResult{Valid: valid, Step: step}, nil
	}

	now := ctx.GetClock().Now().UTC()

	periodSeconds := config.Period
	if periodSeconds == 0 {
		periodSeconds = p.period
	}

	period := time.Duration(periodSeconds) * time.Second
	serverStep := uint64(now.Unix()) / uint64(periodSeconds)

	decision := p.drift.Decision(config.Username)

	// Path 1: a trusted estimate shifts the validation clock by the recorded
	// device-minus-server offset. The ordinary configured skew still covers
	// quantization and submission timing.
	if decision.Apply {
		correctedAt := now.Add(decision.Record.Offset)

		valid, step, err := p.validateAt(ctx, token, config, correctedAt, p.skew)
		if err != nil {
			return nil, err
		}

		if valid {
			record := p.drift.ObserveStep(config.Username, step, serverStep, period, now)

			return &ValidationResult{Valid: true, Step: step, Drift: p.drift.Notice(record)}, nil
		}

		// The corrected window missed (for example the clock changed after the
		// last observation); continue with the bounded bootstrap scan.
	}

	// Path 2: bounded wide-window scan anchored at the server clock. It both
	// bootstraps users with no/insufficient samples and recovers drift inside
	// the configured compensation window. The scan radius is derived from
	// MaxOffset and never narrower than the configured skew.
	scanSkew := p.driftScanSkew(periodSeconds)

	valid, step, err := p.validateAt(ctx, token, config, now, scanSkew)
	if err != nil {
		return nil, err
	}

	if valid {
		record := p.drift.ObserveStep(config.Username, step, serverStep, period, now)

		return &ValidationResult{Valid: true, Step: step, Drift: p.drift.Notice(record)}, nil
	}

	// Path 3: no code matched. When the stored estimate is beyond the hard
	// limit, surface the explicit clock drift prompt instead of a generic
	// validation failure.
	if decision.Found && decision.Notice != nil && decision.Notice.Exceeded {
		return &ValidationResult{Valid: false, Step: 0, Drift: decision.Notice}, nil
	}

	return &ValidationResult{Valid: false, Step: 0}, nil
}

// driftScanSkew returns the step radius for the bounded bootstrap scan: the
// number of TOTP periods covering MaxOffset, at least the configured skew.
func (p TimeBased) driftScanSkew(periodSeconds uint) uint {
	period := time.Duration(periodSeconds) * time.Second
	maxOffset := p.drift.Config().MaxOffset

	scan := uint((maxOffset + period - 1) / period)

	if scan < p.skew {
		scan = p.skew
	}

	return scan
}

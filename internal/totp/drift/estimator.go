// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package drift

import "time"

// Estimator owns the user drift table and turns observations into compensation
// decisions for the TOTP validation path.
type Estimator struct {
	cfg   Config
	table *Table
}

// NewEstimator creates an estimator with the given configuration. Zero and
// invalid configuration values are normalized to safe defaults.
func NewEstimator(cfg Config) *Estimator {
	return &Estimator{cfg: cfg.Normalize(), table: NewTable()}
}

// NewEstimatorWithTable creates an estimator backed by an existing table. It is
// used by persistence adapters and tests that seed or share the table.
func NewEstimatorWithTable(cfg Config, table *Table) *Estimator {
	if table == nil {
		table = NewTable()
	}

	return &Estimator{cfg: cfg.Normalize(), table: table}
}

// Table returns the underlying user drift table.
func (e *Estimator) Table() *Table {
	return e.table
}

// Config returns the normalized estimator configuration.
func (e *Estimator) Config() Config {
	return e.cfg
}

// Observe records a signed offset observation for the user.
func (e *Estimator) Observe(user string, observation time.Duration, at time.Time, period time.Duration) Record {
	return e.table.Observe(user, observation, at, Policy{
		MinSamples:  e.cfg.MinSamples,
		HighSamples: e.cfg.HighSamples,
		Period:      period,
	})
}

// ObserveStep derives the offset from the TOTP step that matched and the
// server current step, then records the observation.
func (e *Estimator) ObserveStep(user string, matchedStep, serverStep uint64, period time.Duration, at time.Time) Record {
	return e.Observe(user, OffsetFromSteps(matchedStep, serverStep, period), at, period)
}

// Notice builds the explicit drift notice for a row using the configured
// thresholds.
func (e *Estimator) Notice(record Record) *Notice {
	return BuildNotice(record, e.cfg.WarnOffset, e.cfg.MaxOffset)
}

// Decision evaluates the stored row for a user and returns whether the offset
// is trusted enough to shift the validation clock.
func (e *Estimator) Decision(user string) Decision {
	record, ok := e.table.Get(user)
	if !ok {
		return Decision{Found: false, Reason: ReasonNoRecord}
	}

	notice := e.Notice(record)

	switch {
	case record.Samples < e.cfg.MinSamples:
		return Decision{
			Record: record, Found: true, Apply: false,
			Reason: ReasonInsufficientSamples, Notice: notice,
		}
	case AbsDuration(record.Offset) > e.cfg.MaxOffset:
		return Decision{
			Record: record, Found: true, Apply: false,
			Reason: ReasonOffsetExceeded, Notice: notice,
		}
	default:
		return Decision{
			Record: record, Found: true, Apply: true,
			Reason: ReasonEstimated, Notice: notice,
		}
	}
}

// EstimateAll evaluates every row in the table and returns one decision per
// user in username order. It is the batch entry point used by the 10,000-user
// performance gate and by operational tooling.
func (e *Estimator) EstimateAll() []Decision {
	records := e.table.List()
	decisions := make([]Decision, 0, len(records))

	for _, record := range records {
		decisions = append(decisions, e.Decision(record.User))
	}

	return decisions
}

// Correction returns the signed offset to apply to the validation clock and
// whether it should be applied. The offset sign is device-minus-server, so the
// caller shifts the server clock forward by a positive offset and backward by
// a negative one.
func (e *Estimator) Correction(user string) (offset time.Duration, apply bool, decision Decision) {
	decision = e.Decision(user)
	if decision.Apply {
		return decision.Record.Offset, true, decision
	}

	return 0, false, decision
}

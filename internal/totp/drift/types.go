// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"fmt"
	"math"
	"time"
)

// Confidence is the reliability class of a user's drift estimate.
type Confidence string

const (
	// ConfidenceNone indicates that no observation exists for the user.
	ConfidenceNone Confidence = "none"
	// ConfidenceLow indicates that there are too few samples or that the
	// observations are too inconsistent to trust the estimate for correction.
	ConfidenceLow Confidence = "low"
	// ConfidenceMedium indicates that the minimum sample count is reached and
	// the observations are consistent within one TOTP period.
	ConfidenceMedium Confidence = "medium"
	// ConfidenceHigh indicates that many consistent observations support the
	// estimate.
	ConfidenceHigh Confidence = "high"
)

// Direction describes the sign of the observed device-server offset.
type Direction string

const (
	// DirectionSynced indicates that the offset is zero.
	DirectionSynced Direction = "synced"
	// DirectionFast indicates that the device clock is ahead of the server.
	DirectionFast Direction = "fast"
	// DirectionSlow indicates that the device clock is behind the server.
	DirectionSlow Direction = "slow"
)

// Reason explains why an estimator made a compensation decision.
type Reason string

const (
	// ReasonNoRecord indicates that the user has no drift row yet.
	ReasonNoRecord Reason = "no_record"
	// ReasonInsufficientSamples indicates that the row exists but the sample
	// count is below the configured minimum.
	ReasonInsufficientSamples Reason = "insufficient_samples"
	// ReasonEstimated indicates that a trusted estimate is applied as a clock
	// correction during validation.
	ReasonEstimated Reason = "estimated"
	// ReasonOffsetExceeded indicates that the estimated offset is beyond the
	// configured compensatable window.
	ReasonOffsetExceeded Reason = "offset_exceeded"
)

// DefaultMinSamples is the default number of observations required before the
// estimate is applied as a correction.
const DefaultMinSamples = 3

// DefaultHighSamples is the default sample count at which an estimate may be
// classified as high confidence.
const DefaultHighSamples = 10

// DefaultWarnOffset is the default absolute offset that triggers an explicit
// clock synchronization warning.
const DefaultWarnOffset = time.Minute

// DefaultMaxOffset is the default half-width of the compensatable drift
// window and the bounded bootstrap scan range.
const DefaultMaxOffset = 5 * time.Minute

// Record is one row of the user drift table: the user identifier, the
// estimated observed offset, the number of samples and the confidence.
type Record struct {
	// User is the Authelia username the row is bound to.
	User string `json:"user" yaml:"user"`
	// Offset is the estimated device-minus-server clock offset. Positive
	// values mean the device is fast; negative values mean it is slow.
	Offset time.Duration `json:"offset" yaml:"offset"`
	// Samples is the number of observations aggregated into the row.
	Samples int `json:"samples" yaml:"samples"`
	// Confidence is the derived reliability class of the estimate.
	Confidence Confidence `json:"confidence" yaml:"confidence"`
	// Score is the numeric confidence in the [0,1] range.
	Score float64 `json:"confidence_score" yaml:"confidence_score"`
	// StdDev is the population standard deviation of the observations.
	StdDev time.Duration `json:"std_dev" yaml:"std_dev"`
	// UpdatedAt is the time of the most recent observation.
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`

	// meanNS is the incremental Welford mean in nanoseconds.
	meanNS float64
	// m2NS is the incremental Welford sum of squared differences.
	m2NS float64
}

// Config configures the drift estimator thresholds.
type Config struct {
	// MinSamples is the minimum number of samples required to apply the
	// estimate as a correction.
	MinSamples int
	// HighSamples is the sample count required for the high confidence class.
	HighSamples int
	// WarnOffset is the absolute offset at which an explicit warning is
	// produced.
	WarnOffset time.Duration
	// MaxOffset is the absolute offset defining the compensatable window and
	// the maximum bounded bootstrap scan range.
	MaxOffset time.Duration
}

// DefaultConfig returns the production default estimator configuration.
func DefaultConfig() Config {
	return Config{
		MinSamples:  DefaultMinSamples,
		HighSamples: DefaultHighSamples,
		WarnOffset:  DefaultWarnOffset,
		MaxOffset:   DefaultMaxOffset,
	}
}

// Normalize returns a copy of the configuration with zero and invalid values
// replaced by safe defaults and enforces the invariant WarnOffset <=
// MaxOffset.
func (c Config) Normalize() Config {
	if c.MinSamples < 1 {
		c.MinSamples = DefaultMinSamples
	}

	if c.HighSamples <= c.MinSamples {
		c.HighSamples = max(DefaultHighSamples, c.MinSamples+1)
	}

	if c.WarnOffset <= 0 {
		c.WarnOffset = DefaultWarnOffset
	}

	if c.MaxOffset <= 0 {
		c.MaxOffset = DefaultMaxOffset
	}

	if c.WarnOffset > c.MaxOffset {
		c.WarnOffset = c.MaxOffset
	}

	return c
}

// Policy is the per-observation confidence policy. The TOTP period is
// supplied per user configuration because different TOTP configurations may
// use different periods.
type Policy struct {
	// MinSamples is the sample threshold for compensation.
	MinSamples int
	// HighSamples is the sample threshold for high confidence.
	HighSamples int
	// Period is the TOTP period used as the quantization unit for consistency.
	Period time.Duration
}

// Notice is the explicit drift state attached to a validation result.
type Notice struct {
	// User is the username the notice belongs to.
	User string `json:"user"`
	// Offset is the signed estimated device-server offset.
	Offset time.Duration `json:"offset"`
	// AbsOffset is the absolute value of Offset.
	AbsOffset time.Duration `json:"abs_offset"`
	// Samples is the number of samples behind the estimate.
	Samples int `json:"samples"`
	// Confidence is the confidence class of the estimate.
	Confidence Confidence `json:"confidence"`
	// Score is the numeric confidence score.
	Score float64 `json:"confidence_score"`
	// WarnAt is the configured warning threshold.
	WarnAt time.Duration `json:"warn_offset"`
	// Max is the configured hard compensation limit.
	Max time.Duration `json:"max_offset"`
	// Direction is the clock direction: fast, slow or synced.
	Direction Direction `json:"direction"`
	// Warning is true when the offset reaches the warning threshold.
	Warning bool `json:"warning"`
	// Exceeded is true when the offset is strictly beyond the hard limit.
	Exceeded bool `json:"exceeded"`
	// Message is a human readable, actionable description of the drift.
	Message string `json:"message"`
}

// Decision is the estimator output used by the validation path.
type Decision struct {
	// Record is the table row the decision is based on, as a copy.
	Record Record
	// Found reports whether a row exists for the user.
	Found bool
	// Apply reports whether the recorded offset should shift the validation
	// clock.
	Apply bool
	// Reason is the machine readable decision reason.
	Reason Reason
	// Notice is the drift notice derived from the record, when a row exists.
	Notice *Notice
}

// DirectionOf returns the direction for a signed offset.
func DirectionOf(offset time.Duration) Direction {
	switch {
	case offset > 0:
		return DirectionFast
	case offset < 0:
		return DirectionSlow
	default:
		return DirectionSynced
	}
}

// AbsDuration returns the absolute value of a duration.
func AbsDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}

	return d
}

// OffsetFromSteps converts a matched TOTP step and the server current step into
// the signed device-minus-server offset. Both steps are absolute Unix counters
// divided by the same period.
func OffsetFromSteps(matchedStep, serverStep uint64, period time.Duration) time.Duration {
	return time.Duration(int64(matchedStep)-int64(serverStep)) * period
}

// BuildNotice derives a notice from a record and the configured thresholds.
func BuildNotice(record Record, warnAt, max time.Duration) *Notice {
	abs := AbsDuration(record.Offset)
	direction := DirectionOf(record.Offset)

	notice := &Notice{
		User:       record.User,
		Offset:     record.Offset,
		AbsOffset:  abs,
		Samples:    record.Samples,
		Confidence: record.Confidence,
		Score:      record.Score,
		WarnAt:     warnAt,
		Max:        max,
		Direction:  direction,
		Warning:    abs >= warnAt,
		Exceeded:   abs > max,
	}

	notice.Message = notice.HumanMessage()

	return notice
}

// HumanMessage returns an actionable English message describing the drift. It
// returns an empty string when the offset is below the warning threshold.
func (n *Notice) HumanMessage() string {
	seconds := int64(math.Round(n.AbsOffset.Seconds()))
	limitSeconds := int64(math.Round(n.Max.Seconds()))

	switch {
	case n.Exceeded && n.Direction == DirectionSlow:
		return fmt.Sprintf(
			"The clock on your device appears to be about %d seconds behind the server, which is beyond the allowed drift of %d seconds. Please enable automatic date and time (or synchronize your clock), then try the one-time password again.",
			seconds, limitSeconds,
		)
	case n.Exceeded && n.Direction == DirectionFast:
		return fmt.Sprintf(
			"The clock on your device appears to be about %d seconds ahead of the server, which is beyond the allowed drift of %d seconds. Please enable automatic date and time (or synchronize your clock), then try the one-time password again.",
			seconds, limitSeconds,
		)
	case n.Warning && n.Direction == DirectionSlow:
		return fmt.Sprintf(
			"Your device clock is about %d seconds behind the server. The code was accepted using drift compensation, but please synchronize your device clock to avoid authentication failures.",
			seconds,
		)
	case n.Warning && n.Direction == DirectionFast:
		return fmt.Sprintf(
			"Your device clock is about %d seconds ahead of the server. The code was accepted using drift compensation, but please synchronize your device clock to avoid authentication failures.",
			seconds,
		)
	default:
		return ""
	}
}

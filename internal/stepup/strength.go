// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import "fmt"

// Strength is the ordered authentication strength of a bound session. Higher
// values represent stronger or more recently re-verified authentication. The
// numeric ordering is the security invariant of the step-up state machine: an
// upgrade may only move a session to an equal or greater strength, never to a
// lower one.
type Strength int

const (
	// StrengthNone means there is no authenticated principal (an anonymous
	// request). It maps to authorization.Bypass only when a policy explicitly
	// treats an operation as public.
	StrengthNone Strength = 0

	// StrengthOneFactor is a completed primary login (for example a password).
	// It is the baseline sufficient for low-sensitivity operations such as
	// viewing the ordinary dashboard. It is numerically aligned with
	// authentication.OneFactor and authorization.OneFactor.
	StrengthOneFactor Strength = 1

	// StrengthTwoFactor is a completed primary login plus a second factor. It
	// is numerically aligned with authentication.TwoFactor and
	// authorization.TwoFactor.
	StrengthTwoFactor Strength = 2

	// StrengthElevated is a fresh, session-bound step-up re-authentication
	// performed specifically for a sensitive operation, such as exporting all
	// credentials or deleting second-factor material. The grant is time
	// bounded by the upgrade TTL.
	StrengthElevated Strength = 3

	// StrengthMaximum is the strongest tier, reserved for the most sensitive
	// operations such as bulk credential export.
	StrengthMaximum Strength = 4
)

// Valid reports whether s is one of the defined strength tiers.
func (s Strength) Valid() bool {
	return s >= StrengthNone && s <= StrengthMaximum
}

// AtLeast reports whether s satisfies required using the inclusive boundary
// rule: a session whose strength is exactly equal to the requirement is
// authorized. This is the rule exercised by the "strength exactly meets the
// threshold" edge case.
func (s Strength) AtLeast(required Strength) bool {
	return s >= required
}

// MaxStrength returns the greater of a and b.
func MaxStrength(a, b Strength) Strength {
	if a >= b {
		return a
	}

	return b
}

// String returns the stable machine-readable name of the strength tier.
func (s Strength) String() string {
	switch s {
	case StrengthNone:
		return "none"
	case StrengthOneFactor:
		return "one_factor"
	case StrengthTwoFactor:
		return "two_factor"
	case StrengthElevated:
		return "elevated"
	case StrengthMaximum:
		return "maximum"
	default:
		return fmt.Sprintf("invalid(%d)", int(s))
	}
}

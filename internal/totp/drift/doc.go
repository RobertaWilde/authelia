// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package drift implements per-user TOTP clock drift estimation and the
// window compensation decisions consumed by the TOTP validation provider.
//
// The table maintained by this package has exactly the shape required by the
// drift compensation design: one row per user keyed by the username, carrying
// the observed offset, the number of samples behind the estimate and the
// derived confidence.
//
// Sign convention: an offset is the authenticator device clock minus the
// Authelia server clock. A positive offset means the device clock is ahead
// (fast); a negative offset means it is behind (slow). The motivating incident
// is a phone one minute slow, which produces an offset of -60 seconds and
// makes every uncompensated TOTP code fall outside the default skew window.
package drift

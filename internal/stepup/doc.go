// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package stepup implements a sensitivity-driven authentication step-up state
// machine for Authelia.
//
// The problem it solves is that a single authenticated session is reused for
// operations with very different sensitivity: viewing the ordinary dashboard
// only needs the primary login, whereas exporting every credential or deleting
// second-factor material must require a fresh, stronger authentication. The
// state machine makes the required strength a per-operation policy decision
// and binds every step-up result to the session that performed it.
//
// # State machine
//
// A session moves through the following states:
//
//	StateAnonymous       no bound session (the caller must log in)
//	StateAuthenticated   the primary login is valid; only low-sensitivity ops pass
//	StateStepUpPending   a step-up challenge was issued and awaits re-authentication
//	StateElevated        a session-bound step-up grant is currently valid
//	StateExpired         a step-up grant elapsed; decisions fall back to the base
//	                     login strength without rewriting the monotonic record
//
// A decision for an operation whose required strength exceeds the effective
// strength returns DecisionStatusStepUp together with a single-flight
// Challenge. Completing the challenge records the upgraded strength and
// materializes the operations covered by that tier.
//
// # The three required tables
//
// The state is structurally split into the three tables the model mandates:
//
//   - SessionTable (会话表): one row per session, keyed by the Authelia session
//     identifier, holding the user, the base login strength and optional
//     binding attributes such as the remote IP.
//   - StrengthTable (已认证强度表): one row per session holding the monotonic
//     authenticated Strength high-water mark, the grant time and the grant
//     expiry. Strength transitions are only allowed to stay equal (idempotent
//     renewal) or increase; a lower strength is rejected with
//     ErrStrengthRegression.
//   - CoverageTable (已覆盖操作集表): the set of operation keys a session has
//     covered at its current strength. Entries are added as a set union and are
//     never removed by an upgrade; their validity is time bounded.
//
// The tables are intentionally dependency free (standard library only) so the
// decision hot path and its guarantees can be exercised directly. The
// internal/stepup/compat package bridges the legacy authorization ACL levels
// (bypass/one_factor/two_factor/deny) and the authentication.Level values of
// sessions onto this strength scale, preserving first-match-wins policy
// semantics and the existing default policy.
//
// # Performance
//
// Policy resolution uses an exact-operation index plus an ordered prefix index
// and performs no regular-expression work on the decision path. A single
// decision against 5000 policies is asserted by
// TestDecisionLatency5000Policies to stay below the 2 ms budget and is
// benchmarked by BenchmarkDecide_5000Policies.
package stepup

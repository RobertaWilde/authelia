// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"time"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

// SnapshotVersionUnknown is the version reported by a snapshot built locally without a policy source version.
const SnapshotVersionUnknown = "unknown"

// Snapshot is an immutable point-in-time view of the authorization policy. A Snapshot is never mutated after it has
// been installed on an Authorizer: a policy change produces a brand-new Snapshot which replaces the previous one
// atomically. Readers therefore never observe a partially built policy and do not need a read lock on the hot path.
type Snapshot struct {
	defaultPolicy Level
	rules         []*AccessControlRule
	mfa           bool

	// Version identifies the policy content this Snapshot was built from. Two Snapshots built from the same
	// PolicyVersion compare equal via Equal and must not trigger a rebuild.
	version string

	// BuiltAt is the time at which this Snapshot was constructed.
	builtAt time.Time

	// Source is the name of the PolicySource the Snapshot originated from, useful in logs and health output.
	source string
}

// NewSnapshot builds an immutable Snapshot from the given configuration. The version and source describe the origin
// of the configuration content so that fleet-wide rollout can be compared against the version a control plane
// considers current.
func NewSnapshot(config *schema.Configuration, version, source string, builtAt time.Time) (snapshot *Snapshot) {
	if builtAt.IsZero() {
		builtAt = time.Now()
	}

	if version == "" {
		version = SnapshotVersionUnknown
	}

	snapshot = &Snapshot{
		defaultPolicy: NewLevel(config.AccessControl.DefaultPolicy),
		rules:         NewAccessControlRules(config.AccessControl),
		version:       version,
		builtAt:       builtAt,
		source:        source,
	}

	if snapshot.defaultPolicy == TwoFactor {
		snapshot.mfa = true

		return snapshot
	}

	for _, rule := range snapshot.rules {
		if rule.Policy == TwoFactor {
			snapshot.mfa = true

			return snapshot
		}
	}

	snapshot.mfa = isOpenIDConnectMFA(config)

	return snapshot
}

// Version returns the policy version the Snapshot was built from.
func (s *Snapshot) Version() string {
	return s.version
}

// Source returns the name of the policy source the Snapshot originated from.
func (s *Snapshot) Source() string {
	return s.source
}

// BuiltAt returns the time the Snapshot was constructed.
func (s *Snapshot) BuiltAt() time.Time {
	return s.builtAt
}

// Equal reports whether two Snapshots represent the same policy version. Snapshots carrying the unknown version never
// compare equal because their content cannot be deduplicated safely.
func (s *Snapshot) Equal(other *Snapshot) bool {
	if s == nil || other == nil {
		return s == other
	}

	if s.version == SnapshotVersionUnknown || other.version == SnapshotVersionUnknown {
		return false
	}

	return s.version == other.version && s.source == other.source
}

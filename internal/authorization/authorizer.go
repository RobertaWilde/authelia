// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/logging"
)

// Authorizer the component in charge of checking whether a user can access a given resource.
type Authorizer struct {
	snapshot atomic.Pointer[Snapshot]
	log      *logrus.Logger
}

// NewAuthorizer create an instance of authorizer with a given access control config.
func NewAuthorizer(config *schema.Configuration) (authorizer *Authorizer) {
	authorizer = &Authorizer{log: logging.Logger()}

	authorizer.snapshot.Store(NewSnapshot(config, SnapshotVersionUnknown, "", time.Now()))

	return authorizer
}

// Replace atomically installs a new Snapshot. In-flight requests finish evaluating against the Snapshot they started
// with while new requests observe the new policy immediately, so a policy change never requires restarting the
// process and no request evaluates against a half-constructed rule set. It returns false when the candidate is nil or
// carries the same version as the Snapshot currently installed.
func (p *Authorizer) Replace(candidate *Snapshot) (replaced bool) {
	if candidate == nil {
		return false
	}

	for {
		current := p.snapshot.Load()

		if current.Equal(candidate) {
			return false
		}

		if p.snapshot.CompareAndSwap(current, candidate) {
			p.log.Debugf("Replaced authorization snapshot with version '%s' from source '%s'", candidate.version, candidate.source)

			return true
		}
	}
}

// Snapshot returns the Snapshot currently installed.
func (p *Authorizer) Snapshot() *Snapshot {
	return p.snapshot.Load()
}

// Version returns the version of the Snapshot currently installed.
func (p *Authorizer) Version() string {
	return p.snapshot.Load().Version()
}

// IsSecondFactorEnabled return true if at least one policy is set to second factor.
func (p *Authorizer) IsSecondFactorEnabled() bool {
	return p.snapshot.Load().mfa
}

// GetRequiredLevel retrieve the required level of authorization to access the object.
func (p *Authorizer) GetRequiredLevel(subject Subject, object Object) (hasSubjects bool, level Level) {
	snapshot := p.snapshot.Load()

	p.log.Debugf("Check authorization of subject %s and object %s (method %s).",
		subject.String(), object.String(), object.Method)

	for _, rule := range snapshot.rules {
		if rule.IsMatch(subject, object) {
			p.log.Tracef(traceFmtACLHitMiss, "HIT", rule.Position, subject, object, object.Method, rule.Policy)

			return rule.HasSubjects, rule.Policy
		}

		p.log.Tracef(traceFmtACLHitMiss, "MISS", rule.Position, subject, object, object.Method, rule.Policy)
	}

	p.log.Debugf("No matching rule for subject %s and url %s (method %s) applying default policy", subject, object, object.Method)

	return false, snapshot.defaultPolicy
}

// GetRuleMatchResults iterates through the rules and produces a list of RuleMatchResult provided a subject and object.
func (p *Authorizer) GetRuleMatchResults(subject Subject, object Object) (results []RuleMatchResult) {
	skipped := false

	snapshot := p.snapshot.Load()

	results = make([]RuleMatchResult, len(snapshot.rules))

	for i, rule := range snapshot.rules {
		results[i] = RuleMatchResult{
			Rule:    rule,
			Skipped: skipped,

			MatchDomain:        rule.MatchesDomains(subject, object),
			MatchResources:     rule.MatchesResources(subject, object),
			MatchQuery:         rule.MatchesQuery(object),
			MatchMethods:       rule.MatchesMethods(object),
			MatchNetworks:      rule.MatchesNetworks(subject),
			MatchSubjects:      rule.MatchesSubjects(subject),
			MatchSubjectsExact: rule.MatchesSubjectExact(subject),
		}

		skipped = skipped || results[i].IsMatch()
	}

	return results
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import "strings"

// Requirement is the resolved sensitivity requirement of an operation.
type Requirement struct {
	// Operation is the operation key the requirement was resolved for.
	Operation string
	// Required is the minimum effective strength the session must hold.
	Required Strength
	// Deny is true when a policy explicitly denies the operation regardless
	// of strength (equivalent to the legacy authorization.Denied level).
	Deny bool
	// Matched reports whether at least one policy matched. When false the
	// engine's configured default requirement applies (the "no policy hit"
	// case).
	Matched bool
	// Policy is the name of the winning policy for diagnostics.
	Policy string
	// Position is the ordered position of the winning policy (1 based), or 0
	// for the default.
	Position int
}

// Policy declares the sensitivity requirement of the operations it matches.
// Policies are evaluated in slice order with first-match-wins semantics,
// matching the ordering of the existing Authelia access-control rules.
type Policy struct {
	// Name is an optional diagnostic name.
	Name string
	// Keys are exact operation keys matched by this policy.
	Keys []string
	// Prefixes are operation-key prefixes; the prefix "credentials." matches
	// every key beginning with "credentials.". A prefix of "*" matches every
	// operation.
	Prefixes []string
	// Required is the strength required when the policy matches.
	Required Strength
	// Deny marks the policy as an explicit deny. Deny takes precedence over
	// strength satisfaction.
	Deny bool
}

type exactMatch struct {
	requirement Requirement
	index       int
}

type prefixMatch struct {
	prefix      string
	requirement Requirement
	index       int
}

// PolicyEngine resolves operation keys to requirements using an exact-index
// and an ordered prefix index. The engine is immutable after construction and
// safe for concurrent use; the decision path performs no regexp compilation
// or evaluation.
type PolicyEngine struct {
	policies []Policy
	exact    map[string]exactMatch
	prefixes []prefixMatch
	wildcard *exactMatch
	defaults Requirement
}

// NewPolicyEngine builds an engine from policies and the requirement used when
// no policy matches. Policies keep their slice order for first-match-wins
// resolution.
func NewPolicyEngine(policies []Policy, defaultRequirement Requirement) *PolicyEngine {
	engine := &PolicyEngine{
		policies: append([]Policy(nil), policies...),
		exact:    make(map[string]exactMatch),
		defaults: defaultRequirement,
	}

	engine.defaults.Matched = false
	engine.defaults.Position = 0

	for index, policy := range engine.policies {
		requirement := Requirement{
			Required: policy.Required,
			Deny:     policy.Deny,
			Matched:  true,
			Policy:   policy.Name,
			Position: index + 1,
		}

		for _, key := range policy.Keys {
			if key == "" {
				continue
			}

			if key == "*" {
				match := exactMatch{requirement: requirement, index: index}
				engine.wildcard = &match

				continue
			}

			if _, exists := engine.exact[key]; !exists {
				engine.exact[key] = exactMatch{requirement: requirement, index: index}
			}
		}

		for _, prefix := range policy.Prefixes {
			if prefix == "" {
				continue
			}

			if prefix == "*" {
				match := exactMatch{requirement: requirement, index: index}
				engine.wildcard = &match

				continue
			}

			engine.prefixes = append(engine.prefixes, prefixMatch{
				prefix:      prefix,
				requirement: requirement,
				index:       index,
			})
		}
	}

	return engine
}

// Resolve returns the requirement for an operation key. The winning policy is
// the earliest ordered policy that matches via an exact key, a prefix or the
// wildcard; when none matches the configured default is returned with
// Matched=false.
func (e *PolicyEngine) Resolve(operation string) Requirement {
	best := e.defaults
	bestIndex := int(^uint(0) >> 1)

	if match, ok := e.exact[operation]; ok && match.index < bestIndex {
		best = match.requirement
		bestIndex = match.index
	}

	for _, match := range e.prefixes {
		if match.index >= bestIndex {
			continue
		}

		if strings.HasPrefix(operation, match.prefix) {
			best = match.requirement
			bestIndex = match.index
		}
	}

	if e.wildcard != nil && e.wildcard.index < bestIndex {
		best = e.wildcard.requirement
	}

	best.Operation = operation

	return best
}

// Len returns the number of policies in the engine.
func (e *PolicyEngine) Len() int {
	return len(e.policies)
}

// Policies returns a copy of the engine's ordered policies.
func (e *PolicyEngine) Policies() []Policy {
	return append([]Policy(nil), e.policies...)
}

// NewSensitivityPolicyEngine is a convenience constructor mapping operation
// keys to the required strength, with the given default for unmatched keys.
func NewSensitivityPolicyEngine(requirements map[string]Strength, defaultStrength Strength) *PolicyEngine {
	policies := make([]Policy, 0, len(requirements))

	for operation, required := range requirements {
		policies = append(policies, Policy{
			Name:     "sensitivity:" + operation,
			Keys:     []string{operation},
			Required: required,
		})
	}

	return NewPolicyEngine(policies, Requirement{Required: defaultStrength})
}

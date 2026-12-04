// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package compat bridges the sensitivity-driven step-up state machine with
// Authelia's existing authorization policy model and session authentication
// levels. It keeps the new state machine compatible with the shipped ACL
// policies: the legacy first-match-wins authorization.Level result is mapped
// onto the ordered Strength scale and combined with any per-operation
// sensitivity requirement by taking the stronger floor (or a deny).
package compat

import (
	"time"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/session"
	"github.com/authelia/authelia/v4/internal/stepup"
)

// StrengthFromAuthenticationLevel maps a session's authentication.Level (the
// result of its factor references) onto the step-up strength scale. The base
// tiers share their numeric values so a one-factor session starts at
// StrengthOneFactor and a two-factor session at StrengthTwoFactor.
func StrengthFromAuthenticationLevel(level authentication.Level) stepup.Strength {
	switch level {
	case authentication.TwoFactor:
		return stepup.StrengthTwoFactor
	case authentication.OneFactor:
		return stepup.StrengthOneFactor
	default:
		return stepup.StrengthNone
	}
}

// RequirementFromACLLevel maps the winning authorization.Level of an existing
// access-control evaluation to a step-up Requirement. The authorization.Denied
// level becomes a deny requirement; authorization.Bypass becomes the public
// StrengthNone tier.
func RequirementFromACLLevel(level authorization.Level) stepup.Requirement {
	switch level {
	case authorization.Bypass:
		return stepup.Requirement{Required: stepup.StrengthNone, Matched: true, Policy: "acl:bypass"}
	case authorization.OneFactor:
		return stepup.Requirement{Required: stepup.StrengthOneFactor, Matched: true, Policy: "acl:one_factor"}
	case authorization.TwoFactor:
		return stepup.Requirement{Required: stepup.StrengthTwoFactor, Matched: true, Policy: "acl:two_factor"}
	case authorization.Denied:
		return stepup.Requirement{Deny: true, Matched: true, Policy: "acl:deny"}
	default:
		return stepup.Requirement{Required: stepup.StrengthOneFactor, Matched: true, Policy: "acl:unknown"}
	}
}

// ACLResolver is the subset of *authorization.Authorizer used to evaluate an
// existing access-control policy for a subject/object pair.
type ACLResolver interface {
	GetRequiredLevel(subject authorization.Subject, object authorization.Object) (hasSubjects bool, level authorization.Level)
}

// Combine merges the legacy ACL requirement and an operation sensitivity
// requirement. A deny from either source wins; otherwise the effective
// requirement is the stronger of the two strengths.
func Combine(acl, sensitivity stepup.Requirement) stepup.Requirement {
	if acl.Deny || sensitivity.Deny {
		return stepup.Requirement{
			Deny:     true,
			Matched:  true,
			Policy:   joinPolicyNames(acl.Policy, sensitivity.Policy, "deny"),
			Required: stepup.MaxStrength(acl.Required, sensitivity.Required),
		}
	}

	return stepup.Requirement{
		Required: stepup.MaxStrength(acl.Required, sensitivity.Required),
		Deny:     false,
		Matched:  acl.Matched || sensitivity.Matched,
		Policy:   joinPolicyNames(acl.Policy, sensitivity.Policy),
		Position: firstNonZeroPosition(acl.Position, sensitivity.Position),
	}
}

// ResolveRequest evaluates the legacy ACL for the given subject/object and
// the sensitivity engine for the operation key, then combines them into the
// effective requirement. When sensitivity is nil only the ACL result is
// used. The fallback is used for the sensitivity engine's unmatched operations
// and should mirror the configured default policy.
func ResolveRequest(acl ACLResolver, sensitivity *stepup.PolicyEngine, operationKey string, subject authorization.Subject, object authorization.Object, fallback stepup.Requirement) stepup.Requirement {
	_, level := acl.GetRequiredLevel(subject, object)
	aclRequirement := RequirementFromACLLevel(level)

	sensitivityRequirement := fallback
	if sensitivity != nil {
		sensitivityRequirement = sensitivity.Resolve(operationKey)
	}

	return Combine(aclRequirement, sensitivityRequirement)
}

// BindUserSession binds an Authelia user session into the step-up manager,
// using the session public identifier as the binding key and the session's
// current authentication level as the base strength. The remote IP anchors the
// step-up state to the same client context when provided.
func BindUserSession(manager *stepup.Manager, userSession session.UserSession, passkey2FA bool, now time.Time, remoteIP string) (stepup.SessionRecord, error) {
	base := StrengthFromAuthenticationLevel(userSession.AuthenticationLevel(passkey2FA))

	return manager.BindSession(userSession.PublicID, userSession.Username, base, now, stepup.SessionBinding{
		RemoteIP: remoteIP,
	})
}

func joinPolicyNames(names ...string) string {
	result := ""

	for _, name := range names {
		if name == "" {
			continue
		}

		if result == "" {
			result = name
		} else {
			result += "+" + name
		}
	}

	return result
}

func firstNonZeroPosition(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}

	return 0
}

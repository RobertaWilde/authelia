// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compat_test

import (
	"testing"
	"time"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/authorization"
	"github.com/authelia/authelia/v4/internal/session"
	"github.com/authelia/authelia/v4/internal/stepup"
	"github.com/authelia/authelia/v4/internal/stepup/compat"
)

func newTestUserSession(username, publicID string) session.UserSession {
	userSession := session.NewUserSession(username)
	userSession.PublicID = publicID
	userSession.SetOneFactorPassword(time.Unix(1700000000, 0).UTC(), false)

	return userSession
}

type fakeACLResolver struct {
	level authorization.Level
}

func (f fakeACLResolver) GetRequiredLevel(_ authorization.Subject, _ authorization.Object) (bool, authorization.Level) {
	return false, f.level
}

func TestStrengthFromAuthenticationLevel(t *testing.T) {
	cases := []struct {
		level authentication.Level
		want  stepup.Strength
	}{
		{authentication.NotAuthenticated, stepup.StrengthNone},
		{authentication.OneFactor, stepup.StrengthOneFactor},
		{authentication.TwoFactor, stepup.StrengthTwoFactor},
	}

	for _, tc := range cases {
		if got := compat.StrengthFromAuthenticationLevel(tc.level); got != tc.want {
			t.Fatalf("StrengthFromAuthenticationLevel(%s) = %s, want %s", tc.level, got, tc.want)
		}
	}
}

func TestRequirementFromACLLevel(t *testing.T) {
	if req := compat.RequirementFromACLLevel(authorization.Bypass); req.Required != stepup.StrengthNone || req.Deny {
		t.Fatalf("bypass mapping wrong: %+v", req)
	}

	if req := compat.RequirementFromACLLevel(authorization.OneFactor); req.Required != stepup.StrengthOneFactor {
		t.Fatalf("one_factor mapping wrong: %+v", req)
	}

	if req := compat.RequirementFromACLLevel(authorization.TwoFactor); req.Required != stepup.StrengthTwoFactor {
		t.Fatalf("two_factor mapping wrong: %+v", req)
	}

	if req := compat.RequirementFromACLLevel(authorization.Denied); !req.Deny {
		t.Fatalf("deny mapping must set Deny: %+v", req)
	}
}

func TestCombineTakesStrongerFloorAndDenyWins(t *testing.T) {
	acl := compat.RequirementFromACLLevel(authorization.TwoFactor)
	sensitive := stepup.Requirement{Required: stepup.StrengthElevated, Matched: true, Policy: "sensitivity:export"}

	combined := compat.Combine(acl, sensitive)
	if combined.Deny || combined.Required != stepup.StrengthElevated {
		t.Fatalf("expected elevated floor, got %+v", combined)
	}

	weakSensitive := stepup.Requirement{Required: stepup.StrengthOneFactor, Matched: true}
	if combined := compat.Combine(acl, weakSensitive); combined.Required != stepup.StrengthTwoFactor {
		t.Fatalf("ACL two_factor must remain the floor, got %+v", combined)
	}

	denyACL := compat.RequirementFromACLLevel(authorization.Denied)
	if combined := compat.Combine(denyACL, sensitive); !combined.Deny {
		t.Fatalf("ACL deny must win over sensitivity, got %+v", combined)
	}

	denySensitive := stepup.Requirement{Deny: true, Matched: true, Policy: "sensitive-deny"}
	if combined := compat.Combine(acl, denySensitive); !combined.Deny {
		t.Fatalf("sensitivity deny must win, got %+v", combined)
	}
}

func TestResolveRequestCombinesACLAndSensitivity(t *testing.T) {
	sensitivity := stepup.NewPolicyEngine([]stepup.Policy{
		{Name: "export-high", Keys: []string{"credentials.export_all"}, Required: stepup.StrengthElevated},
	}, stepup.Requirement{Required: stepup.StrengthOneFactor})

	subject := authorization.Subject{Username: "alice"}
	object := authorization.Object{}

	// ACL requires only one factor; the operation sensitivity raises the floor
	// to elevated.
	req := compat.ResolveRequest(fakeACLResolver{level: authorization.OneFactor}, sensitivity, "credentials.export_all", subject, object, stepup.Requirement{Required: stepup.StrengthOneFactor})
	if req.Deny || req.Required != stepup.StrengthElevated {
		t.Fatalf("expected combined elevated requirement, got %+v", req)
	}

	// An operation without a sensitivity rule keeps the ACL floor.
	req = compat.ResolveRequest(fakeACLResolver{level: authorization.TwoFactor}, sensitivity, "dashboard.view", subject, object, stepup.Requirement{Required: stepup.StrengthOneFactor})
	if req.Required != stepup.StrengthTwoFactor {
		t.Fatalf("expected ACL two_factor floor, got %+v", req)
	}

	// An ACL deny propagates.
	req = compat.ResolveRequest(fakeACLResolver{level: authorization.Denied}, sensitivity, "credentials.export_all", subject, object, stepup.Requirement{Required: stepup.StrengthOneFactor})
	if !req.Deny {
		t.Fatalf("expected deny from ACL, got %+v", req)
	}

	// Nil sensitivity engine means the ACL result alone is used.
	req = compat.ResolveRequest(fakeACLResolver{level: authorization.OneFactor}, nil, "anything", subject, object, stepup.Requirement{})
	if req.Required != stepup.StrengthOneFactor || req.Policy != "acl:one_factor" {
		t.Fatalf("expected ACL-only requirement, got %+v", req)
	}
}

func TestBindUserSessionBindsUpgradeStateToSession(t *testing.T) {
	clock := stepup.NewMutableClock(time.Unix(1700000000, 0).UTC())
	manager := stepup.NewManagerWithPolicies(stepup.Config{Clock: clock}, []stepup.Policy{
		{Name: "export", Keys: []string{"credentials.export_all"}, Required: stepup.StrengthElevated},
		{Name: "dashboard", Keys: []string{"dashboard.view"}, Required: stepup.StrengthOneFactor},
	})

	userSession := newTestUserSession("alice", "pub-session-1")

	record, err := compat.BindUserSession(manager, userSession, false, clock.Now(), "10.0.0.1")
	if err != nil {
		t.Fatalf("BindUserSession: %v", err)
	}

	if record.ID != "pub-session-1" || record.Username != "alice" || record.BaseStrength != stepup.StrengthOneFactor {
		t.Fatalf("unexpected binding record: %+v", record)
	}

	low := manager.Decide(stepup.DecisionRequest{SessionID: "pub-session-1", Operation: "dashboard.view", Now: clock.Now(), RemoteIP: "10.0.0.1"})
	if low.Status != stepup.DecisionAllow {
		t.Fatalf("low-sensitivity dashboard should pass after one login, got %s: %s", low.Status, low.Reason)
	}

	high := manager.Decide(stepup.DecisionRequest{SessionID: "pub-session-1", Operation: "credentials.export_all", Now: clock.Now(), RemoteIP: "10.0.0.1"})
	if high.Status != stepup.DecisionStepUp || high.Challenge == nil {
		t.Fatalf("sensitive export must require a session-bound step-up, got %s: %s", high.Status, high.Reason)
	}

	if high.Challenge.SessionID != "pub-session-1" {
		t.Fatalf("challenge must be bound to the session, got %+v", high.Challenge)
	}
}

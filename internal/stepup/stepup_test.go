// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixedClock() *MutableClock {
	return NewMutableClock(time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC))
}

func scenarioPolicies() []Policy {
	return []Policy{
		{Name: "dashboard-low-sensitivity", Keys: []string{"dashboard.view"}, Required: StrengthOneFactor},
		{Name: "credentials-export-all", Keys: []string{"credentials.export_all"}, Required: StrengthElevated},
		{Name: "credentials-delete-prefix", Prefixes: []string{"credentials.delete."}, Required: StrengthElevated},
		{Name: "admin-bulk-prefix", Prefixes: []string{"admin."}, Required: StrengthMaximum},
		{Name: "explicit-deny", Keys: []string{"credentials.destroy_everything"}, Deny: true},
	}
}

func bindTestSession(t *testing.T, manager *Manager, clock *MutableClock, sessionID, username string, base Strength) {
	t.Helper()

	if _, err := manager.BindSession(sessionID, username, base, clock.Now(), SessionBinding{RemoteIP: "10.0.0.1"}); err != nil {
		t.Fatalf("BindSession(%s): %v", sessionID, err)
	}
}

// TestEdge_NoPolicyMatch covers the "no policy hit" boundary: resolution falls
// back to the configured default requirement (which mirrors the existing ACL
// default policy), while an explicitly default-deny engine denies.
func TestEdge_NoPolicyMatch(t *testing.T) {
	clock := fixedClock()

	t.Run("default requires login and bound low-strength session passes", func(t *testing.T) {
		manager := NewManager(Config{Clock: clock, DefaultRequired: StrengthOneFactor})
		bindTestSession(t, manager, clock, "sess-default", "alice", StrengthOneFactor)

		decision := manager.Decide(DecisionRequest{SessionID: "sess-default", Operation: "totally.unknown.operation", Now: clock.Now()})
		if decision.Status != DecisionAllow {
			t.Fatalf("expected allow for unmatched op under login default, got %s: %s", decision.Status, decision.Reason)
		}

		if decision.PolicyPosition != 0 || decision.Policy != "" || decision.Required != StrengthOneFactor {
			t.Fatalf("expected default requirement (position 0, no policy), got %+v", decision)
		}
	})

	t.Run("unbound session is unauthenticated under a login default", func(t *testing.T) {
		manager := NewManager(Config{Clock: clock, DefaultRequired: StrengthOneFactor})

		decision := manager.Decide(DecisionRequest{SessionID: "missing", Operation: "totally.unknown.operation", Now: clock.Now()})
		if decision.Status != DecisionUnauthenticated {
			t.Fatalf("expected unauthenticated, got %s: %s", decision.Status, decision.Reason)
		}
	})

	t.Run("default deny applies when configured", func(t *testing.T) {
		manager := NewManager(Config{Clock: clock, DefaultDeny: true})
		bindTestSession(t, manager, clock, "sess-deny-default", "alice", StrengthMaximum)

		decision := manager.Decide(DecisionRequest{SessionID: "sess-deny-default", Operation: "totally.unknown.operation", Now: clock.Now()})
		if decision.Status != DecisionDeny {
			t.Fatalf("expected deny for unmatched op under default-deny, got %s: %s", decision.Status, decision.Reason)
		}
	})

	t.Run("default none is public and admits anonymous requests", func(t *testing.T) {
		manager := NewManager(Config{Clock: clock, DefaultRequired: StrengthNone})

		decision := manager.Decide(DecisionRequest{SessionID: "", Operation: "public.health", Now: clock.Now()})
		if decision.Status != DecisionAllow {
			t.Fatalf("expected allow for public default, got %s: %s", decision.Status, decision.Reason)
		}
	})

	t.Run("engine reports no match", func(t *testing.T) {
		engine := NewPolicyEngine(nil, Requirement{Required: StrengthOneFactor})

		requirement := engine.Resolve("anything")
		if requirement.Matched {
			t.Fatal("expected Matched=false for an empty policy set")
		}
	})
}

// TestEdge_StrengthExactlyMeetsThreshold covers the inclusive boundary: a
// session whose strength is exactly the required tier is authorized, while
// one tier below still triggers a step-up.
func TestEdge_StrengthExactlyMeetsThreshold(t *testing.T) {
	cases := []struct {
		name     string
		required Strength
		held     Strength
		want     DecisionStatus
	}{
		{name: "one factor exactly", required: StrengthOneFactor, held: StrengthOneFactor, want: DecisionAllow},
		{name: "two factor exactly", required: StrengthTwoFactor, held: StrengthTwoFactor, want: DecisionAllow},
		{name: "elevated exactly", required: StrengthElevated, held: StrengthElevated, want: DecisionAllow},
		{name: "maximum exactly", required: StrengthMaximum, held: StrengthMaximum, want: DecisionAllow},
		{name: "one below elevated", required: StrengthElevated, held: StrengthTwoFactor, want: DecisionStepUp},
		{name: "one below maximum", required: StrengthMaximum, held: StrengthElevated, want: DecisionStepUp},
		{name: "login below two factor", required: StrengthTwoFactor, held: StrengthOneFactor, want: DecisionStepUp},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := fixedClock()
			manager := NewManagerWithPolicies(Config{Clock: clock, DefaultRequired: StrengthNone}, []Policy{
				{Name: "boundary-op", Keys: []string{"op.boundary"}, Required: tc.required},
			})

			sessionID := "sess-boundary"
			bindTestSession(t, manager, clock, sessionID, "alice", StrengthOneFactor)

			if tc.held > StrengthOneFactor {
				if _, err := manager.GrantUpgrade(sessionID, tc.held, time.Hour, clock.Now(), "op.boundary"); err != nil {
					t.Fatalf("GrantUpgrade(%s): %v", tc.held, err)
				}
			}

			decision := manager.Evaluate(DecisionRequest{SessionID: sessionID, Operation: "op.boundary", Now: clock.Now()})
			if decision.Status != tc.want {
				t.Fatalf("required=%s held=%s: status=%s reason=%s, want %s", tc.required, tc.held, decision.Status, decision.Reason, tc.want)
			}

			if tc.want == DecisionAllow && !decision.Allowed {
				t.Fatalf("expected Allowed=true for %s == %s", tc.held, tc.required)
			}
		})
	}
}

// TestEdge_UpgradeExpiresMidway covers time-bounded upgrades: an upgrade that
// expires while the session is in use stops satisfying the sensitive operation
// (the decision falls back to base strength and demands another step-up),
// the monotonic high-water record is not rewritten, and a re-upgrade works.
// It also covers expiry of the pending challenge itself.
//
//nolint:gocyclo // sequential expiry scenario with multiple phases.
func TestEdge_UpgradeExpiresMidway(t *testing.T) {
	clock := NewMutableClock(time.Unix(1700000000, 0).UTC())
	manager := NewManagerWithPolicies(Config{
		Clock:           clock,
		DefaultRequired: StrengthOneFactor,
		UpgradeTTL:      10 * time.Minute,
		ChallengeTTL:    5 * time.Minute,
	}, scenarioPolicies())

	const sessionID = "sess-expiry"

	const operation = "credentials.export_all"

	bindTestSession(t, manager, clock, sessionID, "alice", StrengthOneFactor)

	first := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()})
	if first.Status != DecisionStepUp || first.Challenge == nil {
		t.Fatalf("expected step-up with challenge, got status=%s reason=%s", first.Status, first.Reason)
	}

	result, err := manager.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: first.Challenge.ID,
		Strength:    StrengthElevated,
		Now:         clock.Now(),
	})
	if err != nil {
		t.Fatalf("CompleteUpgrade: %v", err)
	}

	if !result.Increased {
		t.Fatal("first upgrade should increase the strength")
	}

	if allowed := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()}); allowed.Status != DecisionAllow {
		t.Fatalf("sensitive op should be allowed right after upgrade, got %s: %s", allowed.Status, allowed.Reason)
	}

	// Simulate time passing beyond the upgrade TTL while the session stays open.
	clock.Advance(10*time.Minute + time.Second)

	evaluated := manager.Evaluate(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()})
	if evaluated.Status != DecisionStepUp {
		t.Fatalf("expected step-up after upgrade expiry, got %s: %s", evaluated.Status, evaluated.Reason)
	}

	if evaluated.State != StateExpired {
		t.Fatalf("expected state %s, got %s", StateExpired, evaluated.State)
	}

	if evaluated.Current != StrengthOneFactor {
		t.Fatalf("effective strength should fall back to base %s, got %s", StrengthOneFactor, evaluated.Current)
	}

	record, ok := manager.Strengths().Get(sessionID)
	if !ok {
		t.Fatal("strength row missing")
	}

	if record.Strength != StrengthElevated {
		t.Fatalf("monotonic high-water must remain %s after expiry, got %s", StrengthElevated, record.Strength)
	}

	if manager.Coverage().Valid(sessionID, operation, clock.Now()) {
		t.Fatal("coverage entry must be invalid after its expiry")
	}

	// The request entry point issues the re-upgrade challenge; the read-only
	// evaluation above proved the expiry was detected.
	expired := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()})
	if expired.Status != DecisionStepUp || expired.Challenge == nil {
		t.Fatalf("expected a step-up challenge after expiry, got %s: %s", expired.Status, expired.Reason)
	}

	// Re-upgrade at the later time with the same tier is a renewal and restores
	// access; the strength column does not regress.
	renewed, err := manager.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: expired.Challenge.ID,
		Strength:    StrengthElevated,
		Now:         clock.Now(),
	})
	if err != nil {
		t.Fatalf("re-upgrade CompleteUpgrade: %v", err)
	}

	if renewed.Increased {
		t.Fatal("same-tier re-upgrade must be an idempotent renewal, not an increase")
	}

	if allowed := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()}); allowed.Status != DecisionAllow {
		t.Fatalf("sensitive op should be allowed after renewal, got %s: %s", allowed.Status, allowed.Reason)
	}

	// A challenge left uncompleted past its own TTL is rejected at completion.
	hard := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: "admin.run_all", Now: clock.Now()})
	if hard.Status != DecisionStepUp || hard.Challenge == nil {
		t.Fatalf("expected step-up for maximum-tier op, got %s: %s", hard.Status, hard.Reason)
	}

	clock.Advance(6 * time.Minute) // challenge TTL is 5 minutes.

	_, err = manager.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: hard.Challenge.ID,
		Strength:    StrengthMaximum,
		Now:         clock.Now(),
	})

	if !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("expected ErrChallengeExpired for mid-flight expiry, got %v", err)
	}
}

// TestEdge_ConcurrentRequestsTriggerSingleUpgrade covers two requests
// simultaneously triggering the same sensitive operation: they must coalesce
// onto one session-bound challenge, the upgrade applies once and the coverage
// set contains the operation exactly once.
func TestEdge_ConcurrentRequestsTriggerSingleUpgrade(t *testing.T) {
	clock := fixedClock()
	manager := NewManagerWithPolicies(Config{Clock: clock}, scenarioPolicies())

	const sessionID = "sess-concurrent-trigger"

	const operation = "credentials.export_all"

	bindTestSession(t, manager, clock, sessionID, "bob", StrengthOneFactor)

	const goroutines = 2

	var wg sync.WaitGroup

	decisions := make([]Decision, goroutines)
	start := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		go func(index int) {
			defer wg.Done()

			<-start

			decisions[index] = manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()})
		}(i)
	}

	close(start)
	wg.Wait()

	for i, decision := range decisions {
		if decision.Status != DecisionStepUp || decision.Challenge == nil {
			t.Fatalf("concurrent request %d: expected step-up with challenge, got %s: %s", i, decision.Status, decision.Reason)
		}
	}

	if decisions[0].Challenge.ID != decisions[1].Challenge.ID {
		t.Fatalf("concurrent triggers must share one challenge, got %q and %q", decisions[0].Challenge.ID, decisions[1].Challenge.ID)
	}

	if pending := manager.PendingChallenge(sessionID, operation, clock.Now()); pending == nil || pending.ID != decisions[0].Challenge.ID {
		t.Fatal("exactly one coalesced pending challenge expected")
	}

	result, err := manager.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: decisions[0].Challenge.ID,
		Strength:    StrengthElevated,
		Now:         clock.Now(),
	})
	if err != nil {
		t.Fatalf("CompleteUpgrade: %v", err)
	}

	if !result.Increased {
		t.Fatal("the single completed upgrade must increase strength once")
	}

	allowed := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: operation, Now: clock.Now()})
	if allowed.Status != DecisionAllow {
		t.Fatalf("operation must be allowed after the coalesced upgrade, got %s: %s", allowed.Status, allowed.Reason)
	}

	count := 0

	for _, covered := range manager.Coverage().Operations(sessionID) {
		if covered == operation {
			count++
		}
	}

	if count != 1 {
		t.Fatalf("covered operation set must contain %q exactly once, got %d entries", operation, count)
	}

	if _, err := manager.CompleteUpgrade(CompleteUpgradeRequest{
		SessionID:   sessionID,
		ChallengeID: decisions[0].Challenge.ID,
		Strength:    StrengthElevated,
		Now:         clock.Now(),
	}); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("replaying a consumed one-time challenge must fail with ErrChallengeNotFound, got %v", err)
	}
}

// TestThreeTablesStructure verifies the mandated three tables exist as
// distinct structures keyed by session and that upgrades are bound to a
// session row.
func TestThreeTablesStructure(t *testing.T) {
	tables := NewTables()
	if tables.Sessions == nil || tables.Strengths == nil || tables.Coverage == nil {
		t.Fatal("NewTables must expose SessionTable, StrengthTable and CoverageTable")
	}

	manager := NewManager(Config{})
	if manager.Sessions() != manager.Tables().Sessions ||
		manager.Strengths() != manager.Tables().Strengths ||
		manager.Coverage() != manager.Tables().Coverage {
		t.Fatal("manager accessors must return the three backing tables")
	}

	if _, err := manager.GrantUpgrade("ghost-session", StrengthElevated, time.Minute, time.Now()); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("upgrade for an unbound session must fail with ErrSessionNotFound, got %v", err)
	}

	if _, err := manager.BeginUpgrade("ghost-session", "op.x", StrengthElevated, time.Now()); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("BeginUpgrade for an unbound session must fail with ErrSessionNotFound, got %v", err)
	}

	clock := fixedClock()
	bindTestSession(t, manager, clock, "s1", "alice", StrengthOneFactor)

	if manager.Sessions().Len() != 1 || manager.Strengths().Len() != 1 {
		t.Fatalf("expected one session and one strength row, sessions=%d strengths=%d", manager.Sessions().Len(), manager.Strengths().Len())
	}
}

// TestStrengthMonotonicNoRegression verifies the strength table rejects any
// transition to a lower tier while equal-tier renewals are accepted.
func TestStrengthMonotonicNoRegression(t *testing.T) {
	clock := fixedClock()
	manager := NewManager(Config{Clock: clock})

	const sessionID = "sess-monotonic"

	bindTestSession(t, manager, clock, sessionID, "alice", StrengthOneFactor)

	if _, err := manager.GrantUpgrade(sessionID, StrengthMaximum, time.Hour, clock.Now()); err != nil {
		t.Fatalf("grant maximum: %v", err)
	}

	if _, err := manager.GrantUpgrade(sessionID, StrengthOneFactor, time.Hour, clock.Now()); !errors.Is(err, ErrStrengthRegression) {
		t.Fatalf("lower strength grant must be rejected with ErrStrengthRegression, got %v", err)
	}

	record, ok := manager.Strengths().Get(sessionID)
	if !ok || record.Strength != StrengthMaximum {
		t.Fatalf("strength must remain at high-water %s, got %+v", StrengthMaximum, record)
	}

	if _, err := manager.GrantUpgrade(sessionID, StrengthMaximum, time.Hour, clock.Now()); err != nil {
		t.Fatalf("equal-tier renewal must be accepted: %v", err)
	}

	if record, _ := manager.Strengths().Get(sessionID); record.Renewals != 1 {
		t.Fatalf("expected one renewal, got %d", record.Renewals)
	}

	_, increased, err := manager.Strengths().Apply("table-direct", StrengthTwoFactor, clock.Now(), clock.Now().Add(time.Minute))
	if err != nil || !increased {
		t.Fatalf("direct insert: increased=%v err=%v", increased, err)
	}

	if _, _, err := manager.Strengths().Apply("table-direct", StrengthOneFactor, clock.Now(), clock.Now().Add(time.Minute)); !errors.Is(err, ErrStrengthRegression) {
		t.Fatalf("table-level regression must return ErrStrengthRegression, got %v", err)
	}
}

// TestCoverageSetIsUnionAndDeduplicated verifies the covered-operation set
// grows by union, deduplicates keys and refreshes validity on re-cover.
func TestCoverageSetIsUnionAndDeduplicated(t *testing.T) {
	clock := fixedClock()
	table := NewCoverageTable()
	now := clock.Now()

	if added := table.Add(CoverageRecord{SessionID: "s", Operation: "a", Strength: StrengthElevated, CoveredAt: now, ExpiresAt: now.Add(time.Minute)}); !added {
		t.Fatal("first add must report added=true")
	}

	if added := table.Add(CoverageRecord{SessionID: "s", Operation: "a", Strength: StrengthElevated, CoveredAt: now, ExpiresAt: now.Add(time.Minute)}); added {
		t.Fatal("duplicate add must report added=false")
	}

	table.Add(CoverageRecord{SessionID: "s", Operation: "b", Strength: StrengthElevated, CoveredAt: now, ExpiresAt: now.Add(time.Minute)})

	if operations := table.Operations("s"); len(operations) != 2 || operations[0] != "a" || operations[1] != "b" {
		t.Fatalf("expected sorted set [a b], got %v", operations)
	}

	if table.Count() != 2 {
		t.Fatalf("expected 2 set members, got %d", table.Count())
	}

	clock.Advance(2 * time.Minute)

	if table.Valid("s", "a", clock.Now()) {
		t.Fatal("coverage must be invalid after expiry")
	}

	// Re-cover refreshes the window without duplicating the member.
	if added := table.Add(CoverageRecord{SessionID: "s", Operation: "a", Strength: StrengthMaximum, CoveredAt: now, ExpiresAt: clock.Now().Add(time.Minute)}); added {
		t.Fatal("re-cover must not add a duplicate member")
	}

	if !table.Valid("s", "a", clock.Now()) {
		t.Fatal("re-covered entry must be valid")
	}

	if record, _ := table.Get("s", "a"); record.Strength != StrengthMaximum {
		t.Fatalf("re-cover should take the stronger tier, got %s", record.Strength)
	}

	// Entry b still carries its original one-minute window and is expired; the
	// re-covered entry a was refreshed and survives.
	if removed := table.PruneExpired(clock.Now()); removed != 1 {
		t.Fatalf("expected prune to remove exactly the expired member b, removed=%d", removed)
	}

	if operations := table.Operations("s"); len(operations) != 1 || operations[0] != "a" {
		t.Fatalf("expected only refreshed member [a] after prune, got %v", operations)
	}
}

// TestPolicyFirstMatchOrdering verifies ordered first-match-wins resolution and
// exact/prefix/wildcard indexing semantics compatible with ACL rule order.
func TestPolicyFirstMatchOrdering(t *testing.T) {
	engine := NewPolicyEngine([]Policy{
		{Name: "prefix-earlier", Prefixes: []string{"cred."}, Required: StrengthTwoFactor},
		{Name: "exact-later", Keys: []string{"cred.export"}, Required: StrengthMaximum},
		{Name: "wildcard-last", Keys: []string{"*"}, Required: StrengthOneFactor},
	}, Requirement{Required: StrengthNone})

	requirement := engine.Resolve("cred.export")
	if requirement.Policy != "prefix-earlier" || requirement.Required != StrengthTwoFactor {
		t.Fatalf("earlier matching prefix must win, got policy=%s required=%s", requirement.Policy, requirement.Required)
	}

	requirement = engine.Resolve("cred.delete")
	if requirement.Policy != "prefix-earlier" {
		t.Fatalf("prefix match expected, got %s", requirement.Policy)
	}

	requirement = engine.Resolve("anything.else")
	if requirement.Policy != "wildcard-last" || requirement.Required != StrengthOneFactor {
		t.Fatalf("wildcard policy expected, got policy=%s required=%s matched=%v", requirement.Policy, requirement.Required, requirement.Matched)
	}

	defaultEngine := NewPolicyEngine(nil, Requirement{Required: StrengthOneFactor})

	requirement = defaultEngine.Resolve("anything.else")
	if requirement.Matched || requirement.Required != StrengthOneFactor {
		t.Fatalf("default requirement expected, got %+v", requirement)
	}
}

// TestBindingMismatchDenies verifies session-bound client context checks.
func TestBindingMismatchDenies(t *testing.T) {
	clock := fixedClock()
	manager := NewManagerWithPolicies(Config{Clock: clock}, scenarioPolicies())

	const sessionID = "sess-binding"
	bindTestSession(t, manager, clock, sessionID, "alice", StrengthElevated)

	decision := manager.Decide(DecisionRequest{
		SessionID: sessionID,
		Operation: "credentials.export_all",
		Now:       clock.Now(),
		RemoteIP:  "198.51.100.7",
	})
	if decision.Status != DecisionDeny || !strings.Contains(decision.Reason, ErrBindingMismatch.Error()) {
		t.Fatalf("expected binding deny mentioning ErrBindingMismatch, got status=%s reason=%s", decision.Status, decision.Reason)
	}

	ok := manager.Decide(DecisionRequest{
		SessionID: sessionID,
		Operation: "credentials.export_all",
		Now:       clock.Now(),
		RemoteIP:  "10.0.0.1",
	})
	if ok.Status != DecisionAllow {
		t.Fatalf("matching binding IP should allow, got %s: %s", ok.Status, ok.Reason)
	}
}

// TestConcurrentUpgradeGrantsAreConsistent stresses simultaneous upgrade
// completions for one session (for example a user double-submitting the
// re-authentication). The per-session lock and the monotonic strength table
// must serialize the transitions, keep the final strength at the target tier
// and keep the covered-operation set deduplicated. It is run under -race in
// CI.
func TestConcurrentUpgradeGrantsAreConsistent(t *testing.T) {
	clock := fixedClock()
	manager := NewManager(Config{Clock: clock, DefaultRequired: StrengthOneFactor})

	const sessionID = "sess-concurrent-grants"

	bindTestSession(t, manager, clock, sessionID, "carol", StrengthOneFactor)

	const goroutines = 32

	var wg sync.WaitGroup

	start := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			_, _ = manager.GrantUpgrade(sessionID, StrengthElevated, time.Hour, clock.Now(), "credentials.export_all")
		}()
	}

	close(start)
	wg.Wait()

	record, ok := manager.Strengths().Get(sessionID)
	if !ok {
		t.Fatal("strength row missing")
	}

	if record.Strength != StrengthElevated {
		t.Fatalf("final strength must be %s, got %s", StrengthElevated, record.Strength)
	}

	// Binding inserts the base row and counts it as the first increase; exactly
	// one of the concurrent grants must raise OneFactor -> Elevated.
	if record.Increases != 2 {
		t.Fatalf("expected exactly one strength raise after the base insert, Increases=%d", record.Increases)
	}

	count := 0

	for _, operation := range manager.Coverage().Operations(sessionID) {
		if operation == "credentials.export_all" {
			count++
		}
	}

	if count != 1 {
		t.Fatalf("covered operation set must deduplicate the operation, count=%d", count)
	}
}

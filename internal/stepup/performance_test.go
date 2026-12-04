// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package stepup

import (
	"fmt"
	"testing"
	"time"
)

// maxDecisionLatency is the acceptance budget for a single authorization
// decision with 5000 loaded policies.
const maxDecisionLatency = 2 * time.Millisecond

func buildPolicies(count int) []Policy {
	policies := make([]Policy, count)

	for i := 0; i < count; i++ {
		required := StrengthOneFactor
		if i%1000 == 0 {
			required = StrengthElevated
		}

		policies[i] = Policy{
			Name:     fmt.Sprintf("policy-%05d", i),
			Keys:     []string{fmt.Sprintf("op.%05d", i)},
			Required: required,
		}
	}

	return policies
}

// TestDecisionLatency5000Policies enforces the performance gate: the average
// single decision against 5000 policies must not exceed 2 ms. The
// implementation is indexed and allocation-light, so the measured latency is
// orders of magnitude below the budget even on a loaded CI host.
func TestDecisionLatency5000Policies(t *testing.T) {
	const policyCount = 5000

	const iterations = 2000

	clock := NewMutableClock(time.Unix(1700000000, 0).UTC())
	manager := NewManagerWithPolicies(Config{
		Clock:           clock,
		DefaultRequired: StrengthOneFactor,
		UpgradeTTL:      time.Hour,
	}, buildPolicies(policyCount))

	const sessionID = "perf-session"

	if _, err := manager.BindSession(sessionID, "perf-user", StrengthElevated, clock.Now()); err != nil {
		t.Fatal(err)
	}

	// Pick a key near the end of the policy slice; resolution is indexed so
	// position does not matter, but this mirrors a worst-case linear scan.
	const target = "op.04999"

	for i := 0; i < 100; i++ {
		decision := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: target, Now: clock.Now()})
		if decision.Status != DecisionAllow {
			t.Fatalf("warmup decision not allowed: %s: %s", decision.Status, decision.Reason)
		}
	}

	start := time.Now()

	for i := 0; i < iterations; i++ {
		decision := manager.Decide(DecisionRequest{SessionID: sessionID, Operation: target, Now: clock.Now()})
		if decision.Status != DecisionAllow {
			t.Fatalf("decision %d not allowed: %s: %s", i, decision.Status, decision.Reason)
		}
	}

	elapsed := time.Since(start)
	average := elapsed / iterations

	t.Logf("loaded %d policies; %d decisions took %s; average %s per decision (budget %s)", policyCount, iterations, elapsed, average, maxDecisionLatency)

	if average > maxDecisionLatency {
		t.Fatalf("average decision latency %s exceeds the %s budget", average, maxDecisionLatency)
	}

	// Also measure the pure policy resolution at the same scale.
	engine := manager.engine

	resolveStart := time.Now()

	for i := 0; i < iterations; i++ {
		_ = engine.Resolve(target)
	}

	resolveAverage := time.Since(resolveStart) / iterations
	t.Logf("policy resolve average %s per call", resolveAverage)

	if resolveAverage > maxDecisionLatency {
		t.Fatalf("policy resolution latency %s exceeds the %s budget", resolveAverage, maxDecisionLatency)
	}
}

// BenchmarkDecide_5000Policies benchmarks the full read-only decision path
// (policy resolution plus the three-table lookups) with 5000 policies.
func BenchmarkDecide_5000Policies(b *testing.B) {
	clock := NewMutableClock(time.Unix(1700000000, 0).UTC())
	manager := NewManagerWithPolicies(Config{
		Clock:           clock,
		DefaultRequired: StrengthOneFactor,
		UpgradeTTL:      time.Hour,
	}, buildPolicies(5000))

	const sessionID = "bench-session"

	if _, err := manager.BindSession(sessionID, "bench-user", StrengthElevated, clock.Now()); err != nil {
		b.Fatal(err)
	}

	request := DecisionRequest{SessionID: sessionID, Operation: "op.02500", Now: clock.Now()}

	if decision := manager.Evaluate(request); decision.Status != DecisionAllow {
		b.Fatalf("setup decision not allowed: %s: %s", decision.Status, decision.Reason)
	}

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_ = manager.Evaluate(request)
	}
}

// BenchmarkPolicyResolve_5000Policies isolates policy resolution cost.
func BenchmarkPolicyResolve_5000Policies(b *testing.B) {
	engine := NewPolicyEngine(buildPolicies(5000), Requirement{Required: StrengthOneFactor})

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_ = engine.Resolve("op.04999")
	}
}

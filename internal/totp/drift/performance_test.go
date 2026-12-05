// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package drift

import (
	"fmt"
	"testing"
	"time"
)

// Estimate10kUsersBudget is the acceptance budget for estimating the drift
// state of 10,000 users in a single batch pass.
const Estimate10kUsersBudget = 200 * time.Millisecond

const performanceUserCount = 10_000

// seed10kUsers populates the table with 10,000 users each holding five
// consistent observations around a per-user offset.
func seed10kUsers(tb testing.TB) *Estimator {
	tb.Helper()

	e := NewEstimator(DefaultConfig())
	at := fixedTime()

	for i := 0; i < performanceUserCount; i++ {
		user := fmt.Sprintf("user-%05d", i)
		offset := time.Duration(-(i%12)+1) * testPeriod // spread between -11 and +1 periods

		for sample := 0; sample < 5; sample++ {
			e.Observe(user, offset, at.Add(time.Duration(sample)*time.Minute), testPeriod)
		}
	}

	if got := e.Table().Len(); got != performanceUserCount {
		tb.Fatalf("expected %d seeded users but the table holds %d", performanceUserCount, got)
	}

	return e
}

// TestEstimate10kUsersWithin200ms enforces the performance gate: a full drift
// estimation and decision pass over 10,000 users must not exceed 200 ms.
func TestEstimate10kUsersWithin200ms(t *testing.T) {
	e := seed10kUsers(t)

	// Warm up any lazy allocations and assert the seeded decisions are usable.
	warmup := e.EstimateAll()
	if len(warmup) != performanceUserCount {
		t.Fatalf("expected %d decisions, got %d", performanceUserCount, len(warmup))
	}

	start := time.Now()
	decisions := e.EstimateAll()
	elapsed := time.Since(start)

	if len(decisions) != performanceUserCount {
		t.Fatalf("expected %d decisions, got %d", performanceUserCount, len(decisions))
	}

	for _, decision := range decisions {
		if decision.Reason == ReasonNoRecord {
			t.Fatalf("user %s has no drift record", decision.Record.User)
		}
	}

	t.Logf("EstimateAll for %d users took %s (budget %s)", performanceUserCount, elapsed, Estimate10kUsersBudget)

	if elapsed > Estimate10kUsersBudget {
		t.Fatalf("drift estimation for %d users took %s, exceeding the %s budget", performanceUserCount, elapsed, Estimate10kUsersBudget)
	}
}

// BenchmarkEstimateAll10kUsers measures the batch estimation pass at the gate
// scale.
func BenchmarkEstimateAll10kUsers(b *testing.B) {
	e := seed10kUsers(b)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		decisions := e.EstimateAll()
		if len(decisions) != performanceUserCount {
			b.Fatalf("expected %d decisions, got %d", performanceUserCount, len(decisions))
		}
	}
}

// BenchmarkObserve10kUsers measures the per-observation estimation update
// cost for 10,000 distinct users.
func BenchmarkObserve10kUsers(b *testing.B) {
	at := fixedTime()

	for i := 0; i < b.N; i++ {
		e := NewEstimator(DefaultConfig())

		for user := 0; user < performanceUserCount; user++ {
			e.Observe(fmt.Sprintf("user-%05d", user), -60*time.Second, at, testPeriod)
		}
	}
}

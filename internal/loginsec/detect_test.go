// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/loginsec"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1_700_000_000, 0).UTC()}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func lowThresholdConfig() loginsec.DetectorConfig {
	return loginsec.DetectorConfig{
		Window:                     time.Minute,
		DistinctUsernamesThreshold: 10,
		DistinctTenantsThreshold:   3,
		NotFoundAttemptsThreshold:  10,
		NotFoundRatioThreshold:     0.8,
		Cooldown:                   time.Hour,
	}
}

func hasKind(events []loginsec.Event, kind loginsec.EventKind) bool {
	for _, event := range events {
		if event.Kind == kind {
			return true
		}
	}

	return false
}

func TestDetector_UsernameSweep(t *testing.T) {
	clock := newFakeClock()
	detector := loginsec.NewDetector(lowThresholdConfig(), loginsec.WithDetectorClock(clock.now))

	var sweepEvents []loginsec.Event

	for i := 0; i < 25; i++ {
		events := detector.Observe(loginsec.Record{
			RemoteIP: "203.0.113.10",
			Username: fmt.Sprintf("user-%03d", i),
			Outcome:  loginsec.OutcomeBadCredentials,
		})
		sweepEvents = append(sweepEvents, events...)
	}

	require.True(t, hasKind(sweepEvents, loginsec.EventUsernameSweep), "expected username sweep event, got %+v", sweepEvents)

	var sweep *loginsec.Event
	for i := range sweepEvents {
		if sweepEvents[i].Kind == loginsec.EventUsernameSweep {
			sweep = &sweepEvents[i]
		}
	}

	assert.Equal(t, "203.0.113.10", sweep.RemoteIP)
	// The event is emitted at the threshold crossing, so it carries the stats
	// observed at that moment; later attempts are suppressed by cooldown.
	assert.Equal(t, lowThresholdConfig().DistinctUsernamesThreshold, sweep.DistinctUsernames)
	assert.Equal(t, lowThresholdConfig().DistinctUsernamesThreshold, sweep.Attempts)

	// Cooldown suppresses repeated events from the same source/kind.
	more := detector.Observe(loginsec.Record{
		RemoteIP: "203.0.113.10",
		Username: "user-025",
		Outcome:  loginsec.OutcomeBadCredentials,
	})
	assert.False(t, hasKind(more, loginsec.EventUsernameSweep))

	stats := detector.Stats("203.0.113.10")
	assert.Equal(t, 26, stats.Attempts)
	assert.Equal(t, 26, stats.DistinctUsernames)
}

func TestDetector_TenantSweep(t *testing.T) {
	clock := newFakeClock()
	detector := loginsec.NewDetector(lowThresholdConfig(), loginsec.WithDetectorClock(clock.now))

	var events []loginsec.Event

	for i := 0; i < 6; i++ {
		events = append(events, detector.Observe(loginsec.Record{
			RemoteIP: "198.51.100.7",
			Tenant:   fmt.Sprintf("tenant-%d.example", i),
			Username: "alice",
			Outcome:  loginsec.OutcomeBadCredentials,
		})...)
	}

	require.True(t, hasKind(events, loginsec.EventTenantSweep), "expected tenant sweep event, got %+v", events)

	for _, event := range events {
		if event.Kind == loginsec.EventTenantSweep {
			assert.Equal(t, lowThresholdConfig().DistinctTenantsThreshold, event.DistinctTenants)
		}
	}
}

func TestDetector_NotFoundStorm(t *testing.T) {
	clock := newFakeClock()
	detector := loginsec.NewDetector(lowThresholdConfig(), loginsec.WithDetectorClock(clock.now))

	var events []loginsec.Event

	// Same username repeated against a missing account: the distinct-username
	// sweep must not fire, but the missing-principal ratio rule must.
	for i := 0; i < 12; i++ {
		events = append(events, detector.Observe(loginsec.Record{
			RemoteIP: "192.0.2.9",
			Username: "ghost",
			Outcome:  loginsec.OutcomeUnknownAccount,
		})...)
	}

	assert.False(t, hasKind(events, loginsec.EventUsernameSweep))
	require.True(t, hasKind(events, loginsec.EventNotFoundStorm), "expected not-found storm event, got %+v", events)

	for _, event := range events {
		if event.Kind == loginsec.EventNotFoundStorm {
			assert.Equal(t, lowThresholdConfig().NotFoundAttemptsThreshold, event.MissingPrincipals)
			assert.InDelta(t, 1.0, event.MissingRatio, 0.001)
		}
	}
}

func TestDetector_SourceIPIsolation(t *testing.T) {
	clock := newFakeClock()
	detector := loginsec.NewDetector(lowThresholdConfig(), loginsec.WithDetectorClock(clock.now))

	for i := 0; i < 5; i++ {
		detector.Observe(loginsec.Record{RemoteIP: "10.0.0.1", Username: fmt.Sprintf("a%d", i), Outcome: loginsec.OutcomeBadCredentials})
		detector.Observe(loginsec.Record{RemoteIP: "10.0.0.2", Username: fmt.Sprintf("b%d", i), Outcome: loginsec.OutcomeBadCredentials})
	}

	assert.Equal(t, loginsec.SourceStats{Attempts: 5, DistinctUsernames: 5}, detector.Stats("10.0.0.1"))
	assert.Equal(t, loginsec.SourceStats{Attempts: 5, DistinctUsernames: 5}, detector.Stats("10.0.0.2"))

	var events []loginsec.Event

	for i := 5; i < 10; i++ {
		events = append(events, detector.Observe(loginsec.Record{
			RemoteIP: "10.0.0.1", Username: fmt.Sprintf("a%d", i), Outcome: loginsec.OutcomeBadCredentials,
		})...)
	}

	require.True(t, hasKind(events, loginsec.EventUsernameSweep))
	for _, event := range events {
		assert.Equal(t, "10.0.0.1", event.RemoteIP)
	}

	assert.Equal(t, 5, detector.Stats("10.0.0.2").Attempts, "the quiet source must stay isolated")
}

func TestDetector_WindowExpiryPrunesOldSamples(t *testing.T) {
	config := lowThresholdConfig()
	config.Cooldown = 0

	clock := newFakeClock()
	detector := loginsec.NewDetector(config, loginsec.WithDetectorClock(clock.now))

	for i := 0; i < 10; i++ {
		detector.Observe(loginsec.Record{RemoteIP: "172.16.0.1", Username: fmt.Sprintf("old-%d", i), Outcome: loginsec.OutcomeBadCredentials})
	}

	require.Equal(t, 10, detector.Stats("172.16.0.1").Attempts)

	clock.advance(2 * time.Minute)

	events := detector.Observe(loginsec.Record{
		RemoteIP: "172.16.0.1", Username: "new-1", Outcome: loginsec.OutcomeBadCredentials,
	})

	assert.Empty(t, events, "old samples outside the window must not trigger again")
	assert.Equal(t, 1, detector.Stats("172.16.0.1").Attempts)
	assert.Equal(t, 1, detector.Stats("172.16.0.1").DistinctUsernames)
}

func TestGuard_ObserveForwardsEventsToSink(t *testing.T) {
	clock := newFakeClock()
	detector := loginsec.NewDetector(lowThresholdConfig(), loginsec.WithDetectorClock(clock.now))

	var collected []loginsec.Event

	guard := loginsec.NewGuard(
		loginsec.WithDetector(detector),
		loginsec.WithEventSink(func(event loginsec.Event) { collected = append(collected, event) }),
	)

	for i := 0; i < 10; i++ {
		guard.Observe(loginsec.Record{RemoteIP: "203.0.113.50", Username: fmt.Sprintf("sink-%d", i), Outcome: loginsec.OutcomeUnknownAccount})
	}

	assert.NotEmpty(t, collected)
	assert.True(t, hasKind(collected, loginsec.EventNotFoundStorm) || hasKind(collected, loginsec.EventUsernameSweep))
}

func TestDetector_ConcurrentObserve(t *testing.T) {
	detector := loginsec.NewDetector(loginsec.DefaultDetectorConfig())

	var wg sync.WaitGroup

	for worker := 0; worker < 8; worker++ {
		wg.Add(1)

		go func(worker int) {
			defer wg.Done()

			for i := 0; i < 200; i++ {
				detector.Observe(loginsec.Record{
					RemoteIP: fmt.Sprintf("10.%d.%d.%d", worker, i%256, (i*7)%256),
					Tenant:   fmt.Sprintf("tenant-%d", i%7),
					Username: fmt.Sprintf("user-%d-%d", worker, i),
					Outcome:  loginsec.OutcomeUnknownAccount,
				})
			}
		}(worker)
	}

	wg.Wait()

	stats := detector.Stats("10.0.0.0")
	assert.GreaterOrEqual(t, stats.Attempts, 0)
}

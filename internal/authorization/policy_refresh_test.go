// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

type refreshHookRecord struct {
	mu       sync.Mutex
	success  int
	failures int
	reloads  int
}

func (h *refreshHookRecord) OnPolicyRefresh(_, _ string, reloaded bool, err error, _ time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if err != nil {
		h.failures++

		return
	}

	h.success++

	if reloaded {
		h.reloads++
	}
}

type countingSource struct {
	*MemoryPolicySource

	versionCalls atomic.Int64
	fetchCalls   atomic.Int64
}

func (s *countingSource) CurrentVersion(ctx context.Context) (PolicyVersion, error) {
	s.versionCalls.Add(1)

	return s.MemoryPolicySource.CurrentVersion(ctx)
}

func (s *countingSource) Fetch(ctx context.Context, version PolicyVersion) (*schema.Configuration, error) {
	s.fetchCalls.Add(1)

	return s.MemoryPolicySource.Fetch(ctx, version)
}

// slowCountingSource blocks the first CurrentVersion call until release is closed. The test only closes release once
// every caller goroutine is parked, guaranteeing all of them overlap inside the singleflight window.
type slowCountingSource struct {
	countingSource

	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *slowCountingSource) CurrentVersion(ctx context.Context) (PolicyVersion, error) {
	s.versionCalls.Add(1)
	s.once.Do(func() { close(s.started) })

	select {
	case <-s.release:
	case <-ctx.Done():
		return PolicyVersion{}, ctx.Err()
	}

	return s.MemoryPolicySource.CurrentVersion(ctx)
}

func newRefresherUnderTest(t *testing.T) (*PolicyRefresher, *Authorizer, *countingSource, *refreshHookRecord) {
	t.Helper()

	config := newReloadTestConfig("bypass")
	source := &countingSource{MemoryPolicySource: NewMemoryPolicySource("memory", "v1", config)}

	authorizer := NewAuthorizer(config)
	hook := &refreshHookRecord{}

	refresher := NewPolicyRefresher(authorizer, source, time.Second, hook, clock.NewFixed(time.Now()))

	return refresher, authorizer, source, hook
}

func TestPolicyRefresherConvergesWithinInterval(t *testing.T) {
	refresher, authorizer, source, hook := newRefresherUnderTest(t)

	ctx := context.Background()

	// The first refresh installs the seeded revision immediately instead of waiting for a tick.
	refresher.Refresh(ctx)
	require.Equal(t, "v1", authorizer.Version())

	source.Publish("v2", newReloadTestConfig("deny"))

	// Every instance polling on its bounded interval picks the change up on the next round, no restart involved.
	refresher.Refresh(ctx)

	assert.Equal(t, "v2", authorizer.Version())

	_, level := authorizer.GetRequiredLevel(AnonymousUser, mustTestObject(t, "https://example.com/"))
	assert.Equal(t, Denied, level)

	status := refresher.Status()
	assert.False(t, status.Stale)
	assert.Equal(t, "v2", status.InstalledVersion)
	assert.False(t, status.LastSuccessAt.IsZero())

	assert.Equal(t, 2, hook.reloads, "initial convergence plus the published revision each reload once")
}

func TestPolicyRefresherSkipsUnchangedVersionAndBoundsCost(t *testing.T) {
	refresher, _, source, hook := newRefresherUnderTest(t)

	ctx := context.Background()

	refresher.Refresh(ctx)

	beforeVersionCalls := source.versionCalls.Load()
	beforeFetchCalls := source.fetchCalls.Load()
	require.Equal(t, int64(1), beforeFetchCalls)

	hook.mu.Lock()
	hook.reloads = 0
	hook.mu.Unlock()

	// Repeated rounds with no new version must never rebuild a Snapshot or re-fetch the payload.
	for range 5 {
		refresher.Refresh(ctx)
	}

	assert.Greater(t, source.versionCalls.Load(), beforeVersionCalls)
	assert.Equal(t, int64(1), source.fetchCalls.Load(), "unchanged versions must not trigger additional fetches")
	assert.Equal(t, 0, hook.reloads)
}

func TestPolicyRefresherCoalescesConcurrentRounds(t *testing.T) {
	config := newReloadTestConfig("bypass")

	source := &slowCountingSource{
		countingSource: countingSource{MemoryPolicySource: NewMemoryPolicySource("memory", "v1", config)},
		started:        make(chan struct{}),
		release:        make(chan struct{}),
	}

	authorizer := NewAuthorizer(config)
	refresher := NewPolicyRefresher(authorizer, source, time.Second, nil, clock.NewFixed(time.Now()))

	ctx := context.Background()

	var wg sync.WaitGroup
	entered := make(chan struct{}, 32)

	for range 32 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			entered <- struct{}{}

			refresher.Refresh(ctx)
		}()
	}

	for range 32 {
		<-entered
	}

	<-source.started

	// Yield so all goroutines have parked in the singleflight wait for the in-flight round.
	time.Sleep(50 * time.Millisecond)

	close(source.release)

	wg.Wait()

	// Regardless of caller count only one in-flight round reaches the source: overlapping triggers are coalesced.
	assert.Equal(t, int64(1), source.versionCalls.Load())
	assert.Equal(t, int64(1), source.fetchCalls.Load())
}

func TestPolicyRefresherRetainsLastGoodPolicyAndReportsStale(t *testing.T) {
	refresher, authorizer, source, hook := newRefresherUnderTest(t)

	ctx := context.Background()

	refresher.Refresh(ctx)

	source.Fail(errors.New("simulated outage"))

	refresher.Refresh(ctx)

	status := refresher.Status()

	assert.True(t, status.Stale, "an instance that cannot reach its policy source must be identifiable")
	assert.Error(t, refresher.StartupCheck())
	assert.ErrorIs(t, refresher.StartupCheck(), ErrPolicySourceUnavailable)
	assert.Equal(t, 1, hook.failures)

	// The previous policy keeps serving: a failed fetch must never leave the authorizer with an empty rule set.
	assert.Equal(t, "v1", authorizer.Version())

	_, level := authorizer.GetRequiredLevel(AnonymousUser, mustTestObject(t, "https://example.com/"))
	assert.Equal(t, Bypass, level)

	source.Recover()
	source.Publish("v3", newReloadTestConfig("deny"))

	refresher.Refresh(ctx)

	status = refresher.Status()
	assert.False(t, status.Stale)
	assert.NoError(t, refresher.StartupCheck())
	assert.Equal(t, "v3", authorizer.Version())

	_, level = authorizer.GetRequiredLevel(AnonymousUser, mustTestObject(t, "https://example.com/"))
	assert.Equal(t, Denied, level)
}

func TestPolicyRefresherFlagsLaggingInstanceUntilAdvertisedVersionIsInstalled(t *testing.T) {
	refresher, authorizer, source, _ := newRefresherUnderTest(t)

	ctx := context.Background()

	refresher.Refresh(ctx)

	// Simulate a source advertising v2 while fetching it fails: the instance knows it is lagging.
	source.Fail(errors.New("fetch broken"))
	refresher.Refresh(ctx)

	status := refresher.Status()
	assert.True(t, status.Stale)
	assert.Equal(t, "v1", status.InstalledVersion)

	source.Recover()
	source.Publish("v4", newReloadTestConfig("deny"))
	refresher.Refresh(ctx)

	assert.Equal(t, "v4", authorizer.Version())
	assert.False(t, refresher.Status().Stale)
}

func TestPolicyRefresherClearsStaleAfterRecoveryWithoutNewVersion(t *testing.T) {
	refresher, authorizer, source, _ := newRefresherUnderTest(t)

	ctx := context.Background()

	refresher.Refresh(ctx)

	source.Fail(errors.New("transient outage"))
	refresher.Refresh(ctx)

	require.True(t, refresher.Status().Stale)
	require.Error(t, refresher.StartupCheck())

	// Recovery without a newly published version: the unchanged-version round must still clear the failure.
	source.Recover()
	refresher.Refresh(ctx)

	status := refresher.Status()
	assert.False(t, status.Stale)
	assert.NoError(t, refresher.StartupCheck())
	assert.Equal(t, "v1", authorizer.Version())
	assert.False(t, status.LastSuccessAt.IsZero())
}

func TestNewPolicyRefresherClampsInterval(t *testing.T) {
	authorizer := NewAuthorizer(newReloadTestConfig("bypass"))
	source := NewMemoryPolicySource("memory", "v1", newReloadTestConfig("bypass"))

	assert.Equal(t, DefaultRefreshInterval, NewPolicyRefresher(authorizer, source, 0, nil, nil).Interval())
	assert.Equal(t, MinRefreshInterval, NewPolicyRefresher(authorizer, source, time.Nanosecond, nil, nil).Interval())
	assert.Equal(t, 5*time.Second, NewPolicyRefresher(authorizer, source, 5*time.Second, nil, nil).Interval())
}

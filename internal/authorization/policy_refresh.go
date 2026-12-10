// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"golang.org/x/sync/singleflight"
)

// DefaultRefreshInterval bounds how often an instance polls a policy source: with this interval a change is visible
// to every healthy instance within one interval plus one fetch, independently of request volume.
const DefaultRefreshInterval = 30 * time.Second

// MinRefreshInterval is the smallest interval accepted. A tighter floor prevents a busy loop overwhelming the policy
// source and keeps the per-instance refresh cost bounded.
const MinRefreshInterval = time.Second

// ErrPolicySourceUnavailable wraps the last failure observed while fetching policy. It is retained alongside the last
// known good Snapshot so that stale instances can be identified without ever serving an empty policy.
var ErrPolicySourceUnavailable = errors.New("authorization policy source is unavailable")

// PolicyVersion describes a policy revision offered by a PolicySource. Version must change whenever the policy
// content changes (a monotonic counter, content hash or revision string). Checksum is optional and lets a source
// skip re-reading the full payload when only metadata was touched.
type PolicyVersion struct {
	Version  string
	Checksum string
}

// PolicySource is the origin of authorization policy. Implementations may be backed by a local file, a configuration
// API or a distributed store. Both methods must be safe for concurrent use.
type PolicySource interface {
	// Name returns a stable identifier used in logs, metrics and health output.
	Name() string

	// CurrentVersion returns the version of the policy the source currently considers published. It must be cheap so
	// that polling it on an interval does not dominate request latency.
	CurrentVersion(ctx context.Context) (PolicyVersion, error)

	// Fetch returns the full configuration for the given version. The returned configuration is consumed by
	// NewSnapshot and must not be mutated after it is returned.
	Fetch(ctx context.Context, version PolicyVersion) (*schema.Configuration, error)
}

// RefreshHooks is the optional observability sink for refresh outcomes. Keeping it a small interface defined in this
// package lets the metrics package adapt to it without introducing an import cycle.
type RefreshHooks interface {
	OnPolicyRefresh(source, version string, reloaded bool, err error, took time.Duration)
}

// RefreshStatus is a point-in-time view of the refresh state, used by health checks.
type RefreshStatus struct {
	Source           string
	CurrentVersion   string
	ObservedVersion  string
	InstalledVersion string
	LastSuccessAt    time.Time
	LastAttemptAt    time.Time
	LastError        error
	Stale            bool
}

// PolicyRefresher periodically reconciles an Authorizer with a PolicySource. Its cost is bounded:
//
//   - polling happens on a fixed interval rather than per request, so the source load is independent of QPS;
//   - concurrent refreshes are coalesced with a singleflight group;
//   - unchanged versions short-circuit before any expensive rebuild;
//   - fetch failures retain the last known good Snapshot and mark the instance stale instead of clearing policy.
type PolicyRefresher struct {
	authorizer *Authorizer
	source     PolicySource
	hooks      RefreshHooks
	clock      clock.Provider
	interval   time.Duration

	group singleflight.Group

	mu               sync.Mutex
	observed         PolicyVersion
	installedVersion string
	lastSuccessAt    time.Time
	lastAttemptAt    time.Time
	lastErr          error
}

// NewPolicyRefresher provisions a refresher for the given authorizer and source. The interval is clamped to
// MinRefreshInterval; zero or negative values fall back to DefaultRefreshInterval.
func NewPolicyRefresher(authorizer *Authorizer, source PolicySource, interval time.Duration, hooks RefreshHooks, clk clock.Provider) *PolicyRefresher {
	if interval <= 0 {
		interval = DefaultRefreshInterval
	} else if interval < MinRefreshInterval {
		interval = MinRefreshInterval
	}

	if clk == nil {
		clk = clock.New()
	}

	return &PolicyRefresher{
		authorizer:       authorizer,
		source:           source,
		hooks:            hooks,
		clock:            clk,
		interval:         interval,
		installedVersion: authorizer.Version(),
	}
}

// Interval returns the effective polling interval.
func (r *PolicyRefresher) Interval() time.Duration {
	return r.interval
}

// Run polls the source until the context is cancelled. It is intended to be launched as a service alongside the
// HTTP server and performs an immediate refresh so startup converges quickly.
func (r *PolicyRefresher) Run(ctx context.Context) {
	r.Refresh(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.clock.After(r.interval):
			r.Refresh(ctx)
		}
	}
}

// Refresh performs a single reconciliation round. Concurrent and overlapping callers share one in-flight round so a
// thundering herd of trigger events (file watcher plus ticker for example) can never multiply source load.
func (r *PolicyRefresher) Refresh(ctx context.Context) {
	_, _, _ = r.group.Do(r.source.Name(), func() (any, error) {
		r.refreshOnce(ctx)

		return nil, nil
	})
}

func (r *PolicyRefresher) refreshOnce(ctx context.Context) {
	started := r.clock.Now()

	r.mu.Lock()
	r.lastAttemptAt = started
	r.mu.Unlock()

	version, err := r.source.CurrentVersion(ctx)
	if err != nil {
		r.recordFailure(err, started)

		return
	}

	r.mu.Lock()
	unchanged := version.Version == r.observed.Version && version.Version != "" && version.Checksum == r.observed.Checksum
	r.observed = version
	r.mu.Unlock()

	if unchanged {
		r.mu.Lock()
		r.lastSuccessAt = r.clock.Now()
		r.lastErr = nil
		r.mu.Unlock()

		r.recordOutcome(version.Version, false, nil, r.clock.Now().Sub(started))

		return
	}

	config, err := r.source.Fetch(ctx, version)
	if err != nil {
		r.recordFailure(err, started)

		return
	}

	snapshot := NewSnapshot(config, version.Version, r.source.Name(), r.clock.Now())

	reloaded := r.authorizer.Replace(snapshot)

	r.mu.Lock()

	if reloaded {
		r.installedVersion = snapshot.Version()
	}

	// A successful round clears any previous failure even when the snapshot did not need replacing, otherwise an
	// instance would keep reporting stale after the source recovered without publishing a newer version.
	r.lastSuccessAt = r.clock.Now()
	r.lastErr = nil

	r.mu.Unlock()

	r.recordOutcome(version.Version, reloaded, nil, r.clock.Now().Sub(started))
}

func (r *PolicyRefresher) recordFailure(err error, started time.Time) {
	r.mu.Lock()
	r.lastErr = err
	r.mu.Unlock()

	r.recordOutcome("", false, err, r.clock.Now().Sub(started))
}

func (r *PolicyRefresher) recordOutcome(version string, reloaded bool, err error, took time.Duration) {
	if r.hooks != nil {
		r.hooks.OnPolicyRefresh(r.source.Name(), version, reloaded, err, took)
	}
}

// Status returns the current refresh state. Stale is true when the source advertises a version that has not been
// installed, or when the most recent fetch failed, so an operator can enumerate every instance lagging the rollout.
func (r *PolicyRefresher) Status() RefreshStatus {
	r.mu.Lock()
	defer r.mu.Unlock()

	installed := r.installedVersion

	stale := r.lastErr != nil || (r.observed.Version != "" && r.observed.Version != installed)

	return RefreshStatus{
		Source:           r.source.Name(),
		CurrentVersion:   r.observed.Version,
		ObservedVersion:  r.observed.Version,
		InstalledVersion: installed,
		LastSuccessAt:    r.lastSuccessAt,
		LastAttemptAt:    r.lastAttemptAt,
		LastError:        r.lastErr,
		Stale:            stale,
	}
}

// StartupCheck implements model.StartupCheck so the refresher can be probed by the health endpoint. An instance
// whose source is unreachable, or which has not caught up with the advertised version, reports an error and remains
// discoverable instead of silently serving the previous policy.
func (r *PolicyRefresher) StartupCheck() error {
	status := r.Status()

	if !status.Stale {
		return nil
	}

	if status.LastError != nil {
		return errors.Join(ErrPolicySourceUnavailable, status.LastError)
	}

	return ErrPolicySourceUnavailable
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"sync"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

// MemoryPolicySource is an in-process PolicySource. It is the reference implementation used by tests and by
// deployments which assemble policy updates through another mechanism (for example an fsnotify watcher feeding a
// freshly parsed configuration into Publish). All methods are safe for concurrent use.
type MemoryPolicySource struct {
	name string

	mu      sync.RWMutex
	version PolicyVersion
	config  *schema.Configuration
	fail    error
}

// NewMemoryPolicySource returns a source seeded with the given configuration and version.
func NewMemoryPolicySource(name string, version string, config *schema.Configuration) *MemoryPolicySource {
	if name == "" {
		name = "memory"
	}

	return &MemoryPolicySource{
		name:    name,
		version: PolicyVersion{Version: version},
		config:  config,
	}
}

// Name implements PolicySource.
func (s *MemoryPolicySource) Name() string {
	return s.name
}

// CurrentVersion implements PolicySource. A failure injected via Fail is returned to model a transiently unavailable
// source.
func (s *MemoryPolicySource) CurrentVersion(_ context.Context) (PolicyVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.fail != nil {
		return PolicyVersion{}, s.fail
	}

	return s.version, nil
}

// Fetch implements PolicySource.
func (s *MemoryPolicySource) Fetch(_ context.Context, version PolicyVersion) (*schema.Configuration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.fail != nil {
		return nil, s.fail
	}

	if version.Version != s.version.Version {
		return nil, ErrPolicySourceUnavailable
	}

	return s.config, nil
}

// Publish stores a new policy revision. The next refresh observes the new version and atomically installs a Snapshot
// built from config.
func (s *MemoryPolicySource) Publish(version string, config *schema.Configuration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.version = PolicyVersion{Version: version}
	s.config = config
}

// Fail makes the next version checks and fetches return err until Recover is called.
func (s *MemoryPolicySource) Fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.fail = err
}

// Recover clears an injected failure.
func (s *MemoryPolicySource) Recover() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.fail = nil
}

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

// FilePolicyLoadFunc parses the policy file bytes into a Configuration. Keeping parsing behind a function lets
// deployments reuse their existing configuration loader (koanf, templates, validation) instead of this package
// duplicating YAML semantics.
type FilePolicyLoadFunc func(path string, data []byte) (*schema.Configuration, error)

// FilePolicySource is a PolicySource backed by a policy file on disk. The file content checksum serves as the
// version: CurrentVersion only stats and reads the file, while the expensive parse in Fetch runs solely when the
// checksum changed. All methods are safe for concurrent use.
type FilePolicySource struct {
	path   string
	name   string
	loader FilePolicyLoadFunc

	mu     sync.RWMutex
	cached PolicyVersion
}

// NewFilePolicySource returns a file-backed source for the given path. The name identifies the source in logs and
// metrics; an empty name defaults to the file path.
func NewFilePolicySource(path, name string, loader FilePolicyLoadFunc) (*FilePolicySource, error) {
	if path == "" {
		return nil, errors.New("file policy source requires a path")
	}

	if loader == nil {
		return nil, errors.New("file policy source requires a loader function")
	}

	if name == "" {
		name = path
	}

	return &FilePolicySource{path: path, name: name, loader: loader}, nil
}

// Name implements PolicySource.
func (s *FilePolicySource) Name() string {
	return s.name
}

// CurrentVersion implements PolicySource. It returns the checksum of the current file content, which changes iff the
// bytes changed, so unchanged files never trigger a Fetch.
func (s *FilePolicySource) CurrentVersion(_ context.Context) (PolicyVersion, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return PolicyVersion{}, fmt.Errorf("%w: %s: %v", ErrPolicySourceUnavailable, s.path, err)
	}

	sum := sha256.Sum256(data)
	version := PolicyVersion{Version: hex.EncodeToString(sum[:]), Checksum: hex.EncodeToString(sum[:])}

	s.mu.Lock()
	s.cached = version
	s.mu.Unlock()

	return version, nil
}

// Fetch implements PolicySource. It re-reads the file and parses it via the configured loader, failing closed: a
// parse error returns an error so the previous Snapshot stays installed rather than serving a malformed policy.
func (s *FilePolicySource) Fetch(_ context.Context, version PolicyVersion) (*schema.Configuration, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPolicySourceUnavailable, s.path, err)
	}

	sum := sha256.Sum256(data)

	if got := hex.EncodeToString(sum[:]); got != version.Version {
		return nil, fmt.Errorf("%w: file changed between version check and fetch", ErrPolicySourceUnavailable)
	}

	config, err := s.loader(s.path, data)
	if err != nil {
		return nil, fmt.Errorf("%w: parse failure: %v", ErrPolicySourceUnavailable, err)
	}

	if config == nil {
		return nil, fmt.Errorf("%w: loader returned a nil configuration", ErrPolicySourceUnavailable)
	}

	return config, nil
}

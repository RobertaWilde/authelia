// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestFilePolicySourceVersionsByChecksumAndDedupes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yml")

	require.NoError(t, os.WriteFile(path, []byte("access_control:\n  default_policy: bypass\n"), 0o600))

	loadCalls := 0

	loader := func(_ string, _ []byte) (*schema.Configuration, error) {
		loadCalls++

		return newReloadTestConfig("bypass"), nil
	}

	source, err := NewFilePolicySource(path, "file", loader)
	require.NoError(t, err)

	ctx := context.Background()

	first, err := source.CurrentVersion(ctx)
	require.NoError(t, err)

	second, err := source.CurrentVersion(ctx)
	require.NoError(t, err)
	assert.Equal(t, first, second, "unchanged files must report the same version")

	config, err := source.Fetch(ctx, first)
	require.NoError(t, err)
	require.NotNil(t, config)

	require.NoError(t, os.WriteFile(path, []byte("access_control:\n  default_policy: deny\n"), 0o600))

	third, err := source.CurrentVersion(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, first.Version, third.Version, "content changes must produce a new version")
}

func TestFilePolicySourceFailsClosedOnMissingFileAndBadConstructorArgs(t *testing.T) {
	loader := func(_ string, _ []byte) (*schema.Configuration, error) {
		return newReloadTestConfig("bypass"), nil
	}

	_, err := NewFilePolicySource("", "file", loader)
	assert.Error(t, err)

	_, err = NewFilePolicySource("some-path", "file", nil)
	assert.Error(t, err)

	source, err := NewFilePolicySource(filepath.Join(t.TempDir(), "missing.yml"), "file", loader)
	require.NoError(t, err)

	_, err = source.CurrentVersion(context.Background())
	assert.ErrorIs(t, err, ErrPolicySourceUnavailable)

	_, err = source.Fetch(context.Background(), PolicyVersion{Version: "x"})
	assert.ErrorIs(t, err, ErrPolicySourceUnavailable)
}

func TestFilePolicySourceRejectsStaleFetchVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yml")

	require.NoError(t, os.WriteFile(path, []byte("v1"), 0o600))

	source, err := NewFilePolicySource(path, "file", func(_ string, _ []byte) (*schema.Configuration, error) {
		return newReloadTestConfig("bypass"), nil
	})
	require.NoError(t, err)

	ctx := context.Background()

	version, err := source.CurrentVersion(ctx)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, []byte("v2"), 0o600))

	_, err = source.Fetch(ctx, version)
	assert.ErrorIs(t, err, ErrPolicySourceUnavailable)
}

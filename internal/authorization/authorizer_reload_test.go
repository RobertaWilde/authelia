// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func newReloadTestConfig(defaultPolicy string) *schema.Configuration {
	return &schema.Configuration{
		AccessControl: schema.AccessControl{
			DefaultPolicy: defaultPolicy,
		},
	}
}

func mustTestObject(t *testing.T, target string) Object {
	t.Helper()

	parsed, err := url.Parse(target)
	require.NoError(t, err)

	return NewObject(parsed, "GET")
}

func TestSnapshotEqualDedupesByVersion(t *testing.T) {
	base := time.Now()

	first := NewSnapshot(newReloadTestConfig("deny"), "v1", "memory", base)
	sameVersion := NewSnapshot(newReloadTestConfig("bypass"), "v1", "memory", base)
	otherSource := NewSnapshot(newReloadTestConfig("deny"), "v1", "file", base)
	next := NewSnapshot(newReloadTestConfig("deny"), "v2", "memory", base)

	assert.True(t, first.Equal(sameVersion))
	assert.False(t, first.Equal(otherSource))
	assert.False(t, first.Equal(next))
	assert.False(t, first.Equal(nil))

	unknown := NewSnapshot(newReloadTestConfig("deny"), SnapshotVersionUnknown, "", base)
	assert.False(t, unknown.Equal(unknown))
}

func TestAuthorizerReplaceHotReloadsWithoutRestart(t *testing.T) {
	authorizer := NewAuthorizer(newReloadTestConfig("bypass"))

	object := mustTestObject(t, "https://example.com/")
	subject := AnonymousUser

	_, level := authorizer.GetRequiredLevel(subject, object)
	require.Equal(t, Bypass, level)

	denySnapshot := NewSnapshot(newReloadTestConfig("deny"), "v2", "memory", time.Now())

	require.True(t, authorizer.Replace(denySnapshot))
	assert.Equal(t, "v2", authorizer.Version())

	_, level = authorizer.GetRequiredLevel(subject, object)
	assert.Equal(t, Denied, level)

	// Installing the same version again must be a no-op so refresh cost stays bounded.
	duplicate := NewSnapshot(newReloadTestConfig("deny"), "v2", "memory", time.Now())
	assert.False(t, authorizer.Replace(duplicate))

	assert.False(t, authorizer.Replace(nil))
}

func TestAuthorizerReplaceIsSafeUnderConcurrentReads(t *testing.T) {
	authorizer := NewAuthorizer(newReloadTestConfig("bypass"))

	object := mustTestObject(t, "https://example.com/")
	subject := AnonymousUser

	var readers sync.WaitGroup

	for range 8 {
		readers.Add(1)

		go func() {
			defer readers.Done()

			for i := 0; i < 1000; i++ {
				_, level := authorizer.GetRequiredLevel(subject, object)
				assert.Contains(t, []Level{Bypass, Denied}, level)
			}
		}()
	}

	for v := range 100 {
		policy := "bypass"
		if v%2 == 0 {
			policy = "deny"
		}

		snapshot := NewSnapshot(newReloadTestConfig(policy), "v"+strconv.Itoa(v+10), "memory", time.Now())
		authorizer.Replace(snapshot)
	}

	readers.Wait()
}

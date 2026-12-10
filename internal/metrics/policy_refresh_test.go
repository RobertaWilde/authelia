// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gatherLabelledCounter(t *testing.T, p *Prometheus, familyName, result string) float64 {
	t.Helper()

	families, err := p.GetGatherer().Gather()
	require.NoError(t, err)

	for _, family := range families {
		if family.GetName() != familyName {
			continue
		}

		for _, metric := range family.GetMetric() {
			labels := map[string]string{}

			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}

			if labels["source"] == "file" && labels["result"] == result {
				return metric.GetCounter().GetValue()
			}
		}
	}

	t.Fatalf("metric %s with result %q not found", familyName, result)

	return 0
}

func TestPrometheusRecordPolicyRefresh(t *testing.T) {
	p, err := NewPrometheus()
	require.NoError(t, err)

	p.RecordPolicyRefresh("file", "v1", true, nil, time.Millisecond)
	p.RecordPolicyRefresh("file", "v1", false, nil, time.Millisecond)
	p.RecordPolicyRefresh("file", "v2", false, errors.New("boom"), time.Millisecond)

	assert.Equal(t, float64(1), gatherLabelledCounter(t, p, "authelia_authorization_policy_refresh_total", "reloaded"))
	assert.Equal(t, float64(1), gatherLabelledCounter(t, p, "authelia_authorization_policy_refresh_total", "unchanged"))
	assert.Equal(t, float64(1), gatherLabelledCounter(t, p, "authelia_authorization_policy_refresh_total", "failed"))
}

func TestSetPolicyRefreshStale(t *testing.T) {
	p, err := NewPrometheus()
	require.NoError(t, err)

	p.SetPolicyRefreshStale("file", true)

	families, err := p.GetGatherer().Gather()
	require.NoError(t, err)

	found := false

	for _, family := range families {
		if family.GetName() != "authelia_authorization_policy_stale" {
			continue
		}

		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "source" && label.GetValue() == "file" {
					found = true
					assert.Equal(t, float64(1), metric.GetGauge().GetValue())
				}
			}
		}
	}

	assert.True(t, found)

	p.SetPolicyRefreshStale("file", false)

	families, err = p.GetGatherer().Gather()
	require.NoError(t, err)

	for _, family := range families {
		if family.GetName() != "authelia_authorization_policy_stale" {
			continue
		}

		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "source" && label.GetValue() == "file" {
					assert.Equal(t, float64(0), metric.GetGauge().GetValue())
				}
			}
		}
	}
}

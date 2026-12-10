// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// PolicyRefreshRecorder is the metrics surface consumed by the authorization policy refresher. It is intentionally
// defined in the metrics package so that the authorization package can adapt to it without an import cycle.
type PolicyRefreshRecorder interface {
	RecordPolicyRefresh(source, version string, reloaded bool, err error, took time.Duration)
}

// RegisterPolicyRefreshMetrics installs the policy refresh metrics on the instance registry. It must be called once
// during Prometheus construction so every metric lands in the same registry the scrape endpoint gathers from.
func (r *Prometheus) RegisterPolicyRefreshMetrics() {
	r.policyRefreshCounter = promauto.With(r.registry).NewCounterVec(
		prometheus.CounterOpts{
			Subsystem: "authelia",
			Name:      "authorization_policy_refresh_total",
			Help:      "The number of authorization policy refresh rounds partitioned by source and result.",
		},
		[]string{"source", "result"},
	)

	r.policyRefreshDuration = promauto.With(r.registry).NewHistogramVec(
		prometheus.HistogramOpts{
			Subsystem: "authelia",
			Name:      "authorization_policy_refresh_duration",
			Help:      "The time an authorization policy refresh round takes in seconds.",
			Buckets:   []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30},
		},
		[]string{"source"},
	)

	r.policyRefreshStale = promauto.With(r.registry).NewGaugeVec(
		prometheus.GaugeOpts{
			Subsystem: "authelia",
			Name:      "authorization_policy_stale",
			Help:      "1 when the instance has not installed the policy version advertised by its source, otherwise 0.",
		},
		[]string{"source"},
	)
}

// RecordPolicyRefresh implements PolicyRefreshRecorder.
func (r *Prometheus) RecordPolicyRefresh(source, _ string, reloaded bool, err error, took time.Duration) {
	result := "unchanged"

	switch {
	case err != nil:
		result = "failed"
	case reloaded:
		result = "reloaded"
	}

	if r.policyRefreshCounter != nil {
		r.policyRefreshCounter.WithLabelValues(source, result).Inc()
		r.policyRefreshDuration.WithLabelValues(source).Observe(took.Seconds())
		r.policyRefreshStale.WithLabelValues(source).Set(boolToFloat64(err != nil))
	}
}

// SetPolicyRefreshStale lets a health probe update the stale gauge independently of a refresh round, for example
// when the source advertises a version that this instance has not installed yet.
func (r *Prometheus) SetPolicyRefreshStale(source string, stale bool) {
	if r.policyRefreshStale == nil {
		return
	}

	r.policyRefreshStale.WithLabelValues(source).Set(boolToFloat64(stale))
}

func boolToFloat64(value bool) float64 {
	if value {
		return 1
	}

	return 0
}

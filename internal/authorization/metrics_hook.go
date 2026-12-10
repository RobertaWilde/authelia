// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import "time"

// PolicyRefreshMetricsRecorder is the metrics surface a PolicyRefresher reports refresh outcomes to. The concrete
// implementation lives in the metrics package to keep the authorization package free of metrics/import concerns.
type PolicyRefreshMetricsRecorder interface {
	RecordPolicyRefresh(source, version string, reloaded bool, err error, took time.Duration)
}

// MetricsHook adapts a PolicyRefreshMetricsRecorder to the RefreshHooks interface.
type MetricsHook struct {
	recorder PolicyRefreshMetricsRecorder
}

// NewMetricsHook returns a RefreshHooks implementation backed by recorder. A nil recorder yields a nil hook which
// the refresher treats as "no observability configured".
func NewMetricsHook(recorder PolicyRefreshMetricsRecorder) RefreshHooks {
	if recorder == nil {
		return nil
	}

	return &MetricsHook{recorder: recorder}
}

// OnPolicyRefresh implements RefreshHooks.
func (h *MetricsHook) OnPolicyRefresh(source, version string, reloaded bool, err error, took time.Duration) {
	h.recorder.RecordPolicyRefresh(source, version, reloaded, err, took)
}

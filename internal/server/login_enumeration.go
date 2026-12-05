// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"

	"github.com/authelia/authelia/v4/internal/logging"
	"github.com/authelia/authelia/v4/internal/loginsec"
	"github.com/authelia/authelia/v4/internal/metrics"
)

// loginEnumerationCounter counts detected enumeration patterns by kind. It is a
// package-level collector so repeated router construction in tests does not
// create duplicate collectors; it is registered best-effort with the active
// metrics registry.
var loginEnumerationCounter = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "authelia_login_enumeration_detected_total",
	Help: "Total number of login enumeration patterns detected by the response-normalization guard.",
}, []string{"kind"})

// newLoginEnumerationSink builds the loginsec.EventSink which records detected
// enumeration events as structured warnings and increments a Prometheus counter.
func newLoginEnumerationSink(metricsProvider metrics.Provider) loginsec.EventSink {
	if metricsProvider != nil {
		if err := metricsProvider.GetRegisterer().Register(loginEnumerationCounter); err != nil {
			var alreadyRegistered prometheus.AlreadyRegisteredError
			if !errors.As(err, &alreadyRegistered) {
				logging.Logger().WithError(err).Warn("Failed to register the login enumeration metrics collector")
			}
		}
	}

	return func(event loginsec.Event) {
		loginEnumerationCounter.WithLabelValues(string(event.Kind)).Inc()

		logging.Logger().WithFields(logrus.Fields{
			"event":               "login_enumeration_detected",
			"enumeration_kind":    string(event.Kind),
			logging.FieldRemoteIP: event.RemoteIP,
			"window":              event.Window.String(),
			"attempts":            event.Attempts,
			"distinct_usernames":  event.DistinctUsernames,
			"distinct_tenants":    event.DistinctTenants,
			"missing_principals":  event.MissingPrincipals,
			"missing_ratio":       event.MissingRatio,
			"threshold":           event.Threshold,
		}).Warn("Login enumeration pattern detected by the normalized login path guard")
	}
}

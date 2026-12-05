// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"github.com/sirupsen/logrus"

	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/totp/drift"
)

// totpDriftErrorMessage builds the stable API error returned when a TOTP
// validation cannot proceed because the per-user clock drift exceeds the
// configured compensation window. The code stays stable for frontend
// internationalization while the message carries the measured offset.
func totpDriftErrorMessage(notice *drift.Notice) middlewares.ErrorMessage {
	message := middlewares.ErrorMessageTOTPClockDrift

	if notice != nil && notice.Message != "" {
		message.Message = notice.Message
	}

	return message
}

// driftLogFields returns the structured log fields describing a drift notice.
func driftLogFields(username string, notice *drift.Notice) logrus.Fields {
	fields := logrus.Fields{"username": username}

	if notice == nil {
		return fields
	}

	fields["offset_seconds"] = int64(notice.Offset.Seconds())
	fields["abs_offset_seconds"] = int64(notice.AbsOffset.Seconds())
	fields["direction"] = string(notice.Direction)
	fields["samples"] = notice.Samples
	fields["confidence"] = string(notice.Confidence)
	fields["warn_offset_seconds"] = int64(notice.WarnAt.Seconds())
	fields["max_offset_seconds"] = int64(notice.Max.Seconds())
	fields["drift_warning"] = notice.Warning
	fields["drift_exceeded"] = notice.Exceeded

	return fields
}

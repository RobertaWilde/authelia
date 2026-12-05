// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package loginsec_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/authelia/authelia/v4/internal/loginsec"
)

// TestClassifyFailure_Boundaries covers every boundary required by the task:
// account missing, account locked, tenant missing, wrong password, and the
// simultaneous wrong-password + account-error condition.
func TestClassifyFailure_Boundaries(t *testing.T) {
	cases := []struct {
		name    string
		signals loginsec.Signals
		want    loginsec.Outcome
		missing bool
	}{
		{
			name: "account does not exist",
			signals: loginsec.Signals{
				RequestValid:    true,
				AccountFound:    false,
				AccountNotFound: true,
			},
			want:    loginsec.OutcomeUnknownAccount,
			missing: true,
		},
		{
			name: "account is locked",
			signals: loginsec.Signals{
				RequestValid: true,
				AccountFound: true,
				Banned:       true,
			},
			want:    loginsec.OutcomeAccountLocked,
			missing: false,
		},
		{
			name: "tenant does not exist",
			signals: loginsec.Signals{
				RequestValid:   true,
				TenantProvided: true,
				TenantKnown:    false,
			},
			want:    loginsec.OutcomeUnknownTenant,
			missing: true,
		},
		{
			name: "wrong password",
			signals: loginsec.Signals{
				RequestValid:       true,
				AccountFound:       true,
				PasswordVerified:   true,
				CredentialRejected: true,
			},
			want:    loginsec.OutcomeBadCredentials,
			missing: false,
		},
		{
			name: "wrong password and account error simultaneously",
			signals: loginsec.Signals{
				RequestValid:     true,
				AccountFound:     false,
				AccountLookupErr: true,
				PasswordVerified: true,
				PasswordErr:      true,
			},
			want:    loginsec.OutcomeCombinedAccountAndCredential,
			missing: true,
		},
		{
			name:    "malformed request",
			signals: loginsec.Signals{RequestValid: false},
			want:    loginsec.OutcomeMalformedRequest,
		},
		{
			name:    "provider backend error without credential signal",
			signals: loginsec.Signals{RequestValid: true, AccountFound: true},
			want:    loginsec.OutcomeBackendError,
		},
		{
			name: "locked takes precedence over credential failure",
			signals: loginsec.Signals{
				RequestValid:       true,
				AccountFound:       true,
				Banned:             true,
				PasswordVerified:   true,
				CredentialRejected: true,
			},
			want: loginsec.OutcomeAccountLocked,
		},
		{
			name: "unknown tenant takes precedence over missing account",
			signals: loginsec.Signals{
				RequestValid:    true,
				TenantProvided:  true,
				TenantKnown:     false,
				AccountFound:    false,
				AccountNotFound: true,
			},
			want:    loginsec.OutcomeUnknownTenant,
			missing: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := loginsec.ClassifyFailure(tc.signals)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.missing, got.IsMissingPrincipal())
			assert.NotEmpty(t, got.String())
		})
	}
}

// TestAllFailureOutcomesShareOneTemplate ensures the writer cannot differentiate
// outcomes: every classified failure is rendered by the same Guard method.
func TestAllFailureOutcomesShareOneTemplate(t *testing.T) {
	guard := loginsec.NewGuard()

	outcomes := []loginsec.Outcome{
		loginsec.OutcomeMalformedRequest,
		loginsec.OutcomeUnknownTenant,
		loginsec.OutcomeUnknownAccount,
		loginsec.OutcomeAccountLocked,
		loginsec.OutcomeBadCredentials,
		loginsec.OutcomeCombinedAccountAndCredential,
		loginsec.OutcomeBackendError,
	}

	var reference []byte

	for i, outcome := range outcomes {
		rec := &recordingWriter{}
		guard.WriteFailure(rec)

		assert.Equal(t, loginsec.CanonicalStatusCode, rec.status)
		assert.Equal(t, loginsec.CanonicalContentType, string(rec.contentType))
		assert.NotEmpty(t, rec.body)

		if i == 0 {
			reference = append([]byte(nil), rec.body...)
			continue
		}

		assert.True(t, bytesEqual(reference, rec.body), "outcome %s produced a different body", outcome)
	}
}

type recordingWriter struct {
	status      int
	contentType []byte
	body        []byte
}

func (r *recordingWriter) SetStatusCode(statusCode int) { r.status = statusCode }

func (r *recordingWriter) SetContentTypeBytes(contentType []byte) {
	r.contentType = append([]byte(nil), contentType...)
}

func (r *recordingWriter) SetBody(body []byte) { r.body = append([]byte(nil), body...) }

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

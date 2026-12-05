// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package loginsec implements login-path response normalization and enumeration
// detection for the first-factor password login route.
//
// The package is built around the route table declared in table.go: every login
// path maps to exactly one canonical response template and one delay target.
// All failure outcomes (unknown account, locked account, unknown tenant, bad
// credentials and combined fault conditions) are rendered through that single
// template and settled to the same delay target so the response body, status
// code, headers and timing cannot be used as an enumeration oracle.
package loginsec

// Outcome is the classified result of a login attempt. The value is used for
// internal detection, logging and metrics only; it is never serialized to the
// client. Every failure outcome is normalized to the same external response.
type Outcome int

const (
	// OutcomeSuccess represents an authenticated login.
	OutcomeSuccess Outcome = iota
	// OutcomeMalformedRequest represents a request body that could not be parsed or validated.
	OutcomeMalformedRequest
	// OutcomeUnknownTenant represents a tenant scope that does not exist.
	OutcomeUnknownTenant
	// OutcomeUnknownAccount represents an account that does not exist within the tenant scope.
	OutcomeUnknownAccount
	// OutcomeAccountLocked represents an account or source IP currently under a regulation ban.
	OutcomeAccountLocked
	// OutcomeBadCredentials represents an existing account with a rejected password.
	OutcomeBadCredentials
	// OutcomeCombinedAccountAndCredential represents an attempt where an account
	// resolution/backend error and a credential verification failure co-occur.
	OutcomeCombinedAccountAndCredential
	// OutcomeBackendError represents an infrastructure or provider error that must
	// still be normalized instead of leaking the failure origin.
	OutcomeBackendError
)

// String returns the stable machine readable name of the outcome.
func (o Outcome) String() string {
	switch o {
	case OutcomeSuccess:
		return "success"
	case OutcomeMalformedRequest:
		return "malformed_request"
	case OutcomeUnknownTenant:
		return "unknown_tenant"
	case OutcomeUnknownAccount:
		return "unknown_account"
	case OutcomeAccountLocked:
		return "account_locked"
	case OutcomeBadCredentials:
		return "bad_credentials"
	case OutcomeCombinedAccountAndCredential:
		return "combined_account_and_credential"
	case OutcomeBackendError:
		return "backend_error"
	default:
		return "unknown"
	}
}

// IsMissingPrincipal reports whether the outcome reveals a missing tenant or
// account. Such outcomes are the primary signal used by the enumeration detector.
func (o Outcome) IsMissingPrincipal() bool {
	switch o {
	case OutcomeUnknownTenant, OutcomeUnknownAccount, OutcomeCombinedAccountAndCredential:
		return true
	default:
		return false
	}
}

// Signals are the raw, internal observations collected while evaluating a login
// attempt. They intentionally contain more detail than the external response and
// feed both the deterministic outcome classifier and the enumeration detector.
type Signals struct {
	// RequestValid is false when the request body failed parsing or validation.
	RequestValid bool
	// TenantProvided indicates the request carried an explicit tenant scope.
	TenantProvided bool
	// TenantKnown indicates the supplied tenant scope exists in the tenant directory.
	TenantKnown bool
	// AccountFound indicates the authentication backend resolved the account.
	AccountFound bool
	// AccountLookupErr indicates account resolution returned an error.
	AccountLookupErr bool
	// AccountNotFound indicates the backend explicitly reported the account missing.
	AccountNotFound bool
	// Banned indicates the account or source IP is currently banned.
	Banned bool
	// PasswordVerified indicates a password comparison was performed.
	PasswordVerified bool
	// PasswordMatch indicates the password comparison succeeded.
	PasswordMatch bool
	// PasswordErr indicates password verification returned an error.
	PasswordErr bool
	// CredentialRejected indicates a password comparison completed without a match.
	CredentialRejected bool
}

// ClassifyFailure reduces raw signals to a single canonical outcome using a
// deterministic precedence. When multiple fault conditions co-occur (for example
// an account lookup error together with a failed password check) the combined
// outcome is returned; callers still render the identical normalized response.
func ClassifyFailure(signals Signals) Outcome {
	if !signals.RequestValid {
		return OutcomeMalformedRequest
	}

	if signals.TenantProvided && !signals.TenantKnown {
		return OutcomeUnknownTenant
	}

	if signals.Banned {
		return OutcomeAccountLocked
	}

	accountFault := signals.AccountNotFound || signals.AccountLookupErr || !signals.AccountFound
	credentialFault := signals.PasswordErr || signals.CredentialRejected || (signals.PasswordVerified && !signals.PasswordMatch)

	switch {
	case accountFault && credentialFault:
		return OutcomeCombinedAccountAndCredential
	case accountFault:
		return OutcomeUnknownAccount
	case credentialFault:
		return OutcomeBadCredentials
	default:
		return OutcomeBackendError
	}
}

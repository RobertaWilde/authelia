---
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

title: "Login Enumeration Protection"
description: "How Authelia normalizes login responses and timing so account and tenant existence cannot be enumerated, and how enumeration sweeps are detected."
summary: "The first-factor login path renders every failure through one canonical response template and settles every outcome to one delay target, with sliding-window enumeration detection."
date: 2026-12-06T00:00:00+08:00
draft: false
images: []
weight: 104500
toc: true
seo:
  title: ""
  description: ""
  canonical: ""
---

## Overview

A login endpoint that returns a distinct message, status code, header or timing
for an unknown account lets an attacker enumerate valid users (and, in
multi-tenant deployments, valid tenants). Authelia's first-factor password
route now applies response normalization at the handler boundary:

- Every authentication failure writes the same canonical JSON envelope with the
  same status code and content type, byte-for-byte.
- Every outcome is settled to the same absolute delay target by a deterministic
  (jitter-free) delay gate.
- Paths that do not resolve a principal perform an equal-cost bcrypt
  verification against an embedded cost-12 dummy hash, removing the dominant
  timing difference between "account missing" and "wrong password".
- A sliding-window detector observes attempts per source IP and emits
  `username_enumeration`, `tenant_enumeration` and `not_found_storm` events,
  which are logged as warnings and counted by the
  `authelia_login_enumeration_detected_total{kind="..."}` counter.

The implementation lives in the leaf package `internal/loginsec`; the password
handler (`internal/handlers/handler_firstfactor_password.go`) uses a
`loginsec.Guard` to write responses and record attempts, and the table-driven
delayer (`internal/handlers/handler_login_route_delay.go`) implements
`middlewares.Delayer` for the `/api/firstfactor` route.

## Normalization Table

The structural contract is the route table declared by
`loginsec.DefaultRouteTable()` (`internal/loginsec/table.go`). Each row is a
**path → response template → delay target** tuple and is the single source of
truth consumed by both the response writer and the delay delayer:

| Method | Path | Response template (bytes) | Status / Content-Type | Delay target | Equal-cost hash |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/firstfactor` | `{"status":"KO","code":"authentication_failed","message":"Authentication failed. Check your credentials."}` (105 bytes, cached immutable template) | `401` / `application/json; charset=utf-8` | `250ms` absolute floor, no random jitter | embedded `$2a$12$…` dummy bcrypt hash |

All failure outcomes collapse onto this single row. The writer
`Guard.WriteFailure` deliberately takes no outcome parameter, so no branch can
render a different body. The delay gate computes
`wait = max(DelayTarget - elapsed, 0)` per request; because the same target is
used for every branch and expensive credential work is equalized, the normalized
total duration converges to the target.

## Boundary Coverage

Each boundary is covered by unit tests in `internal/loginsec` and handler-level
tests in `internal/handlers/handler_firstfactor_login_security_test.go`, and was
additionally verified against a running binary:

| Boundary | Internal outcome | External response | Timing |
| --- | --- | --- | --- |
| Account does not exist | `OutcomeUnknownAccount` | canonical 401 template, identical bytes | settled to `250ms` target via dummy bcrypt |
| Account locked (regulation ban) | `OutcomeAccountLocked` | canonical 401 template, identical bytes | dummy bcrypt + same target |
| Tenant does not exist | `OutcomeUnknownTenant` | canonical 401 template, identical bytes | dummy bcrypt + same target |
| Wrong password (existing account) | `OutcomeBadCredentials` | canonical 401 template, identical bytes | real bcrypt + same target |
| Wrong password and account error together | `OutcomeCombinedAccountAndCredential` | canonical 401 template, identical bytes | same target; classifier uses deterministic precedence |
| Malformed body / provider error | `OutcomeMalformedRequest` / `OutcomeBackendError` | canonical 401 template, identical bytes | same target |

The combined condition is classified by `loginsec.ClassifyFailure(Signals)` with
fixed precedence (malformed → unknown tenant → banned → combined account and
credential fault → unknown account → bad credentials → backend error). The
classification is used for detection and diagnostics only; the client never
sees it.

### Tenant Scope

The login request body accepts an optional `tenant` field
(`{"username":"alice","tenant":"acme","password":"…"}`). When omitted the request
uses the default single tenant and behavior is unchanged. Deployments with a
tenant directory supply a `loginsec.TenantDirectory` implementation through
`loginsec.WithTenantDirectory(...)`; an unknown tenant follows the same
normalized rejection path as an unknown account.

## Enumeration Detection

`loginsec.Detector` keeps a per-source-IP sliding window (default 5 minutes) and
evaluates three rules with configurable thresholds and a per-kind cooldown:

| Event kind | Default trigger | Meaning |
| --- | --- | --- |
| `username_enumeration` | ≥ 20 distinct non-empty usernames from one IP in the window | account sweep |
| `tenant_enumeration` | ≥ 5 distinct tenants from one IP in the window | tenant sweep |
| `not_found_storm` | ≥ 20 attempts with ≥ 80% missing-tenant/account outcomes | high-volume existence probing |

Events are delivered to the configured `loginsec.EventSink`. Production wiring
in `internal/server/login_enumeration.go` logs a structured warning
(`event=login_enumeration_detected` with counts and thresholds) and increments
the `authelia_login_enumeration_detected_total` counter. Detection is additive:
the existing regulation subsystem (`internal/regulation`) remains responsible
for retry-based bans, and its ban responses pass through the same normalization.

## Performance Gate

`TestVarianceGate_10k` runs 10,000 login normalization rounds through the real
table, template writer and `DelayGate` settlement arithmetic with injected clock
and sleeper and simulated bcrypt/backend work jitter (`0–99ms`). Every
normalized total equals the declared `DelayTarget`, so the population standard
deviation of the 10k normalized durations is `0`, well under the
`loginsec.LatencyStdDevThreshold` of `2ms`.

A real wall-clock gate is available behind an environment flag:

```bash
LOGINSEC_REAL_VARIANCE=1 go test ./internal/loginsec/ -run TestVarianceGateReal_10k -v -count=1
```

On the verification host this reported `n=10000, target=1ms, mean≈1.10ms,
stddev≈34µs`. An end-to-end sample against the built server showed the
account-missing, wrong-password and unknown-tenant paths all returning the same
105-byte body (same SHA-256) with latencies clustered at the 250ms target
(group standard deviation below `2ms`).

## Verification

```bash
go test ./internal/loginsec/ -count=1
go test ./internal/handlers/ -run 'TestFirstFactorSuite|TestFirstFactorLoginNormalization|TestFirstFactorLoginEnumeration|TestLoginRouteDelayer' -count=1
go test ./internal/server/ -count=1
go build ./...
```

The new package also includes a `-race`-clean concurrency test for the detector.

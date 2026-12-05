// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"time"

	"github.com/authelia/authelia/v4/internal/loginsec"
	"github.com/authelia/authelia/v4/internal/middlewares"
)

// NewLoginRouteDelayer builds the deterministic, table-driven delayer for the
// first-factor password login route. Unlike the moving-average delayer with
// random jitter it settles every outcome to the single DelayTarget declared in
// the loginsec route table, which keeps the variance of 10,000 login latencies
// bounded by scheduler noise.
func NewLoginRouteDelayer(table *loginsec.RouteTable) middlewares.Delayer {
	if table == nil {
		table = loginsec.DefaultRouteTable()
	}

	return &loginRouteDelayer{
		table:  table,
		gate:   loginsec.NewDelayGate(),
		record: true,
	}
}

// loginRouteDelayer adapts the loginsec route table and DelayGate to the
// middlewares.Delayer interface consumed by FirstFactorPasswordPOST.
type loginRouteDelayer struct {
	table  *loginsec.RouteTable
	gate   *loginsec.DelayGate
	record bool
}

// Delay implements middlewares.Delayer.
func (d *loginRouteDelayer) Delay(ctx middlewares.TimingContext, requestTime time.Time, successfulPtr *bool) {
	d.CachedDelay(ctx, requestTime, nil, successfulPtr)
}

// CachedDelay implements middlewares.Delayer.
func (d *loginRouteDelayer) CachedDelay(ctx middlewares.TimingContext, requestTime time.Time, _ *bool, successfulPtr *bool) {
	var successful bool
	if successfulPtr != nil {
		successful = *successfulPtr
	}

	elapsed := d.gate.Elapsed(requestTime)

	target := loginsec.DefaultDelayTarget
	if policy, ok := d.table.LookupPath(routeRequestPath(ctx)); ok {
		target = policy.DelayTarget
	}

	_, waited := d.gate.Settle(requestTime, target)

	if d.record {
		ctx.RecordAuthenticationDuration(successful, elapsed)
	}

	ctx.GetLogger().Tracef("Login route normalization delay path=%q target=%s elapsed=%s waited=%s successful=%t",
		routeRequestPath(ctx), target, elapsed, waited, successful)
}

// requestPathCarrier is satisfied by *middlewares.AutheliaCtx via its embedded
// *fasthttp.RequestCtx.
type requestPathCarrier interface {
	Path() []byte
}

func routeRequestPath(ctx middlewares.TimingContext) string {
	if carrier, ok := ctx.(requestPathCarrier); ok {
		return string(carrier.Path())
	}

	return ""
}

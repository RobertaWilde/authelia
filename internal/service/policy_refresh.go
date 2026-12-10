// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"

	"github.com/sirupsen/logrus"

	"github.com/authelia/authelia/v4/internal/authorization"
)

// ProvisionPolicyRefresher returns a Provider which keeps the authorization Authorizer in sync with its
// PolicySource. When no refresher is provisioned (for example a deployment still relying on the config-file
// application reload) it returns nil and no service is scheduled.
func ProvisionPolicyRefresher(ctx Context) (service Provider, err error) {
	refresher := ctx.GetProviders().PolicyRefresher

	if refresher == nil {
		return nil, nil
	}

	return NewPolicyRefreshService(refresher, ctx, ctx.GetLogger()), nil
}

// NewPolicyRefreshService wraps a PolicyRefresher in the service lifecycle.
func NewPolicyRefreshService(refresher *authorization.PolicyRefresher, runCtx context.Context, log *logrus.Entry) *PolicyRefreshService {
	cctx, cancel := context.WithCancel(runCtx)

	return &PolicyRefreshService{
		refresher: refresher,
		ctx:       cctx,
		cancel:    cancel,
		log: log.WithFields(map[string]any{
			logFieldService:  serviceTypePolicyRefresh,
			logFieldInterval: refresher.Interval().String(),
		}),
	}
}

// PolicyRefreshService runs the periodic policy reconciliation loop.
type PolicyRefreshService struct {
	refresher *authorization.PolicyRefresher
	ctx       context.Context
	cancel    context.CancelFunc
	log       *logrus.Entry
}

// ServiceType returns the service type.
func (service *PolicyRefreshService) ServiceType() string {
	return serviceTypePolicyRefresh
}

// ServiceName returns the individual name for this service.
func (service *PolicyRefreshService) ServiceName() string {
	return "authorization"
}

// Run starts the refresh loop. It blocks until Shutdown cancels the context.
func (service *PolicyRefreshService) Run() error {
	service.log.Info("Starting authorization policy refresh loop")

	service.refresher.Run(service.ctx)

	return nil
}

// Shutdown stops the refresh loop.
func (service *PolicyRefreshService) Shutdown() {
	service.cancel()
}

// Log returns the configured logger.
func (service *PolicyRefreshService) Log() *logrus.Entry {
	return service.log
}

---
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

title: "Authorization Policy Hot Reload"
description: "How authorization policy changes propagate to every instance within a bounded time, at bounded cost, while keeping any lagging instance observable."
summary: "Policy changes are reconciled by versioned, atomically swapped snapshots instead of requiring a process restart."
date: 2026-12-11T00:00:00+08:00
draft: true
images: []
weight: 330
toc: true
---

Historically the access control rules were parsed once at startup and stored in an immutable `Authorizer`. The only
way to apply a policy change was the configuration file watcher triggering a full application reload, which means a
rolling restart. In a multi-instance deployment some instances keep serving the old policy until they happen to be
restarted, so a change is neither timely nor uniformly applied.

This page documents the hot reload design that replaces that behaviour and the guarantees it provides.

## Requirements

The design must satisfy all three properties at the same time:

1. **Bounded propagation.** After a policy change, every healthy instance runs the new policy within a configured
   threshold, without a restart.
2. **Bounded cost.** Staying current must not add per-request overhead or unbounded load on the policy source as
   traffic or instance count grows.
3. **Stale instances are identifiable.** An instance that has not caught up (source unreachable, parse failure,
   lagging version) must be detectable by health checks and metrics rather than silently serving old policy.

## Architecture

Three primitives cooperate.

### Versioned immutable snapshots

`authorization.Snapshot` is an immutable view of the whole policy (default policy, compiled rules, MFA flag) together
with the source `Version`, origin and build time. `Authorizer` holds the active snapshot behind an
`atomic.Pointer[Snapshot]` and only ever loads that pointer on the request path.

A policy change builds a brand-new snapshot and installs it through `Authorizer.Replace`, which uses a
compare-and-swap. In-flight requests finish evaluating against the snapshot they started with, new requests observe
the new policy immediately, and no request can see a half-constructed rule set. The read path is therefore lock-free
and allocation-free beyond what rule matching already did.

### Bounded reconciliation loop

`authorization.PolicyRefresher` reconciles an authorizer with a `PolicySource` on a fixed interval (default 30s,
clamped to a 1s floor). Each round:

1. asks the source for its current `PolicyVersion`, which must be cheap (a file stat/checksum, an Etcd/RDBMS revision
   or an ETag);
2. short-circuits when the version is unchanged, so an unchanged policy never triggers a parse or a rebuild;
3. fetches and parses the payload only for a new version, builds a snapshot and atomically swaps it in;
4. on any failure, keeps the last known good snapshot installed and records the error instead of clearing policy.

Concurrent or overlapping refresh triggers (the ticker plus a file watcher, for example) are coalesced through a
`singleflight.Group`, so a burst of events can never multiply source load. Because polling is interval-driven rather
than request-driven, the source sees at most one version check per instance per interval regardless of QPS.

### Policy sources

The origin of policy sits behind the `PolicySource` interface:

- `MemoryPolicySource` is the in-process reference implementation used in tests and by callers that already hold a
  parsed configuration.
- `FilePolicySource` watches a policy file and uses its content checksum as the version, delegating parsing to an
  injected loader so the existing configuration/validation pipeline stays authoritative.
- A distributed source (configuration API, Etcd, Consul, a database table) only needs to implement `CurrentVersion`
  and `Fetch`; the reconciliation, swap and observability machinery is shared.

## How each requirement is met

### Bounded propagation

With refresh interval `I`, a healthy instance observes a published change on its next round, so worst-case
propagation is `I` plus one fetch. Choosing `I` sets the threshold explicitly and it is independent of instance
count: every instance polls on its own clock and converges without coordination or restart. The refresher also runs
one round immediately at startup so a freshly started instance does not wait a full interval.

### Bounded cost

- The hot path reads one atomic pointer; there is no per-request polling, locking or version check.
- An instance contacts the source at most once per interval for a version check, and fetches the full payload only
  when the version actually changed.
- Overlapping triggers are merged by singleflight, capping concurrent source calls at one per instance.
- Snapshots are immutable and swapped, not mutated in place, so there is no read/write lock contention and the old
  snapshot is garbage collected once in-flight requests release it.

### Stale instances are identifiable

`PolicyRefresher.Status` reports the advertised version, the installed version, the last successful refresh and the
last error, and computes a `Stale` flag that is true whenever the source advertises a version not yet installed or
the most recent round failed. Two surfaces expose it:

- **Health check:** the refresher implements `StartupCheck` and is registered as the `authorization` provider, so the
  verbose health endpoint returns an error wrapping `ErrPolicySourceUnavailable` for a stale instance while it keeps
  serving the last good policy.
- **Metrics:** `authelia_authorization_policy_refresh_total{source,result}` partitions rounds into `reloaded`,
  `unchanged` and `failed`; `authelia_authorization_policy_stale{source}` is a gauge; and
  `authelia_authorization_policy_refresh_duration` records round latency. An alert on the stale gauge or on a
  sustained `failed` series enumerates every lagging instance.

Because a fetch failure never replaces the active snapshot, identification does not come at the cost of an outage:
the instance remains safe (last known good policy) and loud (health error plus metrics) at the same time.

## Operational notes

- A deployment that does not wire a `PolicyRefresher` keeps its previous behaviour; the service provisioner is a
  no-op without one.
- Rollout completeness can be checked fleet-wide by comparing each instance's installed version (health output or
  metrics) against the version the control plane considers current.
- Refresh interval, source timeouts and alert thresholds should be tuned together: the interval bounds propagation,
  the timeout bounds how long a round can block, and the alert threshold should exceed `interval + timeout` to avoid
  flapping.

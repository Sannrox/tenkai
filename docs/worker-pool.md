# Shikigami worker-pool lifecycle

Tenkai owns the environment-scoped worker-pool release, fixed replica intent,
drain, health, rollback, and recovery. It does not admit, claim, lease, or
acknowledge individual agent work. That authority stays with the worker
system; Shikigami executes Harness runs through `PlaneClaimIntake`.

See [ADR 0011](decisions/0011-shikigami-worker-pool-lifecycle.md) and
[ADR 0028](decisions/0028-live-worker-lifecycle-port.md).

```toml
[product]
name = "edge-workers"
version = "1.0.0"
kind = "worker_pool"

[worker_pool]
intake = "plane"
replicas = 2
drain_timeout_ms = 5000
```

`intake` must be `plane`. `filesystem` and unknown adapters fail closed before
planning or execution.

A [dark-site profile](dark-site.md) pins this pool's worker image digest beside
a `model_runtime` digest and uses the same drain path on digest-pinned rollback.

## Operator workflow

```bash
tenkaictl publish tenkai.toml --allow-unsigned-development
tenkaictl promote edge-workers@1.0.0 stable
tenkaictl env subscribe local edge-workers=stable
tenkaictl plan --env local
tenkaictl apply <plan-id> --allow-unapproved-development --development-reason "local worker pool"
tenkaictl env inspect local
```

Apply observes a live `WorkerLifecyclePort`. The host document remains the
Shikigami `schema_version = 1` `shikigami.worker_lifecycle` snapshot. Live
admission also requires `source = live`, a fencing generation that matches the
environment execution lease, and a fresh `observed_at`. Retained
`worker/*.json` files reconstruct the last known pool record; they cannot
authorize drain, replacement, or any other process-lifetime change.

Scale-down and replacement request drain and wait for `active_claims = 0`. A
drain timeout leaves the pool `degraded` and never acknowledges work. Plane
outage cannot authorize scale-up. Stale or lost fencing rejects lifecycle
completion. Process start and stop stay with the selected executor adapter.

Select the local acceptance adapter with `TENKAI_WORKER_LIFECYCLE=local-process`
and, when needed, `TENKAI_WORKER_LIFECYCLE_FIXTURE` plus
`TENKAI_WORKER_LIFECYCLE_ROOT`. That adapter supervises
`tenkai-worker-lifecycle-fixture`. It is not a work scheduler. A fixture
process exits when its worker directory under the root is removed, since it
can no longer be observed or stopped.
A reconcile tick observes the pool through the same adapter. When a worker is
gone, the tick plans a `restart` of the pool, under the usual approvals and
maintenance windows. A restart of a pool that lost a worker starts only that
worker; the others keep running. A restart of a complete pool replaces every
worker. A server looks at an unchanged environment again after five to ten
minutes, so it can take that long to notice. Without a selected adapter,
nothing is observed.

The worker starts under the controller's current fencing generation, even when
the dead one was started under an older one: after a takeover the slot is
reclaimed without manual cleanup. A slot recorded under a newer generation
still refuses an older controller.

A live worker whose `<worker>.generation` file is missing or unreadable is
never rebound. The tick fails, names the file, and changes nothing in that
environment. Stop that worker process and remove its `<worker>.*` files; the
next tick starts it again. When an apply meets the damaged file first, the
step fails and leaves the deployment state unknown. Then also
[record the deployed version](upgrade-and-rollback.md#recover-unknown-deployment-state):

```bash
tenkaictl env reconcile <env> <product> --deployed <version>
```

Environment inspect shows
`worker_pool.<product>.{state,replicas,intake,detail,observation_source}`.
Recovery uses Tenkai operational state and retained snapshots; no external
service is required to reconstruct the pool record.

# Multi-environment rollout waves

A **wave** is an ordered cohort of environments. Observation (`wave run`)
reports delivery posture and never applies. Execution (`wave execute`) admits
one durable, content-bound coordinator that advances through existing Tenkai
plans, approvals, gates, leases, health, receipts, and rollback. It does not
invent a second control plane and does not replace canary promotion evidence.

Related: [ADR 0017](decisions/0017-executable-release-waves.md),
[fleet status](server-diagnostics.md#fleet-status-operator-table),
[fleet drift watch](server-diagnostics.md#fleet-drift-watch),
canary promotion (`src/canary.rs`, closed #7), `src/wave.rs`.

## Observe (non-mutating)

```bash
tenkaictl wave run canary,stage,prod
tenkaictl wave run 'tier=canary'
tenkaictl wave run canary,stage,prod --continue-on-failure
```

Hard failures: environment missing or **unhealthy** posture.
`behind` / `empty` are reported but do not stop the wave by default.
`wave run` does not persist a wave record and does not apply.

## Execute a durable release wave

```bash
# 1. Publish and promote the signed release, subscribe each cohort environment.
tenkaictl wave execute rollout-1 \
  --product hello --version 1.0.0 --channel stable \
  --cohort canary,stage,prod \
  --approval-dir ./approvals \
  --approval-trust-roots plan-approvers.toml

# 2. If a plan is waiting for approval, sign it as <plan-id>.json in that directory
#    and resume:
tenkaictl wave resume rollout-1 \
  --approval-dir ./approvals \
  --approval-trust-roots plan-approvers.toml

tenkaictl wave status rollout-1
tenkaictl wave stop rollout-1
tenkaictl wave rollback rollout-1 \
  --approval-dir ./approvals \
  --approval-trust-roots plan-approvers.toml
```

`--cohort` also accepts a selector (`tier=canary`, `tier in (canary,stage)`).
Tenkai resolves it at start and stores the concrete environment names on the
wave, with the selector beside them. `wave status` shows both as
`cohort selector=<selector> resolved=<names>`. A later label change does not
rewrite either. The selector is provenance only: it is not part of the wave
identity, so a resume by the same names matches.

Local-only development bypass is restricted to the built-in `local`
environment, matching plan apply:

```bash
tenkaictl wave execute local-rollout \
  --product hello --version 0.1.0 --channel stable --cohort local \
  --allow-unapproved-development --development-reason "laptop dogfood"
```

An environment approval policy may set
`continue_after_failure_max_criticality`. Continue-after-failure admission
refuses the wave when that environment's effective criticality is above the
limit.

`tenkaictl remediate propose` admits a stop-on-failure wave after recalling
the releases that match an advisory. The wave still waits for plan approval;
see [recall notices](recall-notices.md).

Admission pins the exact release (id, manifest digest, artifact digest) and the
channel head that currently names it. Advancement revalidates signatures or
unsigned-local policy, channel head, recall, subscription, and plan approval
immediately before each environment executes. Retrying the same name, product,
version, channel, cohort, and fail policy is idempotent; any change is a
conflict. Stop-on-failure keeps completed cohorts and marks later work skipped.
Restart reloads the wave from Tenkai operational storage; optional providers
are not recovery material.

A wave reads `recovery_required` when a restart finds a plan still running, or
one that was cut off before anybody recorded which version its environment has.
Reconcile that environment, with `tenkaictl env reconcile` if the detail asks
for it, then run `wave resume`. The wave records the plan's outcome and goes on
under its fail policy; a run that was cut off counts as failed. Until then,
`wave resume` changes nothing and names the plan or environment again.

Once `wave rollback` has recorded a rollback, only `wave rollback` continues
the wave. `wave resume` and `wave stop` are refused until it reads
`rolled_back`, so an interrupted rollback never turns back into a rollout. Run
`wave rollback` again to finish it; a rollback plan that already ran is not run
twice.

A rollback covers every environment that has the release, also one whose upgrade
finished before the wave could record it. If a run was cut off and nobody knows
which version an environment has, the rollback finishes the other environments
and the wave reads `recovery_required`. Its detail names the plan. Settle that
environment with `tenkaictl env reconcile`, then run `wave rollback` again.

Databases created before this schema need `tenkaictl init` so `tenkai.wave` is
registered. Wave records store identifiers, digests, statuses, and bounded
detail only.

## Relation to canary

| Surface | Role |
| --- | --- |
| `wave run` | Ordered observe of env delivery posture |
| `wave execute` | Ordered apply of per-environment Tenkai plans for one pinned release |
| Canary policy | Gate **channel promotion** on complete cohort evidence |

Waves never authorize a wider channel promotion. Use `canary designate` /
`canary policy`, then `promote`, after canary envs are healthy. For `model_runtime` products, the same
canary evidence rules apply; see [model runtime canary path](model-runtime.md#canary-promotion-evidence-model_runtime).

The responsibility map across channels, canary, waves, maintenance, facts,
constraints, emergency start, and rollback is recorded in
[the rollout-control simplification research](research/rollout-control-simplification.md)
(historical observe-only wave row) and [ADR 0017](decisions/0017-executable-release-waves.md).

## Non-goals (this surface)

- Automatic multi-wave fleet scheduling
- Letting a wave promote a channel
- Remote-only observation (`wave run` remains embedded-first)
- Graphical dashboards

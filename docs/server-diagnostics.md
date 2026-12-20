# Server reconcile diagnostics

A bounded, read-only recovery diagnostic for one plan is
`tenkaictl recovery export --env <env> --plan <plan-id> --out bundle.json`.
See [ADR 0027](decisions/0027-recovery-diagnostic-bundle.md). The file is not
an apply or rollback grant.

`tenkai-server` emits a structured log line after each reconciliation tick:

```text
tenkai.reconcile outcome=ok environments_total=2 environments_failed=0 ...
```

## Fields

| Field | Meaning |
| --- | --- |
| `outcome` | `ok`, `degraded` (env failure), or `error` (tick failed) |
| `environments_total` | Environments evaluated this tick; a periodic tick skips quiet ones ([ADR 0063](decisions/0063-change-driven-reconcile-ticks.md)) |
| `environments_failed` | Failed statuses |
| `environments_current` | Already up to date |
| `environments_applied` | Applied a plan this tick |
| `environments_busy` | Already in-flight |
| `environments_deferred` | Backed off after prior failure |
| `environments_awaiting_runtime` | Waiting for scoped runtime work |
| `environments_awaiting_approval` | Waiting for plan approval |
| `environments_held` | Plan blocked by a delivery hold |

Cumulative counters are available from `Reconciler::diagnostics_snapshot()` for
host wiring. Logs never include bearer tokens or raw secrets.

## Optional OpenMetrics (`GET /metrics`) (#137)

When enabled, `tenkai-server` exposes Prometheus/OpenMetrics text at `/metrics`
**without** a bearer token. The binary still binds loopback-only in plaintext
mode; do not expose this port on an untrusted network without a proxy.

```bash
tenkai-server --enable-metrics
# or: TENKAI_ENABLE_METRICS=1
curl -s http://127.0.0.1:8080/metrics
```

Default: **disabled** (route returns 404).

| Series | Type | Meaning |
| --- | --- | --- |
| `tenkai_reconcile_ticks_total` | counter | Ticks attempted |
| `tenkai_reconcile_ticks_failed_total` | counter | Ticks with env failures or tick errors |
| `tenkai_reconcile_last_environments` | gauge | Envs on last tick |
| `tenkai_reconcile_last_environments_failed` | gauge | Failed envs on last tick |
| `tenkai_reconcile_last_outcome{outcome=…}` | gauge | Last outcome (`ok` / `degraded` / `error` / `none`) |
| `tenkai_reconcile_environments_busy_total` | counter | Cumulative Busy admissions (in-flight or fence) |

Labels are low-cardinality only. **No** `tenant_id`, environment names, tokens,
or plan bodies. Not a metrics TSDB; scrape and store externally.

## Fleet status (operator table)

Cross-environment delivery posture is **not** the same as tick counters above.
Use the fleet status report for drift, health and lease at a glance. Each
row also carries what needs a person, read the way the per-environment reads
report it:

| Field | Meaning | Per-environment source |
| --- | --- | --- |
| `latest_plan_state` | State of the latest plan | `env inspect` |
| `awaiting_approval` | The latest plan is still to run and needs a human approval | `env inspect` approval source `required` |
| `drifted_instances` | Instances whose live spec was modified outside Tenkai | `status` spec drift |
| `certificates.nearest_expires_at` | Earliest workload certificate expiry, Unix seconds | `status` certificate |
| `certificates.near_expiry` | Some certificate is in the last sixth of its lifetime | `status` certificate |
| `certificates.renewal_failing` | Instances whose latest renewal attempt failed | `status` certificate |

| `runtimes` | The environment's runtime instances: `id` (runner/instance), `version`, `executors`, `checked_in_at` | runner registry |

`awaiting_approval`, `drifted_instances`, `certificates` and `runtimes` are
omitted when false, zero, or absent.

The report's `replicas` lists the server replicas that checked in within
three writer-lease lifetimes, each with its writer-lease holder `id`,
`version`, installed `executors` and `checked_in_at`. It is omitted on a
community SQLite server, which has no writer lease. A plan whose release declares an executor that one
of them, or the environment's runtime, lacks is refused at plan time
([ADR 0057](decisions/0057-advertise-and-enforce-execution-capabilities.md)).
`GET /v1/environments/{env}/runtime` reports that environment's
`supported_executors`. The leader's `/readyz` names peers whose set
differs from its own in `replica_executors_differ`, without changing
readiness.

```bash
# embedded
tenkaictl fleet status

# remote management (TLS or loopback; token from env)
export TENKAI_MANAGEMENT_TOKEN=…
tenkaictl --target remote --server-url http://127.0.0.1:8080 fleet status
```

HTTP: `GET /v1/fleet/status` (management bearer). Domain type:
`fleet::FleetStatusReport` (also re-exported as `plan::FleetStatusReport`). Complements `env list` / `env inspect` / per-env
`status`. Does not include reconcile tick counters (this page).

## Change events

`GET /v1/events` is a read-capability page of typed change events (plan,
target, hold, release, channel head removal, promotion soak reset,
compatibility, and with `TENKAI_TRUST_CHANGE_EVENTS` trust threshold
crossings) with a resumable `cursor` and a bounded `limit`
(default 50, max 100). Resume with the returned `next_cursor`. The stream is
scoped to environments the caller may read. Outbound webhooks stay a separate
integration surface.

## Fleet drift watch

`tenkaictl fleet watch` repeatedly samples fleet posture (same rows as
`fleet status`), compares to a previous sample or optional JSON baseline file,
and prints a deterministic delta: which environments entered or left
`behind` / `unhealthy` / `empty` / `current`.

```bash
# one-shot vs empty baseline (embedded)
tenkaictl fleet watch --once

# continuous poll; write baseline for next automation run
tenkaictl fleet watch --interval 30 --write-baseline /var/tmp/tenkai-fleet-baseline.json

# compare to saved baseline; default exit non-zero only on *new* hard drift
tenkaictl fleet watch --once --baseline /var/tmp/tenkai-fleet-baseline.json

# fail if any environment is currently behind or unhealthy
tenkaictl fleet watch --once --exit-on-any-hard-drift

# fail on any posture change (including recoveries and empty↔current)
tenkaictl fleet watch --once --exit-on-any-posture-change

# remote (same management token as fleet status)
tenkaictl --target remote --server-url http://127.0.0.1:8080 fleet watch --once
```

**Exit codes (default):** non-zero when an environment *newly* becomes `behind`
or `unhealthy` relative to the baseline (or prior sample in a continuous run).
Existing hard drift that was already in the baseline does not fail by default.
`fleet watch` also exits non-zero when an open exposure's age exceeds the
environment's `exposure.max_age_ms.<severity>` property.
A sample that fails (server unreachable, expired token) exits non-zero with
`--once` or when it is the last `--max-samples` sample. A continuous watch
logs it to stderr, reports error status, and samples again after the
interval.

**Terminal program status:** when stdout is a terminal and output is text (not
`--json`), `fleet watch` also writes an OSC 7501 program status report (OSC
7501 program status specification, revision 0.4) after each sample, so a
terminal that understands it can show the watch's state on its tab or pane:

- `ESC ] 7501 ; state=idle:app=tenkaictl ESC \` when no environment is
  `behind` or `unhealthy`;
- `ESC ] 7501 ; state=error:app=tenkaictl ESC \` otherwise, and once more
  before every non-zero exit (new hard drift, an overdue exposure, a failed
  sample, or an unreadable baseline).

These are the only two reports. They carry no environment, release, or
advisory names. Terminals that do not understand the sequence ignore it.
Piped output and `--json` output are unchanged, and text, exit codes, and
baseline files are the same with or without a terminal. Embedded and remote
targets behave the same.

**Baseline file:** optional JSON schema `tenkai.fleet-posture.v1` mapping
environment names to postures only. No SQLite persistence of samples; no
management or runtime tokens in output.

**Relation to other surfaces:**

| Surface | Role |
| --- | --- |
| `fleet status` / `GET /v1/fleet/status` | One-shot operator table |
| `fleet watch` | Delta / alert summary over time (this section) |
| Reconcile diagnostics (above) | Per-tick apply counters, not posture table |
| Rollout waves (`tenkaictl wave`) | Ordered cohort observation during a wave |
| Package migrations (`tenkaictl migrate`) | Source-to-target checkpoint receipts and recovery |

## Related

- Capability advertisement on `/healthz` and `/readyz` (runtime capabilities)
- Multi-env inspect via `tenkaictl env list` / `env inspect`
- Fleet status via `tenkaictl fleet status` / `GET /v1/fleet/status`
- Fleet drift watch via `tenkaictl fleet watch`

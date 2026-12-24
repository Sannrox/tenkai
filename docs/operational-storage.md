# Operational storage

Tenkai owns releases, channel heads, environments, plans, leases, receipts,
rollback recovery state, and durable executable-wave records (ADR 0017).
`OperationalStore` is the application boundary for that authority.
[ADR 0029](decisions/0029-hub-spoke-operational-store.md) selects the host
topology: hub PostgreSQL only, spoke and embedded `tenkaictl` SQLite only, one
port, and retirement of the embedded object-graph schema. `tenkai-sqlite`
(`SqliteStore`) is the complete spoke and embedded adapter; the PostgreSQL
adapter must pass the same immutability, lifecycle, idempotency, and
generation-fencing contract. Community `tenkaictl` and `tenkai-server` open
SQLite through `tenkai_sqlite::{embedded_ctx,hub_ctx}`.
Pre-0029 graph files migrate into typed schema 13 rows and drop `embedded_*`
tables so leftover objects cannot authorize apply. Schema 14 keys an
environment's deployments, subscriptions, holds, and retries by instance
(ADR 0044 §1). Existing records keep the product name as the instance, so
`deployed.{product}` stays the default key. An older binary refuses a
schema-14 store. `TENKAI_POSTGRES_URL` is
invalid on embedded and spoke hosts.

The store also owns the provider-event retry queue used for audit, outcome,
and opt-in feedback-observation projection. The shipped SQLite host path uses
this queue for terminal outcomes and, when enabled, feedback observations;
audit and planning-event mutations remain unwired. Provider adapters can
acknowledge delivery, but cannot change or reconstruct operational truth. See
[provider contracts](provider-contracts.md) for delivery semantics.

Tenkai no longer queues terminal-outcome or feedback export rows (#1580).
Rows earlier releases queued stay in `provider_events`, readable by outcome
inspection and never sent.

Software compatibility observations are immutable content-addressed operational
records (`tenkai.software_compatibility_evidence`), indexed by environment and
target release manifest digest. The existing catalog sidecar stores them without
changing environment configuration, deployed versions, or the storage schema.
Record time does not refresh observation age. Apply and rollback reevaluate the
latest unambiguous observation against current installed profiles. See
[software compatibility preflight](software-compatibility.md).

Server management requests and their terminal outcomes are appended to the
`audit_events` table. Audit identifiers are immutable and survive server
restart. The table contains principals, operation/resource identifiers, and
outcomes only; bearer credentials and request secrets are never persisted.

Typed operator-facing change events live in `change_events` (schema 13, still
present at schema 14): a
monotonic sequence cursor, kind, resource, and optional environment. `GET
/v1/events` pages that log. The table is not the provider outbox. Readers
skip kinds their version does not know, so a newer replica, or the release
before a rollback, can add a kind without failing older readers' pages
(#775).

Every catalog write (create, put, delete, link, unlink) also appends
`(seq, object_id, kind)` to `catalog_writes` in the same transaction, on
SQLite and in each tenant PostgreSQL schema; a link logs both endpoints. The
reconciler reads it to evaluate only touched environments. Rows older than
24 hours (`CATALOG_WRITE_RETENTION_MS`) are pruned hourly through the
`recorded_at` index; on a PostgreSQL hub only the writer-lease holder prunes. The table is created on open and is not recovery
material: losing it costs one full tick
([ADR 0063](decisions/0063-change-driven-reconcile-ticks.md)).

An environment execution claim whose only property diff is `expires_at` is a
lease heartbeat and does not append a change row. When a claim is written,
its own change rows older than seven days (`CATALOG_HISTORY_RETENTION_MS`)
are deleted through the `(object_id, timestamp)` index, so a write costs the
same at any fleet size (#1554). Decision rows and other object change history
are kept: governed maintenance still reads the configuration's correlation
change and matching authorization decision (#874).

Remote runtime claims are durable, environment-scoped, expiring, and
generation-fenced. Their completion payload retains per-step receipts and is
immutable after the first accepted completion. Tokens are represented only by
a one-way owner digest bound to a fresh process instance; raw runtime
credentials are not stored. Heartbeats atomically renew only an unexpired claim
with the same owner and generation and never acquire work. If completion
persistence wins before the authoritative plan transition finishes, the same
owner receives the completed claim again and can replay the identical
completion until the plan is terminal.

Offline receipt imports persist the first verified completion under the signed
bundle digest before applying it through the normal plan lifecycle. Repeating
the same canonical receipt is idempotent; different receipt content for that
bundle digest is an immutable conflict. This record survives a restart between
verification and lifecycle completion, so an identical import can safely
finish recovery.

SQLite databases are migrated when opened. A pre-0.3 `embedded_*` graph import
streams rows and commits in batches so a readiness-timeout restart resumes
instead of rolling the whole copy back. Tenkai refuses to
open a database whose schema is newer than the binary supports. Use
`tenkaictl backup <destination>` for a live, consistent snapshot; do not copy a
database and its WAL files sequentially. Stop every writer before
`tenkaictl restore <source>`. Restore and integrity checks require no provider.

### Pre-migration copy

However the binary was replaced (self-upgrade, a package, the install script,
a manual copy, or a newer `tenkaictl` in embedded mode), the first start that
moves a SQLite store to a newer schema first copies it beside itself:

```text
<db>.pre-v<found>.<ms>.<id>.db     the store at schema <found>, before the migration
```

The copy is a consistent online backup in one file (no WAL), owner-only,
synced to disk, and checked to open at schema `<found>` with a clean
integrity check before the store is touched. Startup logs its path. If the
copy cannot be written or verified, startup is refused and the store keeps its
schema, so the previous binary still opens it. A start that crashed after the
copy reuses it when the store has not changed since. At most three copies stay
beside a store; the newest is never deleted. The first start after a
`tenkaictl self-upgrade` switch takes no copy, since the switch already backed
up the store in `<home>/backups/`. PostgreSQL stores are unaffected.

To go back to the previous binary after a migration:

1. Stop every process that opens the store.
2. Move `<db>`, `<db>-wal` and `<db>-shm` aside. Keep them: they hold what was
   written since the migration, which the rollback gives up.
3. Copy the newest `<db>.pre-v<found>.<ms>.<id>.db` to `<db>`, owner-only.
4. Start the previous binary (schema `<found>`).

Self-upgrade hosts use `tenkaictl self-upgrade rollback --restore-backup`
instead (see [release binaries](release-binaries.md#upgrade-a-server-host)).

Async embedded catalog queries and environment plan decode share Tokio's
blocking pool (`spawn_blocking`), matching server `/readyz` store health
checks. Embedded hosts run the property-index query and `from_object` in the
same blocking section so large plan JSON does not pin a Tokio worker after
SQLite returns. Remote hosts still transfer `FindByProperty` results
asynchronously, then decode on the blocking pool. A join failure is an
explicit store or reconcile error; it does not skip persistence or report
Current. `/readyz` itself remains a bounded health read and does not scan
plan history. Single-id `load` still decodes after `get` returns.

### Stored evidence formats

An upgrade must read every JSON document an earlier release stored.
`tests/fixtures/stored_documents/` holds one document a release wrote for each
stored schema identifier, and `src/stored_documents.rs` reads each with the
current code in `cargo test`, checking the signature where there is one. A
failure names the identifier. Restore the format or add a new version beside
it; never edit a committed document. A new stored identifier adds its row and
a document from the first release that writes it. Records in
`proto/tenkai/record.proto` have the same check in
`crates/tenkai-wire/tests/record_compat.rs`.

### Embedded object property index

Embedded planning reads typed `plans` rows (schema version **12**) and a
`catalog_*` sidecar for non-authority kinds, links, actions, and namespaced
leases. Provider outbox rows retain an immutable observation timestamp for
bounded inspection; retry scheduling remains separate delivery state. Plan
work selection (`pending_work`, reconcile admission, orphan recovery,
environment plan summary) queries plans **by environment** on the typed table
rather than loading every `tenkai.plan` row and filtering in process. Opening a
pre-0029 graph database imports plan and environment objects into typed rows,
then drops `embedded_*`. Empty kind/key or environment arguments fail closed
(no unscoped fallback). Plan objects also carry a `has_steps` index
(`true`/`false`) reconstructed from the typed payload.

Environment rows carry an indexed `retired_at` column (schema 12, SQLite and
tenant PostgreSQL) written in the same statement as `configuration_json` from
the retirement evidence it contains, and backfilled once from older rows.
Active environment listings (embedded catalog ids, tenant list and fleet) filter `retired_at IS NULL` in one query and never decode
configuration blobs. The blob stays the retirement evidence record.

Status filters, `created_at` order, and `LIMIT` for newest/oldest reads are
applied in that SQL for the embedded host; remote catalog lookups keep the
same filter, integer `created_at` order, and limit semantics in process after
`FindByProperty` transfers matching objects. That remote IO cost is an
accepted residual ([ADR 0025](decisions/0025-remote-plan-property-query-bounds.md));
it is not silent SQL parity. After decode, the `created_at` index value must
match `Plan.created_at` as an integer; missing, non-integer, or mismatched
index values fail closed rather than returning a row chosen only by the
index. The `environment` index must match `Plan.environment`, and the
`status` index must match `Plan.state`. Equality-filter poison that would
omit a payload-matching plan (environment index retarget, or a live
Computed plan indexed as terminal) fails closed on inspect-latest and
before reconcile reports Current; it must not return a stale plan or skip
work. Embedded hosts peek every stored plan payload environment to detect
retarget off the requested index. Remote `FindByProperty` still cannot see
those retargeted rows
([ADR 0025](decisions/0025-remote-plan-property-query-bounds.md));
retarget detection uses kind-wide `ListObjects` instead so a payload that
still names the queried environment cannot omit-succeed into Current.
A remote reconcile tick shares that Plan kind-list across concurrent
environments so retarget reject does not re-transfer the catalog once per
environment. If a later environment-scoped `FindByProperty` omits a plan
that the shared snapshot still showed as indexed to that environment, the
tick fails closed instead of painting Current. It does not issue a second
kind-wide list. Inspect and other one-shot paths still list once per call.
Identity peeks compare `created_at`, `environment`, `status`, and `has_steps`
(`true` iff the payload has steps; the index must be present) without
materializing step JSON trees. A stepped plan whose `has_steps` index is
missing cannot omit-succeed into Current. Reconcile runs that catalog-wide
index check once per environment tick before empty-plan retirement, Running
recovery, and admission; those follow-on loaders do not repeat it.
Inspect-latest (`latest_for_environment`) does not apply `LIMIT` on
the unvalidated `created_at` index: it peeks each matching payload's
identity and fail-closes on missing, non-integer, or mismatched index
values, folding that walk into newest-row selection instead of scanning the
environment twice, then fully decodes only the newest validated row.
That peek and newest `from_object` run on the blocking pool with the catalog
query. That keeps a depressed newest index from hiding behind a consistent
older `LIMIT 1` winner without reconstructing every historical Plan. Oldest
executable selection still uses `LIMIT 1`. Remote inspect-latest still
transfers every environment-matching object before that peek
([ADR 0025](decisions/0025-remote-plan-property-query-bounds.md)). A no-op reconcile does not persist a zero-step
Computed plan: it reports Current without writing history or serving an empty
plan to a runtime agent. Operator plan creation still persists empty Computed
plans so durable callers can reload the returned id. Stored empty
Computed/Running rows are retired to Succeeded (`no-op; environment already
current`) on the next reconcile so they leave work selection. Inspect surfaces
that no-op detail for zero-step Succeeded plans and keeps Succeeded-with-steps
as applied delivery (empty inspect detail). Oldest
executable selection, empty-plan retirement, and controller `select_plan`
admission filter `has_steps` in the property index so those paths do not
decode every status-matching payload. Embedded controller admission then
walks executable Computed (then maintenance-blocked Blocked) plans
oldest-first in bounded SQL `LIMIT`/`OFFSET` batches instead of decoding
the full `has_steps=true` set on every tick. A short batch proves the
index is exhausted; superseded candidates do not stop the walk, and a
truncated window never reports Current without that proof. Remote
admission still transfers every environment-matching object
([ADR 0025](decisions/0025-remote-plan-property-query-bounds.md)); it
filters and sorts that set once in process and walks it in memory so
`OFFSET` windows do not re-issue `FindByProperty`.

## Domain objects

Tenkai authoritatively encodes domain objects in its operational SQLite store under
namespace `tenkai`:

`tenkai.product` ← `release_of` — `tenkai.release` ← `promotes` — `tenkai.channel`
← `subscribes` — `tenkai.environment`; each apply writes a `tenkai.plan` and
per-step `tenkai.deployment` records linked to the release, environment, and
plan. Current state lives on the environment object (`deployed.<product>`).
Server mode uses the same domain contracts and may project events to optional
providers without transferring operational authority.

## Tenant isolation adapter

Community SQLite (`SqliteStore`) is tenant-free. Enterprise hosts that require
tenant mode must compose a store that advertises `tenant_isolation` and enforces
tenant-scoped access. The public repository ships an in-memory multi-tenant
adapter for conformance and host wiring:

- Source: `src/tenant_store.rs`
- Capability helper: `tenant_memory_store_capabilities()`
- Isolation outcomes: [tenant-isolation-conformance.md](tenant-isolation-conformance.md)
- Production criteria: [ADR 0008](decisions/0008-production-tenant-operational-store.md)

Do not enable tenant mode against community SQLite. Do not co-locate identity
plane tables with Tenkai operational partitions.

Optional production multi-tenant Postgres for the **control-plane hub** is
available behind Cargo feature `postgres` (`crates/tenkai-postgres`). See
[postgres-tenant-store.md](postgres-tenant-store.md). Community default remains
SQLite. Multi-replica hub failover:
[ha-failover-runbook.md](ha-failover-runbook.md). Compose steps:
[multi-replica-hub-runbook.md](multi-replica-hub-runbook.md).

## Embedded-to-server migration

Embedded and server hosts use the same SQLite file and domain contracts. The
cutover is operational rather than a data reinterpretation:

1. Stop embedded reconcile loops and wait for active applies to finish.
2. Run `tenkaictl inspect` and reconcile any environment whose deployment state
   is unknown.
3. Run `tenkaictl backup /secure/tenkai-cutover.db`.
4. Copy that backup to the server host and restore it into the configured
   `TENKAI_DATABASE`.
5. Start `tenkai-server` in its default embedded-provider mode. Verify
   `/readyz`, inspect the first reconciliation result, and only then enable
   environment runtime credentials.
6. Keep the pre-cutover database read-only until rollback testing is complete.

Do not run the embedded CLI and server as concurrent mutation controllers for
the same environments. SQLite prevents database corruption, but it cannot make
two hosts a highly available control plane. A read-only command next to a
running server is fine: each store transaction takes the write lock when it
begins and waits up to five seconds for the other process, so occasional
writes from both serialize instead of failing with `database is locked`.
Development-only unsigned release
permission is a per-publish CLI choice and is never enabled implicitly by
server startup.

Older v0 installations backed by an external graph require an explicit republish and
reconciliation cutover: archive the graph for audit, initialize embedded state,
republish releases, recreate channels and environments, and record each
verified deployed version with `tenkaictl env reconcile` before applying.

Release payloads and runtime files do not belong in this database. The database
stores content descriptors and recovery authority; content remains in a
digest-verifying content store, and runtime state remains environment-scoped.

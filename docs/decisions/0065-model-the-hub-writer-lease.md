# ADR 0065: Model the hub writer lease; do not simulate the reconcile tick

- Status: Proposed
- Date: 2026-12-20
- Issue: [#1612](https://github.com/Sannrox/tenkai/issues/1612)
- Owner: Tenkai maintainers
- Builds on: [ADR 0009](0009-multi-replica-reconcile-and-ha-profile.md),
  [ADR 0063](0063-change-driven-reconcile-ticks.md)

## Context

A multi-replica hub keeps one writer through the hub writer lease (#748):

- one PostgreSQL row holds the holder, a generation that only grows, and an
  expiry on the database clock;
- each replica keeps a fence, its own view of its role;
- every authoritative write checks the lease row inside its own transaction.

The live failover, writer-lease and HA qualification drills exercise this
against PostgreSQL, but a drill samples only a few interleavings. Nobody had
shown that these two states are unreachable, including while a rolling
deploy runs two versions:

- two replicas commit writes in one generation;
- a write commits under a generation after a takeover superseded it.

## Evidence

### The model

[`models/hub-writer-lease/`](models/hub-writer-lease/README.md) is a TLA+
model of the protocol as built. Its actions map to the code like this:

| Model action | Code |
| --- | --- |
| `Acquire`, `AcquireTimesOut` | `acquire_writer_lease`: the row `FOR UPDATE` under a lock timeout. A live lease of its own is renewed at the same generation; a lapsed one is taken at generation + 1; a timeout leaves the replica standby. |
| `Release` | `release_writer_lease` |
| `BeginWrite` | `with_writer_schema`: refused unless the fence reads leader before its local deadline |
| `Check` | `require_writer` after the write's statements: holder, generation and expiry on the database clock, with the row held `FOR SHARE` until commit |
| `Commit`, `Abort` | Commit; a statement error or the idle-in-transaction timeout |
| `Crash` | Process death or a restart in a rolling deploy: the session's locks drop and the process starts as standby |
| `Tick` | The database clock advances; any replica may pause between any two steps |

It checks four properties:

- `OneHolderPerGeneration`: each generation names one holder.
- `OneWriterPerGeneration`: every committed write came from the holder of its
  generation. This holds by construction in the model, because a write takes
  its generation from its own replica's acquire. In the code it holds because
  each process leads under a fresh holder id (`tenkai-server:<uuid>`) and the
  lease is one row.
- `NoStaleCommit`: no write commits under a superseded generation.
- `GenerationOnlyGrows`: the stored generation never goes back.

TLC 1.7.4 checked every reachable state with these bounds:

| Bounds | Distinct states | Depth | Result |
| --- | --- | --- | --- |
| 3 replicas, TTL 2, clock ≤ 6, generation ≤ 4 (`HubWriterLease.cfg`) | 2,014,463 | 31 | no violation |
| 3 replicas, TTL 3, clock ≤ 8, generation ≤ 5 (`Larger.cfg`) | 26,787,704 | 38 | no violation |

Two mutants show that the model catches a broken protocol. Each removes one
guard, and TLC finds a stale commit in 5 and 7 steps:

- **Writes trust only the fence (`MutantNoCheck.cfg`).** The replica starts a
  write while it leads. It then releases the lease, takes it again at the next
  generation, and commits the old write.
- **The check does not hold the row (`MutantNoShare.cfg`).** A takeover slips
  between the check and the commit.

Since [#1672](https://github.com/Sannrox/tenkai/issues/1672) a
machine-checked proof removes the bounds: the four properties hold for
any number of replicas and any lease length, time and generation. It fails
when either guard is off.

The protocol as built is safe for two reasons:

- The check and the takeover lock the same row in conflicting modes, so the
  database orders every commit against every takeover.
- The check reads the database clock, so the fence's local deadline affects
  only how soon a replica stops trying, never safety.

### Two versions at once

A rolling deploy may run the current minor version beside the previous one.

- **The lease protocol is the same in both.** Since the lease shipped in
  0.6.0, its code has changed twice to record executor and engine sets
  beside it (ADR 0057), and once in a refactor that left behavior the same
  (#1613). None of these changes how a lease is taken, renewed, released or
  checked. Two versions therefore run the same transitions, and the
  model's `Crash` action covers restarting a replica onto the other version.
- **Only liveness differs.** An older replica does not append to the write
  log (ADR 0063). The staggered recheck bounds how long its writes go unseen.

### Found by reading the code, not the model

**A hub started with `--replica-count 1` has no fence.** The server creates
the writer fence only for a tenant-mode hub with more than one replica.
Without a fence, `with_writer_schema` writes the way an unfenced write does.
This is the single-replica profile of ADR 0009, where one process is the only
writer. But in a rolling deploy whose old and new processes overlap, or
beside a replica misconfigured with a count of 1, two processes write with
no lease check. The model covers only fenced multi-replica hubs. Its answer
to the two-version question holds there and nowhere else.

Since [#1618](https://github.com/Sannrox/tenkai/issues/1618), every
tenant-mode hub takes the lease whatever its replica count, so the model's
answer covers every PostgreSQL hub after one upgrade from a release that did
not fence single-replica hubs.

On a fenced hub, every store write in the PostgreSQL adapter goes through
`with_writer_schema` except the ones listed below. Since
[#1619](https://github.com/Sannrox/tenkai/issues/1619), a plain store
transaction (`with_schema`) is read-only, so the database refuses a write
placed there. If the closure makes the transaction writable and writes
anyway, the transaction is rolled back. The writable unfenced path is
private to the lease module, where it serves only the lease and replica
check-in. Since [#1623](https://github.com/Sannrox/tenkai/issues/1623), only
one module can run work on the raw connection; any other module that tries
does not compile. Besides the lease, that module holds the unfenced-by-design
writes: global and tenant schema migration, the tenant schema owner record
when a schema opens, and the delivery conformance cleanup. The connection's
session default is read-only and each of those writes asks for a read-write
transaction, so code that ends a store transaction early still cannot write.

- **`catalog_prune_writes` was unfenced until #1619.** It deleted
  write-log rows older than 24 hours on the replica's local clock, so a
  deposed replica could still commit a prune after a takeover. It is now a
  fenced write, so a standby's or a deposed leader's prune is refused. The
  cutoff is still the pruner's clock less 24 hours, and rows carry the
  writer's clock. The rows were never authoritative: losing one delays a
  change until the environment's recheck, at most about 10 minutes.
- **Schema creation and migration at connect are unfenced.** Global
  migration runs under an advisory lock, and the tenant schemas are created
  and migrated as they open. A replica on the new version, standby or not,
  can therefore migrate a schema while a leader on the old version runs.
  These writes are version-gated and serialized. Their compatibility across
  versions is the storage migration rule ([operational
  storage](../operational-storage.md)), not the lease.
- **`record_hub_replica` and the lease functions themselves are unfenced by
  design.** A standby records its executors before it competes.

Neither counts as a model violation, so no bug Issue is filed.

### What the model does not cover

- **PostgreSQL's own guarantees.** The model assumes the lock conflict
  between `FOR SHARE` and `FOR UPDATE`, and a single primary that does not
  lose a committed lease update. If a failover promotes a lagging replica,
  committed writes can be lost. That is the operator's replication choice,
  covered in the [failover runbook](../ha-failover-runbook.md).
- **Effects outside the database.** An executor step that a deposed leader
  started finishes even though its receipt then fails to commit. Tenkai
  claims at-least-once delivery there, bounded by the environment execution
  lease ([delivery-effect conformance](../delivery-effect-conformance.md)).
- **The lease engine and the spoke standby.** The lease engine's semantics
  belong to its own repository. The spoke standby profile promotes through a
  signed operator action and a file lock, not this lease.

## Decision

1. **Keep the model, and change it with the code.** The model lives beside
   this ADR and changes whenever `writer_lease.rs` or `writer_fence.rs`
   changes how a lease is taken, renewed, released or checked. Since
   [#1755](https://github.com/Sannrox/tenkai/issues/1755) CI runs the model
   checker, mutants included, on a Pull Request that changes the model or those
   files, and weekly at every size. It does not read the Rust code, so a green
   run does not show that the model still matches it. The proof is checked in CI, only on Pull Requests that change the
   model or the proof (#1672).
2. **Do not build deterministic simulation of the reconcile tick now.** The
   safety property is decided inside PostgreSQL by two row locks and one
   comparison. The model covers its interleavings exhaustively within the
   bounds above. A simulation would stand in a fake for the store, so it
   would test the fake's locking, not PostgreSQL's. What remains is covered
   elsewhere:
   - PostgreSQL's real lock behavior is exercised by the live drills, which
     stay as the runtime check.
   - The other risk is a future authoritative write that skips the fence.
     A structural check catches that more cheaply than simulation.
3. **Revisit simulation** if the hub gains more than one writer per
   environment, or a shared store other than PostgreSQL.

## Consequences

- The HA claim rests on a checked model with stated bounds, the live
  drills, and the stated assumptions about PostgreSQL. It covers every
  tenant-mode hub, which is fenced whatever its replica count (#1618).
- Follow-ups:
  - Fence every PostgreSQL hub, so overlapping single-replica processes
    cannot both write: [#1618](https://github.com/Sannrox/tenkai/issues/1618).
  - Make plain store transactions read-only, so the database refuses an
    unfenced write, and fence `catalog_prune_writes`:
    [#1619](https://github.com/Sannrox/tenkai/issues/1619).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Drills only | They sample interleavings and had not shown that the bad states are unreachable. |
| Model and simulate | The simulation would test a stand-in for the database. Its cost buys little over the model plus drills. |
| Simulate only | It explores fewer interleavings than the model, and still mocks the property's owner. |
| Model the lease in CI | It adds a Java toolchain to every Pull Request for a protocol that has not changed since 0.6.0. |

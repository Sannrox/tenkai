# ADR 0066: Model spoke standby promotion; fence applies with the promoted generation

- Status: Proposed
- Date: 2026-12-24
- Issue: [#1658](https://github.com/Sannrox/tenkai/issues/1658)
- Owner: Tenkai maintainers
- Builds on: [ADR 0010](0010-supported-operating-profiles.md),
  [ADR 0065](0065-model-the-hub-writer-lease.md)

## Context

The [spoke standby profile](../spoke-standby.md) keeps one writer across one
or two SQLite spokes. A standby restores a shipped backup, and a signed
promotion takes over the restored lease. Restoring rewinds that lease, so the
promoted generation starts from the fencing token of a lock kept outside the
backup. Site runtimes are meant to refuse every older generation.

ADR 0065 left this protocol out. The question was whether two spokes can apply
under one generation, or whether a recorded step can be executed again.

## Evidence

### The documented protocol is safe

[`models/spoke-standby/`](models/spoke-standby/README.md) models it. There is
no clock: any lease, lock claim or role may lapse at any step, and any writer
may stall between two steps. It checks three properties:

- `OneWriterPerGeneration`: no two writers execute under one generation.
- `NoStaleEffect`: once a runtime has run a later generation, no earlier one
  runs.
- `NoReceiptReplay`: no writer executes a step whose receipt its own store
  holds.

TLC 1.7.4 checked every reachable state with these bounds. Each epoch has room
for one plain takeover after its promotion:

| Bounds | Distinct states | Depth | Result |
| --- | --- | --- | --- |
| 2 holders, 2 copies, 1 step, 2 promotions (`SpokeStandby.cfg`) | 13,190,828 | 38 | no violation |
| 2 holders, 2 copies, 2 steps, 1 promotion (`TwoSteps.cfg`) | 335,148 | 30 | no violation |
| 1 holder, 3 copies, 1 step, 2 promotions (`ThreeCopies.cfg`) | 6,762,458 | 39 | no violation |

Removing any one guard breaks it: the epoch from the lock token, the runtime's
fence, or the receipt check. Two more conditions turned out to be necessary:

- **A restored copy must not be written before it is promoted.** Otherwise a
  plain acquire on the copy and one on the old spoke both issue the next
  generation (`UnpromotedCopy.cfg`). The docs say a restore does not promote.
  We found no code that refuses writes from such a copy.
- **Every promotion must claim the same lock directory.** With separate ones,
  two promotions issue the same generation (`SeparateLocks.cfg`). The docs
  already say so. But a profile with `promotion = "auto"` and only a witness
  also validates, and a witness vote issues no generation.

### The shipped code does not follow it

The model checks the design. Comparing it with the code showed that real
applies use neither the promoted generation nor the fence:

- Promotion raises the generation in the `leases` table. Applies are fenced by
  the environment execution lease in `catalog_leases`, which a restore
  rewinds.
- A pull runtime's claim has its own counter for each plan, starting at 1.
- The runtime fence is an in-memory value that only `src/spoke_standby.rs`
  uses. The drill checks that value, so it passes.

We reproduced this with two embedded stores and the shell executor. After the
standby was promoted to generation 8589934592, the old and the promoted spoke
each applied an upgrade, both at environment execution generation 5.
`AsWired.cfg` reaches the same state. The pull runtime was read from source,
not run. The bug is
[#1693](https://github.com/Sannrox/tenkai/issues/1693).

`promote` also refuses an environment's plain name:
[#1694](https://github.com/Sannrox/tenkai/issues/1694).

### What the model does not cover

- **Steps lost with the backup.** A step recorded after the last shipped
  backup has no receipt in the restored copy, so the promoted spoke executes it
  again under a later generation. This is the published loss bound
  (`backup_interval_ms`), so steps must tolerate being repeated.
- **An old spoke before the runtime hears of the new one.** Until a runtime has
  seen the promoted generation, it still accepts the old spoke. The
  generations differ, so no property is violated.
- **The lock itself.** The model assumes that the lock engine never reissues a
  token and that the lock directory is never lost.
- **Several runtimes.** The model has one. Each real runtime would need its own
  durable record of the highest generation it has seen.

## Decision

1. **Keep the documented protocol.** It is safe within the bounds above and
   needs no redesign.
2. **Make applies use it.** #1693 brings the promoted generation to the lease
   that applies already hold, instead of adding another counter, and has the
   drill exercise that lease. A restored copy stays unwritable until it is
   promoted.
3. **A witness does not replace the shared lock.** If automatic promotion is
   built, it claims the shared lock directory whether or not a witness voted.
4. **Keep the model beside this ADR,** as ADR 0065 does. Change it when
   `src/spoke_standby.rs` or the SQLite `grant_lease` changes how a lease is
   taken, promoted or checked. CI runs the model checker since
   [#1755](https://github.com/Sannrox/tenkai/issues/1755).

## Amendment: the fence as built (2026-12-25, #1693)

- Execution generations, for environment leases and pull runtime claims, start
  at the epoch the store was promoted in.
- With `TENKAI_SPOKE_LEASE_DIR` set, a spoke reads the shared lock directory
  before every environment lease grant and renewal, and before it serves a pull
  runtime. It refuses unless its store was promoted where it lies and no later
  promotion exists. An unreadable directory refuses as well.
- The drill holds that lease and answers to that fence. Its in-memory runtime
  fence is gone.

The check is a step before the effect, not part of it. The model shows what
that costs:

- Without a stall between the two, all three properties hold
  (`AsBuiltNoStall.cfg`).
- With one, `OneWriterPerGeneration` still holds (`AsBuilt.cfg`). The other two
  do not (`AsBuiltStall.cfg`): the stalled writer can run its command after a
  later writer has run and recorded the same step. This needs no second copy.
  Two holders of one store can do it as well.

Closing the window needs the target itself to remember the highest generation.
The maintainer rejected that. Commands carry their generation, so a target can
still refuse an older one.

## Amendment: proved for every size (2026-12-25, #1736)

The bounds above are gone for the safety claims.
[`SpokeStandbyProofs.tla`](models/spoke-standby/README.md#proof-for-every-size)
proves them for any number of holders, steps, store copies and promotions: all
three properties for the documented protocol, and for the fence as built when no
stall comes between the check and the effect. With a stall,
`OneWriterPerGeneration` is still proved. The proof fails when any one guard is
off. CI checks it on Pull Requests that change the model or the proof.

What the model does not cover, listed above, stays uncovered.

## Consequences

- An operator who does not set `TENKAI_SPOKE_LEASE_DIR` must keep the old spoke
  stopped after a promotion. [spoke-standby.md](../spoke-standby.md) says so.
- Wave and topology leases are modeled in
  [ADR 0069](0069-model-the-wave-and-topology-leases.md).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Rely on the drill | It passed while real applies were unfenced, because it checks its own in-memory fence. |
| Model only the shipped wiring | It fails in ten steps and says nothing about which guards a fix needs. |
| Derive the generation from the store alone | A restore rewinds the store, so two copies issue the same generation (`MutantNoEpoch.cfg`). |

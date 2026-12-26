# ADR 0069: Model the wave and topology leases

- Status: Proposed
- Date: 2026-12-25
- Issue: [#1754](https://github.com/Sannrox/tenkai/issues/1754)
- Owner: Tenkai maintainers
- Builds on: [ADR 0017](0017-executable-release-waves.md),
  [ADR 0065](0065-model-the-hub-writer-lease.md),
  [ADR 0066](0066-model-spoke-standby-promotion.md)

## Context

A rolling wave promises that a topology never has fewer replicas serving than
`min_available`, and that two controllers never drive one wave together. Three
leases carry that promise: the wave lease, the topology lease and the
environment execution lease. A failover drill competes for the last two.

ADR 0066 named these leases as the next to model. The question was whether a
crash, a stall or a lapsed lease can break either promise, or make a resumed
wave repeat, skip or undo the wrong environment.

## Evidence

[`models/wave-leases/`](models/wave-leases/README.md) holds two models. Neither
has a clock: any lease may lapse and any controller may crash at any step.

- `TopologyAvailability.tla` runs waves and drills on one topology. It checks
  `KeepsMinimum`: no wave or drill takes down a replica when that leaves fewer
  than the minimum up.
- `WaveRecord.tla` runs one wave that two controllers advance, stop and roll
  back. It checks that only the lease holder acts (`OnlyHolderActs`), that no
  environment is deployed twice (`NoRepeat`) or left out (`NoneSkipped`), that
  nothing deploys once a rollback is recorded (`RollbackHolds`), and that a
  wave reported as rolled back has the new version nowhere
  (`RolledBackEverywhere`).

### The leases are sound

With the three rules below repaired, and no stall between the last lease
renewal and the change to the target, TLC 1.7.4 found no violation in any
reachable state. All runs have two controllers:

| Bounds | Distinct states | Depth | Result |
| --- | --- | --- | --- |
| 3 replicas, minimum 2 (`Availability.cfg`) | 4,476,655 | 79 | no violation |
| 2 replicas, minimum 1 (`AvailabilityMinOne.cfg`) | 554,638 | 71 | no violation |
| 2 environments, 4 commands (`Record.cfg`) | 221,308 | 47 | no violation |
| 3 environments, 6 commands (`RecordThree.cfg`) | 9,585,257 | 71 | no violation |

Removing any one guard breaks a property. The README lists the mutants.

A stall between the renewal and the change breaks `KeepsMinimum` and
`OnlyHolderActs` (`AvailabilityStall.cfg`, `RecordStall.cfg`). It is the window
that ADR 0066 describes and the maintainer accepted there: only the target
itself could close it.

### The shipped code breaks its promise after a crash

We compared the models with the code at `787580ba` and reproduced each defect
with a temporary test on an embedded store. For the first, the topology lease
was taken away while a replica was being upgraded. For the others, the test
stored the record or plan state that the crash leaves behind.

1. **An interrupted upgrade counts as available.** When reconciliation settles
   a plan whose controller died, it marks the plan failed but leaves the
   replica's `deployment_health` at `healthy`. The replica counts as available
   again although nobody has checked it, and the next wave may take another
   one down. The [manifest documentation](../manifest.md) says that such a
   replica does not count. Trace (`AvailabilityAsBuilt.cfg`): claim, check,
   mark, renew, change the replica; both leases lapse; recover; then the same
   five steps on a second replica.
2. **`wave resume` can undo a rollback in progress.** A rollback cut off after
   it saved `rolling_back` leaves the wave open. `wave resume` then deploys the
   release to the environments that did not have it yet and reports
   `succeeded`. No crash is needed: a rollback refused by `min_available`
   leaves the same state (read from source, not run). Trace
   (`RecordNoStick.cfg`): start a rollback, lose the lease, advance, run,
   deploy.
3. **`rolled_back` can leave the new version behind.** A rollback covers only
   environments recorded as succeeded or awaiting approval. If the controller
   died after an environment was upgraded and before the wave recorded it, the
   rollback leaves that environment out and still reports `rolled_back`. Trace
   (`RecordNoCover.cfg`): advance, run, change the environment, lose the lease,
   roll back.
4. **A wave in `recovery_required` never continues.** ADR 0017 says that it
   waits until reconciliation settles the environment. `advance` treats the
   state as final, so the wave stays there after the environment is settled.
   Nothing unsafe happens, so no property covers this. We found it while
   comparing.
5. **A finished rollback can be recorded as a success.** If the controller dies
   after an approved rollback plan ran and before the wave recorded it,
   `wave resume` marks that environment `succeeded` and deploys the release to
   the next one. The wave ends `succeeded` with the first environment on the
   old version. This has the same cause as the second defect.

### What the models do not cover

- **Ordinary applies.** Only waves and drills take the topology lease. An
  apply, a reconcile or a pull runtime may take a replica down while a wave
  takes another, and the topology falls below its minimum. The manifest
  documentation limits `min_available` to waves, so this is not a violation.
- **Replicas that fail by themselves.** `min_available` limits what waves and
  drills take down. It does not keep replicas alive.
- **The code.** The models check the design. We compared them with the code by
  reading it and by the tests above.
- **Larger sizes.** The bounds are small, and nothing is proved beyond them.

## Decision

1. **Keep the three leases.** They need no redesign, and no further lease is
   needed.
2. **Repair the crash rules, as separate work:**
   - A replica whose run was cut off is unavailable until a later run or health
     check settles it.
   - Once a rollback is recorded, only `wave rollback` continues the wave.
   - A rollback covers every environment that may have the new version, or
     reports `recovery_required`. This widens rule 6 of ADR 0017, which names
     succeeded cohorts.
   - A wave in `recovery_required` continues once its environment is settled,
     as rule 5 of ADR 0017 says.
3. **Do not write a proof for every size now.** Every defect shows up in the
   smallest sizes and lies in the crash rules, not in the leases. Consider a
   proof if the leases themselves change.
4. **Keep the models beside this ADR,** as ADR 0065 does. Change them when the
   files listed in the README change how a lease is taken, renewed or checked,
   or how an interrupted wave recovers. CI runs the model checker since
   [#1755](https://github.com/Sannrox/tenkai/issues/1755).

## Repairs

The defects above describe `787580ba`. Repaired since:

- The second and the fifth ([#1759](https://github.com/Sannrox/tenkai/issues/1759)):
  once a rollback is recorded, `wave resume` and `wave stop` are refused, and
  a repeated `wave rollback` records a rollback plan that already ran.
- The first ([#1761](https://github.com/Sannrox/tenkai/issues/1761)): ending an
  abandoned plan records every instance it may have left half changed as
  `unhealthy`, in the same write. Such a replica does not count as available,
  but it may still serve, so changing it needs the minimum too. The model
  refuted two simpler repairs. Treating the replica as already down let a
  second wave take it beside another one. Skipping a replica that was out for a
  drill let the drill's restore record it as healthy.
- The third ([#1760](https://github.com/Sannrox/tenkai/issues/1760)): a
  rollback also covers environments recorded as running, failed or blocked. It
  judges each by its last plan and by what is deployed there. When a run was
  cut off before the version was recorded, the rollback finishes the others and
  the wave reads `recovery_required` instead of `rolled_back`. Such a run must
  stay unknown until it is settled: the model refuted a rollback that calls the
  release gone as soon as the plan is marked failed.
- The fourth ([#1762](https://github.com/Sannrox/tenkai/issues/1762)):
  `wave resume` judges a wave in `recovery_required` again by the plan it waits
  for. It records the outcome of a plan that finished and goes on under the
  fail policy. A plan that still runs, or was cut off and is not settled, keeps
  the wave where it is.

## Consequences

- After a controller dies during a wave, its replica holds back other waves on
  the topology until a run succeeds there or `tenkaictl env reconcile` records
  what is deployed.
- After a controller dies during a wave, `wave rollback` may end in
  `recovery_required`. Settle the environment it names, then run it again.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Test more interleavings | Tests cover the ones we think of. All three modeled defects need a crash or a lost lease followed by a second command. |
| One model for both questions | The states multiply, and the wave record does not affect availability. |
| Model only the shipped rules | The first defect hides the rest, and the model says nothing about whether a repair is enough. |

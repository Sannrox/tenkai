# ADR 0067: Simulate spoke promotion with seeded schedules; do not simulate the hub

- Status: Proposed
- Date: 2026-12-24
- Issue: [#1663](https://github.com/Sannrox/tenkai/issues/1663)
- Owner: Tenkai maintainers
- Builds on: [ADR 0065](0065-model-the-hub-writer-lease.md),
  [ADR 0066](0066-model-spoke-standby-promotion.md)

## Context

Failover is checked in two ways. Drills run real processes, one schedule per
run, and a failure is hard to repeat. The TLA+ models cover every schedule
within their bounds, but they check the design and not the code. The question
was whether to also run the real failover code under seeded schedules of
crashes, pauses, clock jumps and store faults, where a failing seed repeats
exactly.

## Evidence

A throwaway prototype ran an existing scenario: a writer ships a backup, dies
or stalls, and a standby restores the backup and is promoted. It drove the real
`promote_on_disk`, `SpokeNode`, promotion lock and SQLite store on three
simulated hosts, each with its own manual clock. The prototype is attached to
the Pull Request, not committed.

It needs no threads and no simulation runtime. A wrapper around the store port
draws from a seeded generator before and after every store call. It then
continues, pauses, fails the call, crashes the process, or runs steps of
another process first.

### The same seed gives the same trace

Twenty seeds, each run twice, gave identical traces. Seeds 1 and 2 also gave
the same trace digests in a second process, and different seeds gave different
traces.

### It finds planted bugs

Each row ran the same 60 seeds. A run counts once per violation kind.

| Planted fault | Violation found | Seeds that found it |
| --- | --- | --- |
| Generation ignores the lock's epoch | two writers apply at one generation | 17 |
| Each host uses its own lock directory | two writers apply at one generation | 7 |
| Restored copy written without promotion | two writers apply at one generation | 24 |
| Runtime fence check removed | an older generation applies after a newer one was seen | 13 |
| Receipt check removed | a recorded step runs again | 39 |

The fence row includes the 2 seeds that fail with nothing planted (see below).
ADR 0066's model finds the same five faults in the design.

### It found a race that the model and the drill miss

With nothing planted, 2 of the 60 seeds still recorded a step at an older
generation after the runtime had seen a newer one. `SpokeNode::apply` checks
the runtime's fence, then records the receipt. A writer that stalls between the
two can be superseded and still record. Its own store accepts the receipt,
because its own lease is still live.

The model does not show this because it checks the fence and takes effect in one
step. The drill does not show it because it never stalls a writer there. Only
the drill uses `SpokeNode::apply` today, so no real apply is affected. The fix
for [#1693](https://github.com/Sannrox/tenkai/issues/1693) would inherit the
race if it copied that check.

### What it costs

- **Code:** about 690 formatted lines of test code. About 250 of them are
  the store wrapper, mostly stubs for methods the scenario never calls.
- **Time:** about 0.3 s for each seed in a debug build with SQLite files on
  disk.
- **One production change:** the SQLite store reads the system clock directly.
  The prototype overrode that read; a real harness needs the store to take a
  `Clock`, as the in-memory store already does.

### What it does not cover

- Schedules are samples. Only the model covers all of them within its bounds.
- A preempted process resumes only after the steps that interrupted it finish,
  so some interleavings are never tried.
- The manual clock only moves forward, and moves wall and monotonic time
  together.
- A crash loses the process, not disk writes. SQLite's own crash safety and
  lock contention between processes are not tested.

## Decision

1. **Simulate spoke promotion, as part of #1693.** That Issue makes real
   applies use the promoted generation. The simulation then drives that apply
   path and is its acceptance test. Do not build it earlier: it would mostly
   test code that only the drill uses.
2. **First scenario:** the one in the prototype, checked for ADR 0066's three
   properties.
3. **Injection points:**

   | Point | How |
   | --- | --- |
   | Clock | `tenkai::clock::Clock`, one per host, also passed to the SQLite store |
   | Store | a test-only wrapper around the store port |
   | Process | a crash fails every later call and drops the node; a restart reopens the store |
   | Network | none; shipping a backup is a file copy, and the runtime's fence is shared state |

4. **Keep it small.** It is test-only code with no new dependency. `cargo test`
   runs a fixed set of about 20 seeds, and a failure prints its seed. More
   seeds are run by hand when promotion or fencing changes.
5. **Do not simulate the hub.** ADR 0065's reason stands: PostgreSQL's row
   locks and clock decide who writes, so a simulation would test a stand-in for
   them. ADR 0065 says when to revisit this.
6. **#1693 must check the fence where the work takes effect,** in the same step
   as the effect. A check before it is not enough.

## Consequences

- The drills and the models stay. The model covers the design, the simulation
  covers the code under many schedules, and the drills cover real processes and
  the real database.
- #1693 landed the fence without the simulation (2026-12-25), tested on fixed
  schedules. [#1741](https://github.com/Sannrox/tenkai/issues/1741) added the
  simulation: `crates/tenkai-sqlite/tests/spoke_simulation.rs`, 20 seeds in
  every `cargo test`. It drives real applies as well as receipts, and finds
  the five faults above when they are planted.
- It adds about 11 s to `cargo test` on eight cores, plus its compile time.
  That is more than the prototype suggested, because a real apply makes about
  a hundred store calls.
- The SQLite store and the execution lease of an apply now read a `Clock`.
  Timestamps that only record when something happened still use the system
  clock.
- `SpokeNode::acquire` and `SpokeNode::apply`, which only the drill calls, do
  not ask the fence. On a restored copy that was never promoted, they resume a
  lease the same host still held in the backup and record receipts at its
  generation. Two of 200 extra seeds found this. Real applies on such a copy
  are refused. The simulation therefore leads only on promoted copies; code
  that gives these calls real work must add the fence first.
- An apply renews its leases on real timers, not on the simulated clock. A
  machine slow enough for one apply to reach them (several seconds) could
  change a seed's trace.
- Decision 6 was not taken up in full. The fence is read right before the
  effect, not in the same step.
  [ADR 0066](0066-model-spoke-standby-promotion.md) names the window that
  leaves.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Do not simulate | The prototype found a race that both existing checks miss, for about 690 lines of test code. |
| Build the harness now | Real applies do not use the promoted generation yet, so it would guard drill-only code. |
| Use the in-memory store | It needs no clock change, but its lease code is not what ships. |
| Adopt a simulation runtime | The failover code is synchronous. Store calls already give enough places to interleave. |
| Simulate the hub with a fake database | It would test the fake's locking. |

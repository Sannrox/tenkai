# Spoke standby model

A TLA+ model of spoke standby promotion as
[spoke-standby.md](../../../spoke-standby.md) documents it.
[ADR 0066](../../0066-model-spoke-standby-promotion.md) records what it shows,
what it leaves out, and how the shipped fence differs from a runtime that
refuses older generations.

| File | Checks | Expected |
| --- | --- | --- |
| `SpokeStandby.tla` | the model | |
| `SpokeStandbyProofs.tla` | the proof for every size | holds; fails without any one guard |
| `SpokeStandby.cfg` | the documented protocol, two promotions | no error |
| `TwoSteps.cfg` | the same, two steps and one promotion | no error |
| `ThreeCopies.cfg` | the same, three store copies of one holder | no error |
| `MutantNoEpoch.cfg` | a promotion ignores its lock token | `OneWriterPerGeneration` violated |
| `MutantNoRuntimeFence.cfg` | the runtime admits any generation | `NoStaleEffect` violated |
| `MutantNoReceiptCheck.cfg` | a recorded step is not skipped | `NoReceiptReplay` violated |
| `UnpromotedCopy.cfg` | a restored copy is written without a promotion | `OneWriterPerGeneration` violated |
| `SeparateLocks.cfg` | promotions use separate lock directories | `OneWriterPerGeneration` violated |
| `AsBuilt.cfg` | what applies do with `TENKAI_SPOKE_LEASE_DIR` set, `OneWriterPerGeneration` only | no error |
| `AsBuiltNoStall.cfg` | the same without a stall between the check and the effect, all three properties | no error |
| `AsBuiltStall.cfg` | the same as `AsBuilt.cfg`, all three properties | `NoStaleEffect` violated |
| `AsWired.cfg` | what applies did before #1693: no promoted generation, no fence | `OneWriterPerGeneration` violated |

Run it with Java 11 or later, from the repository root. The first command
downloads the pinned TLA+ tools:

```bash
python3 scripts/ci/check_models.py --install   # once
python3 scripts/ci/check_models.py --model spoke-standby
```

The script compares each result with the one on the first line of the `.cfg`.
The `Model check` workflow runs it weekly. It also runs it with `--quick`, which
leaves out the configurations marked `Weekly.`, on every Pull Request that
changes a model or the code it mirrors.

## Proof for every size

The model checker stops at its bounds. `SpokeStandbyProofs.tla` covers any set
of holders and steps, and any number of store copies, promotions and
generations per epoch. It proves:

| Theorem | For | Properties |
| --- | --- | --- |
| `Safety` | the documented protocol | all three |
| `AsBuilt` | what applies do with `TENKAI_SPOKE_LEASE_DIR` set, stalls included | `OneWriterPerGeneration` |
| `AsBuiltNoStall` | the same without a stall between the check and the effect | all three |

The `Lease proof` workflow checks it, with the pinned TLA+ proof system, on
every Pull Request that changes the model or the proof. It also checks that the
proof fails when any one of `SharedLock`, `EpochFloor`, `PromoteBeforeWrite`,
`ReceiptCheck`, `RuntimeFence` or `FolderCheck` is off. By hand, on x86-64 Linux from the
repository root:

```bash
python3 scripts/ci/prove_lease.py --install   # once
python3 scripts/ci/prove_lease.py --model spoke-standby
```

A change to the model that breaks the proof means the protocol or the proof's
invariant `Inv` is wrong. Run the model checker first: it prints the steps to
a violation, and the proof system does not. The proof says nothing about
whether the Rust code follows the model.

The model mirrors `src/spoke_standby.rs`, `src/spoke_fence.rs` and `grant_lease` in
`crates/tenkai-sqlite/src/plans.rs`. Change it whenever
any of them changes how a spoke lease is taken, promoted or checked.

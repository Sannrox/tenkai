# Wave and topology lease models

Two TLA+ models of the leases a rolling wave holds.
[ADR 0069](../../0069-model-the-wave-and-topology-leases.md) records what they
show, what they leave out, and where the shipped code differs.

`TopologyAvailability.tla`: waves and failover drills on one topology with
`min_available`.

| File | Checks | Expected |
| --- | --- | --- |
| `Availability.cfg` | three replicas, minimum two | no error |
| `AvailabilityMinOne.cfg` | the same, two replicas and a minimum of one | no error |
| `AvailabilityAsBuilt.cfg` | the rule before #1761: recovery forgets a run that was cut off | `KeepsMinimum` violated |
| `AvailabilityStall.cfg` | a stall between the lease renewal and the mutation | `KeepsMinimum` violated |
| `MutantNoTopologyLease.cfg` | no topology lease | `KeepsMinimum` violated |
| `MutantNoHeldFence.cfg` | the renewal leaves out the topology lease | `KeepsMinimum` violated |
| `MutantRunningIgnored.cfg` | a replica with a running plan counts as available | `KeepsMinimum` violated |
| `MutantDrillOrder.cfg` | a drill's topology lease may lapse before its environment lease | `KeepsMinimum` violated |

`WaveRecord.tla`: one wave driven by two controllers that advance, stop and
roll it back.

| File | Checks | Expected |
| --- | --- | --- |
| `Record.cfg` | two environments, four commands | no error |
| `RecordThree.cfg` | the same, three environments and six commands | no error |
| `RecordNoStick.cfg` | the rule before #1759: `advance` continues a wave that is rolling back | `RollbackHolds` violated |
| `RecordNoCover.cfg` | the rule before #1760: a rollback leaves out an environment whose run was cut off | `RolledBackEverywhere` violated |
| `RecordStall.cfg` | a stall between the lease renewal and the mutation | `OnlyHolderActs` violated |
| `MutantNoWaveLease.cfg` | no wave lease | `RollbackHolds` violated |
| `MutantUnguardedSave.cfg` | the record is saved without the lease | `OnlyHolderActs` violated |
| `MutantNoWaveFence.cfg` | the renewal leaves out the wave lease | `OnlyHolderActs` violated |
| `MutantNoResumeCheck.cfg` | a resumed wave ignores its plan's state | `NoRepeat` violated |

Run them with Java 11 or later, from the repository root. The first command
downloads the pinned TLA+ tools:

```bash
python3 scripts/ci/check_models.py --install   # once
python3 scripts/ci/check_models.py --model wave-leases
```

The script compares each result with the one on the first line of the `.cfg`.
The `Model check` workflow runs it weekly. It also runs it with `--quick`, which
leaves out the configurations marked `Weekly.`, on every Pull Request that
changes a model or the code it mirrors.

The models mirror `src/wave/execution.rs`, `src/topology.rs`,
`src/topology_drill.rs`, `src/apply/execution_lease.rs` and the plan recovery in
`src/apply/abandoned_plan.rs`. Change them
whenever any of these changes how a wave, topology or environment lease is
taken, renewed or checked, or how an interrupted wave recovers.

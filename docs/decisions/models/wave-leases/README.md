# Wave and topology lease models

Two TLA+ models of the leases a rolling wave holds.
[ADR 0069](../../0069-model-the-wave-and-topology-leases.md) records what they
show, what they leave out, and where the shipped code differs.

`TopologyAvailability.tla`: waves and failover drills on one topology with
`min_available`.

| File | Checks | Expected |
| --- | --- | --- |
| `Availability.cfg` | three replicas, minimum two, with the crash rule repaired | no error |
| `AvailabilityMinOne.cfg` | the same, two replicas and a minimum of one | no error |
| `AvailabilityAsBuilt.cfg` | the shipped crash rule: recovery forgets a run that was cut off | `KeepsMinimum` violated |
| `AvailabilityStall.cfg` | a stall between the lease renewal and the mutation | `KeepsMinimum` violated |
| `MutantNoTopologyLease.cfg` | no topology lease | `KeepsMinimum` violated |
| `MutantNoHeldFence.cfg` | the renewal leaves out the topology lease | `KeepsMinimum` violated |
| `MutantRunningIgnored.cfg` | a replica with a running plan counts as available | `KeepsMinimum` violated |
| `MutantDrillOrder.cfg` | a drill's topology lease may lapse before its environment lease | `KeepsMinimum` violated |

`WaveRecord.tla`: one wave driven by two controllers that advance, stop and
roll it back.

| File | Checks | Expected |
| --- | --- | --- |
| `Record.cfg` | two environments, four commands, with both rollback rules repaired | no error |
| `RecordThree.cfg` | the same, three environments and six commands | no error |
| `RecordNoStick.cfg` | the rule before #1759: `advance` continues a wave that is rolling back | `RollbackHolds` violated |
| `RecordNoCover.cfg` | the shipped rule: a rollback leaves out an environment whose run was cut off | `RolledBackEverywhere` violated |
| `RecordStall.cfg` | a stall between the lease renewal and the mutation | `OnlyHolderActs` violated |
| `MutantNoWaveLease.cfg` | no wave lease | `RollbackHolds` violated |
| `MutantUnguardedSave.cfg` | the record is saved without the lease | `OnlyHolderActs` violated |
| `MutantNoWaveFence.cfg` | the renewal leaves out the wave lease | `OnlyHolderActs` violated |
| `MutantNoResumeCheck.cfg` | a resumed wave ignores its plan's state | `RolledBackEverywhere` violated |

Run them with the TLA+ tools 1.7.4 (`tla2tools.jar`, SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`) on
Java 11 or later, from this directory:

```bash
for cfg in *.cfg; do
  case $cfg in
    Availability* | *TopologyLease* | *HeldFence* | *RunningIgnored* | *DrillOrder*)
      module=TopologyAvailability ;;
    *) module=WaveRecord ;;
  esac
  java -cp tla2tools.jar tlc2.TLC -workers auto \
    -metadir "$(mktemp -d)" -config "$cfg" "$module.tla"
done
```

The models mirror `src/wave/execution.rs`, `src/topology.rs`,
`src/topology_drill.rs`, `src/apply/execution_lease.rs` and the plan recovery in
`src/reconciler/environment_lifecycle.rs`. Change them, and run them again,
whenever any of these changes how a wave, topology or environment lease is
taken, renewed or checked, or how an interrupted wave recovers.

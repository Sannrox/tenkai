# Spoke standby model

A bounded TLA+ model of spoke standby promotion as
[spoke-standby.md](../../../spoke-standby.md) documents it.
[ADR 0066](../../0066-model-spoke-standby-promotion.md) records what it shows,
what it leaves out, and where the shipped code differs.

| File | Checks | Expected |
| --- | --- | --- |
| `SpokeStandby.tla` | the model | |
| `SpokeStandby.cfg` | the documented protocol, two promotions | no error |
| `TwoSteps.cfg` | the same, two steps and one promotion | no error |
| `ThreeCopies.cfg` | the same, three store copies of one holder | no error |
| `MutantNoEpoch.cfg` | a promotion ignores its lock token | `OneWriterPerGeneration` violated |
| `MutantNoRuntimeFence.cfg` | the runtime admits any generation | `NoStaleEffect` violated |
| `MutantNoReceiptCheck.cfg` | a recorded step is not skipped | `NoReceiptReplay` violated |
| `UnpromotedCopy.cfg` | a restored copy is written without a promotion | `OneWriterPerGeneration` violated |
| `SeparateLocks.cfg` | promotions use separate lock directories | `OneWriterPerGeneration` violated |
| `AsWired.cfg` | applies ignore the promoted generation and nothing fences them | `OneWriterPerGeneration` violated |

Run it with the TLA+ tools 1.7.4 (`tla2tools.jar`, SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`) on
Java 11 or later, from this directory:

```bash
for cfg in *.cfg; do
  java -cp tla2tools.jar tlc2.TLC -workers auto \
    -metadir "$(mktemp -d)" -config "$cfg" SpokeStandby.tla
done
```

The model mirrors `src/spoke_standby.rs` and `grant_lease` in
`crates/tenkai-sqlite/src/plans.rs`. Change it, and run it again, whenever
either changes how a spoke lease is taken, promoted or checked.

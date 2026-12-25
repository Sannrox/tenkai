# Hub writer lease model

A bounded TLA+ model of the hub writer lease and its generation-fenced
writes on a multi-replica hub, the only hub that has a fence. [ADR 0065](../../0065-model-the-hub-writer-lease.md) records what it
shows and what it leaves out.

| File | Checks | Expected |
| --- | --- | --- |
| `HubWriterLease.tla` | the model | |
| `HubWriterLeaseProofs.tla` | the proof for every size | holds; fails without either guard |
| `HubWriterLease.cfg` | the protocol as built | no error |
| `Larger.cfg` | the same, at a larger bound | no error |
| `MutantNoCheck.cfg` | writes skip the commit-time lease check | `NoStaleCommit` violated |
| `MutantNoShare.cfg` | the check drops the row lock before commit | `NoStaleCommit` violated |

Run it with the TLA+ tools 1.7.4 (`tla2tools.jar`, SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`) on
Java 11 or later, from this directory:

```bash
for cfg in HubWriterLease Larger MutantNoCheck MutantNoShare; do
  java -cp tla2tools.jar tlc2.TLC -workers auto \
    -metadir "$(mktemp -d)" -config "$cfg.cfg" HubWriterLease.tla
done
```

## Proof for every size

The model checker stops at its bounds. `HubWriterLeaseProofs.tla` proves
`TypeOK`, `OneHolderPerGeneration`, `OneWriterPerGeneration`,
`NoStaleCommit` and `GenerationOnlyGrows` for any set of replicas and any
lease length, time and generation. The `Lease proof` workflow checks it, with
the pinned TLA+ proof system, on every Pull Request that changes the model or
the proof. It also checks that the proof fails when `CheckAtCommit` or
`HoldShareLock` is off. By hand, on x86-64 Linux from the repository root:

```bash
python3 scripts/ci/prove_lease.py --install   # once
python3 scripts/ci/prove_lease.py --model hub-writer-lease
```

A change to the model that breaks the proof means the protocol or the proof's
invariant `Inv` is wrong. Run the model checker first: it prints the steps to
a violation, and the proof system does not.

The model mirrors `crates/tenkai-postgres/src/postgres_imp/writer_lease.rs`
and `src/writer_fence.rs`. Change it, and run it again, whenever either
file changes how a lease is taken, renewed, released or checked.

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

Run it with Java 11 or later, from the repository root. The first command
downloads the pinned TLA+ tools:

```bash
python3 scripts/ci/check_models.py --install   # once
python3 scripts/ci/check_models.py --model hub-writer-lease
```

The script compares each result with the one on the first line of the `.cfg`.
The `Model check` workflow runs it weekly. It also runs it with `--quick`, which
leaves out the configurations marked `Weekly.`, on every Pull Request that
changes a model or the code it mirrors.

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

The model mirrors `crates/tenkai-postgres/src/postgres_imp/connection/writer_lease.rs`
and `src/writer_fence.rs`. Change it whenever either file changes how a lease is
taken, renewed, released or checked.

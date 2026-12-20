# Hub writer lease model

A bounded TLA+ model of the hub writer lease and its generation-fenced
writes on a multi-replica hub, the only hub that has a fence. [ADR 0065](../../0065-model-the-hub-writer-lease.md) records what it
shows and what it leaves out.

| File | Checks | Expected |
| --- | --- | --- |
| `HubWriterLease.tla` | the model | |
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

The model mirrors `crates/tenkai-postgres/src/postgres_imp/writer_lease.rs`
and `src/writer_fence.rs`. Change it, and run it again, whenever either
file changes how a lease is taken, renewed, released or checked.

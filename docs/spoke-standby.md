# Small-footprint dark-site spoke profile

A dark-site spoke runs SQLite with one writer ([ADR 0029](decisions/0029-hub-spoke-operational-store.md)).
The site often has one or two nodes. This profile says what happens when the
writer dies. It is not the hub profile ([ADR 0010](decisions/0010-supported-operating-profiles.md)
`enterprise-experimental`). Product `high_availability` stays unclaimed.

The writer lease is the environment lease in the spoke's own SQLite
operational store, and the writer role is the same one the hub uses. Each
applied step is a receipt stamped with the lease generation. The two-node
promotion rule comes from the shared `fencing-lease` crate.

Set `TENKAI_SPOKE_LEASE_DIR` on every member, or a promotion does not stop the
old spoke. See [Fencing the old spoke](#fencing-the-old-spoke).

## Static stability

Deployed workloads keep running on their last good release while the spoke
is down. New plans, applies and rollbacks pause until a writer is promoted.

## Warm standby

The second node restores [shipped backups](backup-restore.md) taken on the
stated interval (`backup_interval_ms`). That interval is the acknowledged-loss
bound: writes after the last shipped backup may be gone.

PostgreSQL on spokes and multi-writer SQLite are out of scope (ADR 0029).

## Promotion

Promotion is a signed operator action by default. Restore the last shipped
backup on the standby, then promote it:

```bash
tenkaictl spoke-standby promote \
  --profile examples/spoke-standby/profile.toml \
  --holder spoke-b \
  --environment site \
  --state .tenkai-state/spoke/tenkai.db \
  --lease-dir /var/lib/tenkai/spoke-locks \
  --signing-key "$PROMOTION_SEED"
```

`--environment` is the registered environment name, or its stored id. An
unknown name is refused before the lock directory is claimed, so the corrected
command can run at once.

Promotion takes over the restored lease once the old writer's lease has
lapsed, so the standby writes at the next generation. It is refused while
that lease is still live. The signed statement is written next to the store
as `<store>.promotion.json`. To roll back, restore the same backup again and
promote it.

Restoring a backup rewinds its lease, so the generation cannot come from the
store alone. `--lease-dir` is a lock directory kept outside the backup and
used by every member: storage both spokes mount, or a directory the
operator moves to the promoting member. Each promotion claims it and gets a
higher fencing token, and the promoted generation starts from that token.
Promoting a restored or rolled-back copy, on either member, therefore still
outranks every earlier promotion. Keep the directory across restores. Two
members with separate fresh directories can issue the same generation, and
nothing can tell those writers apart.

The statement is signed before the store changes and is stored with the
lease takeover in one transaction. A promotion that fails on the key leaves
the restored lease untouched. `<store>.promotion.json` is a copy of the
stored statement. Promoting a store whose lease is still live is refused,
even for the same holder. After a crash, wait for the lease to lapse and
promote again; the new promotion gets a later epoch.

Automatic promotion happens only with a witness vote or a storage-level
exclusive lock (a lock file every member mounts, a PostgreSQL row lock, or a
Kubernetes Lease). Two nodes and a timeout alone are refused.

Receipts restored from the backup are not executed again.

## Fencing the old spoke

Every member names the shared lock directory in its environment, for
`tenkaictl` and `tenkai-server` alike:

```bash
export TENKAI_SPOKE_LEASE_DIR=/var/lib/tenkai/spoke-locks
```

The spoke then works only while its store is the copy that was promoted last.
It checks this before each environment lease grant and renewal, so also right
before each deploy command. The server also checks it on each request a pull
runtime makes for work.

| Refusal | Meaning | Action |
| --- | --- | --- |
| `never promoted at its current path` | A new store, a restored one, or a database file copied to another path | Promote it, if it is to be the writer |
| `records a later promotion` | Another copy took over | Stop this spoke, or promote it again |
| `no record of this spoke's promotion` | The directory is not the one this store was promoted with | Restore the directory, or promote again |
| `could not be read`, `did not answer` | The directory is missing, unmounted or hanging | Bring it back. Applies stop until then |

What this asks of an operator:

- **Promote the first writer too,** once, after `init` and before its first
  apply.
- **Mount the directory on both spokes.** A directory that is carried from one
  spoke to the other cannot stop a spoke that kept a copy of it.
- **Check the mount before you promote.** `promote` creates a missing
  `--lease-dir`, and a new directory starts again at the first generation.
- **Never copy `<store>.promotion.json`.** It marks the one place where the
  store was promoted. Backups leave it out, and a restore deletes the one at
  its destination.
- **A promotion that fails after it claimed the directory also stops the old
  spoke.** Promote again, on either spoke.

A promotion also stops an apply that is running on the old spoke. Its current
deploy command is killed within seconds, no rollback runs there, and the target
may be left partly installed. Create a new plan on the promoted spoke.

Without the setting nothing is refused, and a returning old spoke can still
apply. Keep it stopped, and do not run a restored copy before promoting it.

After a promotion, execution generations start at the promoted generation, with
or without the setting. Deploy commands receive theirs as
`TENKAI_FENCING_GENERATION`, so two promoted copies never use the same one.

One window remains. The check and the deploy command are two steps. A spoke
that stalls between them, for example a paused virtual machine, can still start
that one command after a later promotion. The command carries the older
generation, so a target that remembers the highest one can refuse it.

## Published bounds

The profile publishes, and the drill measures:

| Bound | Source |
| --- | --- |
| Interruption window | Time from killing the writer until the standby holds the next generation |
| Acknowledged-loss bound | `backup_interval_ms` |
| Remaining single points of failure | The surviving node, its SQLite file, the backup set, the promotion key, and the shared lock directory |

The word "available" is reserved until a drill has passed.

## Drill

Two nodes, egress blocked:

```bash
tenkaictl spoke-standby validate --profile examples/spoke-standby/profile.toml
tenkaictl spoke-standby drill \
  --profile examples/spoke-standby/profile.toml \
  --signing-key "$DRILL_SEED" \
  --out spoke-standby-drill.json
```

The drill kills the writer during an apply and promotes the standby through
the signed action. It checks that the restored copy cannot apply before that,
that the restored apply is not executed twice, and that the old spoke can
neither finish its apply nor start one when it returns. Both spokes hold the
lease a real apply holds, and answer to the same fence. The evidence is
`tenkai.spoke-standby-drill.v2`, signed the same way as other operator drills
([#691](https://github.com/Sannrox/tenkai/issues/691)); see
[Evidence format](#evidence-format).

## Evidence format

Promotion evidence (`tenkai.spoke-standby-promotion.v2`, stored with the
lease takeover and copied to `<store>.promotion.json`) and drill evidence
(`tenkai.spoke-standby-drill.v2`) share one envelope. Every field is a string:

| Field | Value |
| --- | --- |
| `schema` | `tenkai.spoke-standby-promotion.v2` or `tenkai.spoke-standby-drill.v2` |
| `key_id` | `sha256:` and the lowercase hex SHA-256 of the signer's Ed25519 public key |
| `statement` | Standard padded base64 of the statement JSON bytes that were signed |
| `signature` | Standard padded base64 Ed25519 signature over the domain, one NUL byte, and the statement bytes |

The domain is `TENKAI-SPOKE-STANDBY-PROMOTION-V2` or
`TENKAI-SPOKE-STANDBY-DRILL-V2`. A verifier checks the signature over the
decoded bytes before it parses them, so a field added by a newer release is
ignored by an older one and still covered by the signature
([#953](https://github.com/Sannrox/tenkai/issues/953)).

The `.v1` schemas signed Tenkai's re-encoding of the parsed statement. They
are deprecated: still verified, with their unknown fields refused, and never
produced.

## Profile

```toml
version = 1
members = 2
backup_interval_ms = 300000
promotion = "manual"
exclusive_lock = false
witness = false
```

`members` is 1 or 2. `promotion = "auto"` is valid only with `exclusive_lock`
or `witness`. See [`examples/spoke-standby`](../examples/spoke-standby).

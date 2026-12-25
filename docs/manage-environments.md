# Manage environments and maintenance windows

Register environments, describe what they can run, constrain what they accept,
and limit when deployments may start.

## Register, inspect, and retire

```bash
tenkaictl env add prod --description production
tenkaictl env list
tenkaictl env inspect prod
tenkaictl env retire prod --reason "service ended"
```

`env list` shows active environments with subscription and lease summary.
`tenkaictl explain <env> <instance>` lists every check that currently blocks
that instance's next change, in admission order, each with its evidence and
the action that lifts it. When nothing blocks, it names the next change from
deployed versus head (`install`, `upgrade`, `downgrade`, `restart`, or current) and does
not write a plan or take a lease. Remote mode reads
`GET /v1/environments/{environment}/instances/{instance}/explain`.
`tenkaictl env history <env> [--product <instance>] [--limit N]` lists recorded
deployment attempts newest first: time, instance, from, to, action, status,
plan id, and a one-line cause `summary` (or the stored `detail` on older
records). `--output json-v1` prints that page as JSON, including the full
structured `cause` and `restore` fields when present. `env inspect` includes
`latest_failures` (the latest failed or rolled back attempt per instance) and
points at `env history` for the rest. `status` shows the cause summary when
one was recorded and still cuts the held-target `detail` to 1,000 characters.
Remote mode reads `GET /v1/environments/{environment}/history`. The [delivery report](delivery-report.md) summarizes the same attempts over a period.
Retired environments leave the list and fleet status while `env inspect <name>`
continues to show their history and retirement reason, actor, and timestamp.
Retirement refuses an active apply lease; first verify the apply has stopped and
use `tenkaictl env unlock <name>`. Repeating retirement preserves the original
evidence. `env inspect <name>` also prints subscriptions, deployed versions,
lease/fencing state, and the latest plan. Latest-plan inspection includes
sanitized lifecycle detail and at most 256 ordered step summaries; executable
digests, work directories, payloads, and bearer tokens are not returned.
Subscriptions, plan steps, and status name an instance. An instance that is
not named is the product. `env subscribe <env> <product>=<channel>
--instance <name>` creates a second copy of that product in the environment;
`--instance` defaults to the product. Instance names are DNS labels of at
most 40 characters and unique in the environment.

After reconcile, `env inspect` and `tenkaictl status` report out-of-band
target changes as `modified outside Tenkai` per instance when the row would
otherwise be `current`. In-process Kubernetes compares the applied pod
template with the live object. Host file and unit digest comparison is a
library helper; the unprivileged server does not periodically read dest files.
Kubernetes-managed fields (replica status, controller annotations, defaulted
image pull policy) and secret/env values are not compared. Drift never creates
a plan, never restarts, and never blocks reconcile. A server or adapter that
does not compute fingerprints omits the field (`unknown`), and does not
replace `current`. The next apply either clears the stored report or names the
fields that remain after the following reconcile.

A release may declare `[config]` overlay keys (type, required, default) and
secret names. `env overlay set` refuses a key or type the subscribed channel
head does not declare. Planning refuses a candidate whose schema the
environment overlays do not satisfy. `env inspect` shows defaults, overlays,
the digest, secret names, and any `[config.rotate_after]` durations. A release
that omits `[config]` behaves as today.

#### Presets

A release may also declare named presets (`[config.presets.<name>]`, see
[the manifest](manifest.md#config-schema)). An environment selects one per
product, and its overrides apply on top:

```sh
tenkaictl env overlay preset prod api large     # select; the channel head must declare it
tenkaictl env overlay set prod api replicas=3   # an override wins over the preset
tenkaictl env overlay list prod api             # shows the selection and the overrides
tenkaictl env overlay preset prod api --clear
```

- **Values come from the release being deployed.** Tenkai stores only the
  preset name and the overrides, never the preset values. A release that
  changes `large` changes what `large` delivers with that release.
- **Selecting or clearing restarts.** The config digest covers the selection,
  so the next plan carries a same-version Restart. Without a selection the
  digest is unchanged.
- **The plan names the source.** For each product that selects a preset, the
  plan lists the keys that come from the preset and the keys an override
  sets.
- **Upgrade conflicts.** When the candidate changes a preset value that an
  override hides, the plan reports a `conflict` line naming the key and both
  values; the plan still runs. A candidate that no longer declares the
  selected preset, or a key an override sets, is refused, naming it.
- **Rebase.** `tenkaictl env overlay rebase prod api` compares the overrides
  with the subscribed channel head. It lists the keys to drop: keys the head
  no longer declares, and overrides equal to the head's preset value. It
  prints the commands that drop them and changes nothing; the change still
  arrives as a plan.

Presets and overrides are per product in an environment, like overlays.

#### Environment values

A value that belongs to the site, such as its domain or storage class, can be
set once for the environment instead of once per product:

```sh
tenkaictl env overlay set prod domain=example.org     # no product: an environment value
tenkaictl env overlay list prod                       # environment values, then product overlays
tenkaictl env overlay clear prod --value domain
```

- **Only declared keys read it.** A release receives an environment value
  only through a `[config]` overlay key of the same name. A release that
  does not declare the key never sees it, and secrets stay per declared
  secret name.
- **Precedence.** A product override wins, then the selected preset, then
  the environment value, then the release default. `env inspect` lists each
  product's inherited `environment` values next to its `overlay` and
  `defaults`.
- **Checked like an overlay.** `set` refuses a value that a subscribed
  channel head's declared type or allowed values reject, and a key a head
  declares as a secret; the error names the product. Planning checks each
  candidate again and refuses, naming the key.
- **Only readers restart.** The config digest of an instance covers the
  environment values it reads and no others, so the next plan restarts only
  instances whose effective config changes. An environment without values
  keeps its digests.

Environment values are embedded commands like product overlays. A server
that predates them ignores them and plans a different config digest, so set
no environment value until every server reads them.

### Sealed secrets

A value for a declared secret can be set sealed (ADR 0045). The client seals
it to the environment's pinned runtime recipient keys; the server stores only
the ciphertext and one wrap per recipient, and cannot open it.

```sh
printf '%s' "$value" | tenkaictl --target remote secret set prod api db/password \
  --generation 7 --reason "rotate db password"
tenkaictl --target remote secret list prod
tenkaictl --target remote secret delete prod api db/password --generation 8 --reason "moved"
```

- `secret set` reads the exact bytes of standard input, so use `printf '%s'`
  rather than `echo` unless the value ends in a newline. It never takes the
  value from an argument or an environment variable, and refuses a terminal.
- Every offered recipient key must be pinned first
  (`secret recipients`, `secret trust`); an unpinned key is refused by
  fingerprint.
- The secret name must be one the instance's subscribed release declares.
- `secret list` shows instance, `secret/key`, the sealed digest, who set it,
  when, age from that set time, and how many recipients can open it. When the
  subscribed release declares `[config.rotate_after]` for the secret, the line
  also names that duration and whether the value is overdue. No command
  returns a value. An overdue secret adds a `warning` health check on the
  instance (`status`); setting a new value clears it. Tenkai never changes a
  value on a timer.
- Deleting a key of a secret the release declares is refused, naming the
  release, unless `--present-in-target` states the key exists in the target
  by other means.

A change is not written to the target. It changes the instance's
configuration digest, which covers each ciphertext digest but not the wraps,
so the next plan carries the same-version Restart an overlay change does,
and only for instances that read the key. Every non-remove step for the
instance names its sealed keys and digests (`sealed` in the plan), so they
are covered by the plan digest and its approval; a plan is stale, and not
executed, once those digests change. Adding a wrap changes nothing.
Because every step for such an instance is a sealed step, a runtime refuses
it without a local approval policy (`TENKAI_RUNTIME_APPROVAL_POLICY`,
[runtime protocol](runtime-protocol-v1.md)) and waits for the plan's
approvals. Install that policy on every runtime of the environment before
the first `secret set`; deleting the last sealed key of an instance lifts
the requirement. Changes are generation-fenced and audited like other environment
configuration (`PUT`/`DELETE /v1/environments/{environment}/sealed-secrets`,
`GET` to list).

#### Adding a recipient

A runtime enrolled after a value was sealed cannot open it. Re-wrap the
environment's values for its key through an approved plan (ADR 0045 §5):

```sh
tenkaictl --target remote secret recipients prod
tenkaictl --target remote secret rewrap prod --recipient sha256:<hex> --generation 9
```

- The recipient must be an unrevoked runtime key of the environment. The
  server builds one re-wrap step per instance with sealed values, pinned to
  its deployed release. An instance with nothing deployed yet is named in
  the result and re-wrapped by a later request.
- The plan needs signed approvals like any other, and the runtime checks
  them against its local approval policy. The approvals cover the
  recipient's fingerprint, so a server cannot point them at another key.
- A runtime that can open the values runs it: it opens each value, wraps the
  data key for the named key, and returns only the wraps. A runtime that
  cannot open them, such as the new one, fails the step and names why; apply
  the plan from one that can. The server keeps a wrap only for the approved
  recipient and for a value whose digest is unchanged. Ciphertext,
  configuration digest and deployments do not change.
- Revoking a runtime (`runtime revoke`) drops its wraps from every value. A
  value left with no wrap is listed in the revocation result, and every
  plan that writes it warns that no recipient can open it: set it again.
  Rotating a runtime's sealing key is enrolling a new runtime, re-wrapping
  for it, and revoking the old one.

#### Recovery key

Losing every runtime loses every sealed value, unless the environment has an
offline recovery key (ADR 0045 §7). Generate it on a machine that is not a
runtime, keep the private key offline, and record its public half:

```sh
tenkaictl secret recovery-key generate ./prod-recovery.pem
tenkaictl --target remote secret recovery-key set prod <public-key> --generation 10 --reason "recovery key"
tenkaictl --target remote secret recipients prod
tenkaictl --target remote secret rewrap prod --recipient <recovery-fingerprint> --generation 11
```

- The server offers the recovery key with the runtime keys (`recovery` in
  `secret recipients`). Pin it like they are; `secret set` then seals every
  new value to it too.
- A value sealed before the key was set has no wrap for it. `secret list`
  shows `recovery=no` for it, and the re-wrap above adds one. Without a key,
  `secret list` and `env inspect` (`sealed_recovery_warning`) warn.
- Replacing the key drops the old key's wraps from every value.

After losing every runtime, enroll a new one, pin its key, and recover on the
machine with the private key:

```sh
tenkaictl --target remote secret recover prod --key ./prod-recovery.pem \
  --recipient sha256:<new-runtime> --generation 12
```

The client reads each value's ciphertext and wraps (`GET` with
`?sealed=true`, which needs management access), opens its data key with the
recovery key, and wraps it for the new runtime. It submits only those wraps,
as a re-wrap request for the new runtime. The plan needs signed approvals as
any re-wrap does. Only the new runtime is handed it; it opens each value through its
recovered wrap, and returns a wrap of its own; until then nothing changes. A
value without a recovery wrap refuses the request by name: set it again first.

Servers that predate sealed secrets ignore the stored records and never plan
them. Set the first sealed value only once every server and runtime of the
environment understands them: an older server computes the configuration
digest without them and would plan its own restart.

Only an environment runtime in built-in mode writes a value to the target,
and only for `helm` releases: an immutable Secret named
`<instance>-<secret>-<digest8>` in the release's namespace, passed to the
chart as `tenkai.secrets.<secret>.name`
([built-in executors](run-tenkai-server.md)). Host targets follow (#1125).

#### Identity issuer

An environment has at most one workload identity issuer (ADR 0046 §2). Its
key exists unsealed only in the environment's runtimes; the server keeps its
CA certificate and the key sealed to the runtimes and the recovery key.
Creating and rotating it takes two steps:

```sh
tenkaictl --target remote identity-issuer prepare prod --generation 13
tenkaictl --target remote env inspect prod
tenkaictl --target remote identity-issuer plan prod --generation 13
tenkaictl --target remote identity-issuer rewrap prod --recipient sha256:<hex> --generation 14
```

- `prepare` asks for a candidate of the next generation. A runtime that
  names `workload_identity` generates it on its next poll, seals it to its
  own key only, and uploads its fingerprint, certificate and sealed key.
  `env inspect` (`identity_issuer`) and `status` show the candidate.
- `plan` builds one step that names the candidate's fingerprint. Approve it
  like any plan. The runtime that runs it refuses a key with any other
  fingerprint, and the server records the issuer only if its generation is
  the next one, so a stale plan fails and the issuer stays.
- With an issuer already current, rotation takes three approved steps, so
  no valid peer fails (ADR 0046 §7). Each `plan` builds the step after the
  last one the server recorded, so a rotation interrupted anywhere resumes
  there and never repeats a step.
  - **Add**: the first `plan` after `prepare` builds it. The server records
    the candidate as the next issuer and hands the approved add plan to every
    runtime of the environment. Each runtime trusts the next issuer only once
    its own local approval policy accepts that plan, and its next renewal
    pass re-issues each `helm` certificate with a trust bundle (`ca.pem`)
    holding the current issuer first and the next one after it, without
    waiting for the restart spread.
  - **Issue**: the next `plan` builds it, once every deployed instance
    whose release asks for a certificate has taken up that bundle. This
    includes an unsubscribed instance whose removal has not run yet, and
    an instance whose deployment state is unknown. Taken
    up means its runtime reported a certificate whose bundle holds the next
    issuer, written at least 10 minutes earlier. For `reload = "restart"`,
    every live pod of each Deployment, StatefulSet and DaemonSet of the
    release must also run a template naming that certificate and be ready,
    with no old pod left beside a new one; a
    certificate an apply wrote counts once a renewal has restarted onto it.
    A report not observed after the second of the instance's last
    deployment does not count;
    the runtime reports again within 5 minutes.
    Until then `plan` refuses and names each waiting instance and why. The
    server checks again when it records the step. The issue step makes
    the next issuer current and keeps the replaced one in every bundle as
    the previous issuer; a runtime that joins later trusts it through the
    approved issue plan. Certificates of the replaced issuer renew from the
    next one as they fall due.
  - **Remove**: the next `plan` builds it once no deployed instance whose
    release asks for a certificate may still hold a live one from the
    previous issuer: each reported, since its last deployment, a
    certificate from the current issuer taken up as for the issue step (no
    restart pending, written at least 10 minutes earlier). An expired
    report does not count, since an offline runtime may have renewed it
    from the old issuer. Until then `plan`
    refuses and names each instance. The server checks again when it
    records the step. Each runtime then drops the previous issuer through
    the approved remove plan, and its next renewal pass re-issues every
    bundle that still carries it. A new `prepare` is planned only after the
    remove step. Upgrade every runtime of the environment before approving
    the remove step: a runtime that predates it keeps the removed issuer in
    the bundles it writes.
  - `status` shows the next and previous issuers, the step each awaits,
    and the instances that step waits for. A `host` certificate's
    bundle gets an issuer only once the host's own approval policy accepts
    the plan that added or replaced it: a host whose policy does not
    approve the rotation plans holds the issue step back. A `host`
    certificate with `reload = "restart"` is not renewed in place, so it
    takes up the next issuer only through a new deployment.
- `rewrap` wraps the issuer key for one more recipient: another runtime's
  key or the recovery key. Run it after activation; until then only the
  generating runtime can open the issuer. A runtime enrolled later can use
  the issuer only after that plan is approved. It is separate from
  `secret rewrap`, since the runtime that opens the issuer need not open the
  sealed values.
- Revoking a runtime drops its wrap. An issuer with no wrap left is lost:
  `status` says so, and a new one is prepared, planned and rotated in.
  An issuer plan whose key no unrevoked runtime holds, or one made before
  the issuer rotated past it, is blocked when the next runtime polls, so it
  does not hold up later plans. Plan it again.
- An environment without a separate runtime cannot issue workload
  certificates. The server never holds the issuing key, so it refuses plans
  that activate an issuer or issue a certificate, and the refusal says to
  enroll an environment runtime. There is no setting that lets the server's
  host issue them ([ADR 0046](decisions/0046-workload-identity-and-peer-policy.md) §8).

A release that declares [`[deploy.identity]`](manifest.md#workload-identity)
needs a current issuer: planning it without one fails and names
`identity-issuer prepare`. Each install, upgrade, rollback and restart step
of it grants its certificate, and the runtime that runs the step issues it,
valid for 24 hours. A step also grants the certificate of the release it
restores on failure.

The runtime renews a `reload = "runtime"` certificate on `helm` or `host` itself once
two thirds of its lifetime have passed, with no plan or approval
([ADR 0046](decisions/0046-workload-identity-and-peer-policy.md) §3). It
re-issues exactly the grant the old certificate proves, with a fresh key,
from the issuer it last verified at apply. A certificate from an older
issuer generation is not renewed: it needs a step after `identity-issuer
rewrap`.

The runtime audits each renewal, and each change in why one fails, in
`identity-renewals-<environment>.jsonl` beside its sealing key (the latest
4096 entries), and reports every certificate with its last attempt once the
server is reachable. `status` then shows an instance whose certificate is in
its last sixth as near expiry:

```text
  certificate near expiry, expires 2026-11-11T08:00:00Z: renewal failed: ...
```

A renewed certificate clears it at the next report.

A `reload = "restart"` certificate on `helm` renews the same way, then
restarts the release's Deployments, StatefulSets and DaemonSets, which
roll out under their own update strategy. It falls due up to two hours
later, by an amount fixed per environment, so replicas of one topology in
different environments do not restart together. A crash between the new
certificate and the restart finishes the restart on the next pass without
issuing again. Restart-reload certificates on `host` are not renewed yet;
apply a step before they expire. A host certificate installed by an applier older than
this release is renewed once a step installs it again.

`env add --connectivity <class>` also sets the connectivity class.

### Criticality

Environments and products may carry optional criticality (`low`, `medium`,
`high`, `critical`) with an owner and a reason. The declared value is set
through an audited mutation. A signed `tenkai.derived-criticality.v2`
envelope can add a derived value from an external evidence source
([wire format](#derived-criticality-wire-format)). The
effective value is the higher of the two; a stale or missing derived value
is shown and never lowers it.

```bash
tenkaictl env criticality set prod --level critical --owner alice --reason pci
tenkaictl product criticality set api --level high --owner alice --reason payments
tenkaictl criticality import --envelope derived.json --trust-roots criticality-trust.toml
```

`env inspect` and `fleet status` show it when set. Exposure queries sort and
filter by the effective value (`tenkaictl exposure query --min-criticality high`).
An environment-scoped token can declare only its own environment; product
criticality and derived import need fleet management. Unset criticality
behaves as before.

#### Derived criticality wire format

A producer serializes its statement once, signs those bytes, and sends them
as they are. Tenkai checks the signature over the received bytes before it
parses them, so the producer's JSON encoder, key order, and spacing are not
part of the contract. The envelope (`POST /v1/criticality/derived`, the
`--envelope` file, and the bundle entry `criticality/derived.json`) is:

```json
{
  "schema": "tenkai.derived-criticality.v2",
  "key_id": "sha256:<64 lowercase hex>",
  "statement": "<base64 of the statement bytes>",
  "signature": "<base64 Ed25519 signature>"
}
```

- `statement` is the standard base64 alphabet with padding, of the UTF-8
  JSON statement bytes.
- The signed message is the 29 ASCII bytes `TENKAI-DERIVED-CRITICALITY-V2`
  and one NUL byte (`0x00`), then the statement bytes. `signature` is the 64-byte Ed25519
  (RFC 8032) signature over that message, standard base64 with padding.
- `key_id` is `sha256:` and the lowercase hex SHA-256 of the 32-byte public
  key. It must name a signer in the criticality trust roots
  (`TENKAI_CRITICALITY_TRUST_ROOTS`, or `--trust-roots` for an embedded
  import), in the [trust-root format](release-signing.md).
- The envelope has exactly these four fields; any other is refused.

The statement is a JSON object:

| Field | Type | Rule |
| --- | --- | --- |
| `generated_at` | integer | Unix milliseconds, positive, at most 60 s after the import clock and not after a carrying bundle's issued-at |
| `max_age_ms` | integer | positive; the derived value is stale after it |
| `assignments` | array | 1 to 4096 objects, each `kind` and `name` pair once |
| `assignments[].kind` | string | `environment` or `product` |
| `assignments[].name` | string | ASCII letter or digit first, then letters, digits, `.`, `_`, `-`, `+` |
| `assignments[].level` | string | `low`, `medium`, `high`, or `critical` |
| `assignments[].source` | string | required, no control characters |
| `assignments[].reason` | string | optional (empty when omitted), at most 1024 bytes, no control characters |

A key may appear once per object. Fields Tenkai does not know are ignored
and stay covered by the signature, so a producer may add a field that an
older verifier can safely ignore. A field that changes what an assignment
means (for example, an expiry an older verifier would not enforce) needs a
new schema id instead.

To sign without Tenkai, in any language:

```text
bytes     = utf8(json(statement))            # serialize once, keep the bytes
message   = "TENKAI-DERIVED-CRITICALITY-V2" || 0x00 || bytes
signature = ed25519_sign(private_key, message)
envelope  = {schema, key_id, statement: base64(bytes), signature: base64(signature)}
```

Tenkai stores the values it applied (level, source, reason, `generated_at`,
`max_age_ms`, and `key_id`) on the environment or product, not the
envelope. An offline bundle carries the envelope bytes unchanged, so
verifying the bundle again checks the producer's own bytes.

`tenkai.derived-criticality.v1` is deprecated: its signature covered
Tenkai's re-encoding of the parsed statement, which no other encoder can
reproduce. This release still verifies v1 envelopes and bundles made by
earlier releases, never produces them, and `tenkaictl bundle build` refuses
them. A later release removes v1. Releases before 0.7.0 refuse a v2
envelope as malformed. Upgrade every server and every `tenkaictl` that
imports envelopes or bundles first, then switch producers to v2.

### Remote configuration

With `tenkaictl --target remote`, `env add` needs `--reason`. `facts`,
`labels`, `constraints`, `maintenance`, `webhooks`, `owner`, `approval-policy` and `criticality`
`set`, `clear` and `remove` need `--generation`, the `lease.generation` that remote
`env inspect` reports (`0` only before the environment's first apply or
change), and `--reason`. They call the
management routes in [management lifecycle](management-lifecycle.md#operations)
and run the same validation as the embedded commands. Every change is
audited with the authenticated actor and the reason. An
environment-scoped token can configure only its own environment and cannot
register environments. The `list` and `show` commands stay embedded; remote
`env inspect` shows the same configuration, including `webhooks` (URL,
`secret_env` and events; never a secret value), `owner` (contact and
endpoint URLs; empty endpoints mean no reachable endpoint), `approval_policy`, the
policy file path, and `criticality` when set, so a client can read what it edits (#820).

```bash
tenkaictl --target remote env add edge --connectivity isolated --reason "new site"
tenkaictl --target remote env inspect edge   # read lease.generation, for example 1
tenkaictl --target remote env facts set edge architecture=arm64 --generation 1 --reason inventory
```

For a scripted two-environment walkthrough (list/inspect/status), run:

```bash
./scripts/demo-multi-env.sh
```

## Dependency bindings

Several providers of one contract need a binding that says which provider
instance satisfies which contract for which dependent instance. One matching
provider satisfies without a binding. Tenkai never picks among several.

```bash
tenkaictl env bind prod app database=db-a
tenkaictl env unbind prod app database
```

Bindings are environment configuration: remote calls take `--generation` and
`--reason` like facts. Binding to an instance that does not provide a
satisfying version is refused. A dependent that is not deployed yet can be bound
to a provider that is only subscribed. Unbinding a required contract on an installed
dependent is refused. The dependency document names the provider instance;
changing a binding re-renders the dependent.

## Cluster namespaces

An environment may declare Kubernetes namespaces as managed objects. Create,
change, and delete run only as approved plan steps. Removing a declaration
never deletes the namespace in the cluster.

```bash
tenkaictl env cluster-namespace set prod payments --label team=pay --annotation owner=payments --quota pods=10
tenkaictl env cluster-namespace bind prod api payments
tenkaictl env cluster-namespace list prod
tenkaictl env cluster-namespace delete prod payments   # queued; the next approved plan removes it
tenkaictl env cluster-namespace clear prod payments    # drop the declaration; the cluster object stays
```

Remote calls take `--generation` and `--reason` like facts. HTTP is
`PUT`/`DELETE /v1/environments/{environment}/cluster-namespaces/{name}`,
`PUT .../cluster-namespaces/{name}/delete`, and
`PUT`/`DELETE .../cluster-namespace-bindings`.

- **Default.** With no declarations, instances deploy into a namespace named
  for the environment, as they do today.
- **Bind.** An instance may name one declared cluster namespace. The default
  is the environment name. Changing a binding is refused while the instance
  is deployed.
- **Delete.** Only a namespace this environment has applied. Refused while any
  instance is bound to that namespace. `default`, `kube-system`, `kube-public`,
  and `kube-node-lease` are never deleted. A declaration that was never applied
  is dropped with `clear`, which never deletes in the cluster.
- **Status.** `env inspect` and `status` list declared cluster namespaces,
  their labels and quota, the instances in each, and `declared` /
  `applied` / `pending_delete`.

A binding is also the only peer authorization
([ADR 0046](decisions/0046-workload-identity-and-peer-policy.md) §5). When
the dependent or the provider holds a
[workload certificate](manifest.md#workload-identity), its step's grant names
the other side, and the document carries it: in `servers` the provider
identity it accepts for each contract it requires, and in `callers` the
identities allowed to call each contract it provides. A unique provider without a binding counts
as bound; an instance with no edge is never a caller. The runtime refuses a
document whose peers differ from the approved step's, so a server cannot add
a peer. A provider admits a new caller before that caller deploys. A caller
that is rebound, removed, or upgraded away keeps its old provider's grant
for the rest of that plan, so it is never refused while it moves; the next
plan withdraws it. Host releases are not re-rendered for a binding change;
one picks up its peers on its next deploy, and its old provider keeps
admitting it until then. A rollback or restore never withdraws a caller.
Any plan with a step that needs a provider that does not admit it yet, and
is not admitted by an earlier step of that plan, is refused. This catches a
rollback, restart or migration, which changes only its own instance, and a
host provider, which is not re-rendered; deploy the provider with the
binding first. `status` and
`env dependencies` mark
such an edge `granted`. The product enforces it: Tenkai cannot see whether
it checks the peer.

## Facts and constraints

Facts describe an environment; constraints decide which releases the planner
may choose for it.

```bash
tenkaictl env facts set prod architecture=arm64
tenkaictl env facts set prod memory_gib=32
tenkaictl env facts set prod gpu_vram_gib=80
tenkaictl env facts list prod
tenkaictl env constraints set prod version_range hello-local 1.0.0..2.0.0
tenkaictl env constraints set prod require_fact architecture arm64
```

Admitted fact keys: `architecture`, `memory_gib`, `accelerator`,
`free_disk_gib`, and the GPU facts `gpu_vendor`, `gpu_family`, `gpu_model`,
`gpu_vram_gib`, `gpu_count`, `gpu_driver_version`, `gpu_runtime`, and
`gpu_runtime_version` (see [model runtime](model-runtime.md#gpu-requirements)),
and the placement facts `host` and `zone` that replica topologies check (see
[manifest](manifest.md#topology)).

## Labels and selectors

Labels are operator grouping keys. Facts stay host inventory.

```bash
tenkaictl env labels set prod tier=canary
tenkaictl env labels set prod region=us
tenkaictl env labels list prod
tenkaictl env list --selector 'tier=canary,region in (us,eu)'
tenkaictl release labels set hello@1.0.0 train=weekly
tenkaictl env labels history prod
tenkaictl release labels history hello@1.0.0
```

Every label records who set it and when. `labels list` shows both next to the
value, and `GET /v1/environments/{environment}/labels` and
`GET /v1/releases/{product}/{version}/labels` return `{key: {value, set_by,
set_at}}`. A label written before this was recorded carries only `value`.
Each set and clear also appends a change record (`id`, `sequence`,
`action`, `value`, `actor`, `reason`, `at`). `labels history` and the `.../labels/history` routes list
them oldest first. Embedded commands record the
authenticated management principal and are refused without a management
credential. The label and its last change are written
together before the change record. After a crash between the two, history
still shows that change, and the next change to the label records it.

A selector (`key=value`, `key!=value`, `key in (a,b)`, comma meaning AND) can
stand in for an environment list on `wave run` / `wave execute --cohort`,
`canary designate`, `canary policy --selector`, and `env hold`. Tenkai
resolves it when the command runs. Wave and canary policy store the concrete
names and the selector they came from; a later label change rewrites
neither. `wave status` shows the wave's selector. `GET
/v1/products/{product}/channels/{channel}/policy` returns `canary` (policy
digest, `environments`, and `selector` when it was set by one) for the
soaking release. Hold applies to each
match now. The next start, designation, or hold sees the current match.
`env list --selector` may be empty; wave, canary, and hold refuse a selector
that matches nothing. An invalid label or selector names the offending part.
Remote `env hold` with a selector still requires `--generation`; that value
fences every match, and a stale environment refuses.

Over HTTP, `GET /v1/environments?selector=` filters the list. An invalid
selector is refused with `400`, `reason.code` `invalid_selector`, and the bad
clause in `clause` when one clause is wrong. Remote `env hold` with a selector
sends it on each hold (`selector` on the hold request). The server resolves
the selector, refuses unless the environment matches it, then checks
`expected_generation`. The hold and its `set` audit event record the selector
and every environment it matched at that resolution. This is provenance, not
a fence: a hold never takes the environment lease, so it still pauses an
environment during an apply, and a label change that lands between the
resolution and the hold write does not rewrite the record.

`POST /v1/canaries` designates or undesignates canary environments, either by
name (`{"environments": ["stage"], "designated": true}`) or by selector
(`{"selector": "tier=edge", "designated": true}`). It needs a fleet
management credential; an environment-scoped credential is refused. The
server resolves the selector and checks every name before it writes
anything, and refuses an invalid selector, one that matches nothing, or an
unknown name. It then writes each designation under that environment's apply
lease, so a designation waits behind a running apply. If one write fails, the
earlier ones stay; repeating the request finishes the rest. `GET /v1/canaries`
lists each designated environment with `set_by`, `set_at`, and, when a
selector chose it, the selector and every environment it matched at that
write. Designations made before this record existed read back with only the
environment.

## Plan approval policy

An environment may point at a TOML policy that signs `tenkai.plan-approval.v1`
envelopes for matching plans. The property stores a file path, never a private
key. Skip-gates and rollback stay human by default. See
[plan approval](plan-approval.md#unattended-approval-policy).

```bash
tenkaictl env approval-policy set lab /etc/tenkai/lab-approval-policy.toml
tenkaictl env approval-policy show lab
tenkaictl env approval-policy clear lab
```

Remote `show` reads `GET /v1/environments/{environment}/approval-policy`
and prints the effective policy (signer key ids, human rules, TTL). Remote
`set` and `clear` take `--generation` and `--reason`; the path names a file
on the server host. Inspect reports `latest_plan.approval` and, when the plan
was computed after #1089, `latest_plan.approval_brief` before step detail.

## Post-deploy webhooks

An environment may declare signed HTTPS endpoints that receive terminal apply
outcomes. Tenkai stores the URL and the name of a process variable that holds
the HMAC secret, never the secret itself. Delivery is asynchronous; a down
endpoint does not fail apply. See [post-deploy webhooks](deploy-webhooks.md).

```bash
tenkaictl env webhooks set lab --url https://hooks.example.test/tenkai --secret-env TENKAI_WEBHOOK_SECRET
tenkaictl env webhooks list lab
tenkaictl env webhooks clear lab
```

## Owners

A product and an environment may name an owner: a contact string for display
and audit, plus the same webhook endpoints as post-deploy notifications.
There is no team directory. Failure, rollback, recall, automatic hold, and
stale health fan out to both owners, once per URL.

```bash
tenkaictl env owner set lab lab-oncall@example
tenkaictl env owner show lab
tenkaictl product owner set api api-oncall@example
tenkaictl product webhooks set api --url https://hooks.example.test/product --secret-env TENKAI_WEBHOOK_SECRET
```

## Withdraw a plan

`tenkaictl plan withdraw <plan-id> --env <env> --reason <reason>` withdraws a
plan that has not started, such as one created by mistake. The plan fails
with `withdrawn by <actor> at <time>: <reason>` as its status, leaves pending
approval, and approve and apply refuse it from then on; approvals already
collected for it are never usable. `plan show` prints that status. Repeating the command returns the same
result. A running plan is refused: stop it with `apply cancel`. A plan an
environment runtime already holds, or one that finished, is refused too.
Remote mode is `POST /v1/plans/{plan_id}/withdraw`.

## Delivery hold

Hold pauses new execution without unsubscribing, recalling, or opening a
maintenance window. The reconciler still plans and reports `held`; `apply`
refuses a held plan and a pull-only runtime receives no work. In-flight
applies finish the step they are in. Rollback-only plans are never refused
by a hold. `env inspect`, `env list`, and `status` report the hold.

`tenkaictl apply cancel <env> [--reason] [--generation]` asks the apply-lease
holder to stop after the current step and sets this hold (default reason
`apply cancelled`). `--no-hold` is refused. A cancel aimed at an older
generation is a no-op. Remote mode is
`POST /v1/environments/{environment}/apply/cancel` with `expected_generation`.
Clear the hold with `env hold <env> clear` before the next apply.

A successful rollback of a release that did not fail sets the same hold so
reconcile does not plan the channel head. `--no-hold --reason` opts out when
that command also executes the plan.

```bash
tenkaictl env hold prod set --reason "change freeze"
tenkaictl env hold prod show
tenkaictl env hold prod clear
tenkaictl env hold prod schedule black-friday --from 2026-11-24T00:00:00Z --until 2026-11-28T00:00:00Z --reason "holiday freeze"
tenkaictl env hold prod cancel black-friday
tenkaictl env hold prod threshold --count 2 --window 15m
tenkaictl env hold prod threshold-clear
```

A dated freeze starts and ends by the clock. While it is active the
environment behaves as under a delivery hold: the reconciler plans and
reports `held`, `apply` refuses, a pull-only runtime receives no work,
in-flight applies finish, and rollback-only plans run. An emergency start
does not pass a freeze. Several freezes may be scheduled; an operator hold
and a freeze are independent. `env hold show`, `env inspect`, and `status`
name the active freeze and when it ends, and list upcoming ones. `--from`
defaults to now; `--until` is required and must be later. A plan blocked by
a freeze names it. During a rolling deploy a freeze holds only once every
server reads the freeze record.

A failure threshold is opt-in. When more than `--count` held failed targets
have `failed_target_at` inside `--window`, the reconciler sets the
environment hold with actor `automatic` and a reason that names those
instances. Crossing again does not write a second hold. The automatic hold
lifts when the in-window count drops to the threshold or below. An operator
hold is never replaced or cleared by the threshold. `--window` is
milliseconds, or a count with `ms`, `s`, `m`, or `h`. Unset (or
`threshold-clear`) leaves per-instance failed-target holds as they are.

A channel hold blocks every environment subscribed to that channel:

```bash
tenkaictl channel hold hello-local stable set --reason "pause stable"
tenkaictl channel hold hello-local stable show
tenkaictl channel hold hello-local stable clear
```

Setting and clearing a hold require the management credential, like promote.
The authenticated principal is recorded as the actor. Every set and clear
appends an immutable audit event; `show` prints the active hold and that
history. Promote, subscribe, and deploy do not touch a hold. Remote
`tenkaictl --target remote` uses the same HTTP routes; environment set,
clear, and failed-target retry require `--generation`.

### Channel upgrade pace

A channel may spread upgrades to a newly promoted release over a duration.
Only upgrades wait. Rollbacks, recall removals, installs, removals, restarts,
and config changes start as soon as their other gates allow. Counted time is
time inside both the environment and product maintenance windows; closed
windows do not consume the pace. Any replica recomputes the same admission
from durable state.

```bash
tenkaictl channel configure hello-local stable --upgrade-pace 3h
tenkaictl channel configure hello-local stable --upgrade-pace off
tenkaictl channel admit hello-local stable stage api --reason "canary host"
```

Enabling or disabling takes effect at once. Changing the duration applies to
the next promotion. An instance waiting on the pace reports it from
`tenkaictl explain`; `channel admit` records the reason and lets that
instance start before its slot. A bare number is seconds.

`GET /v1/products/{product}/channels/{channel}/pace` reports each subscribed
instance on the current head as `started`, `admitted` (may start now),
`waiting`, or `paused` while its maintenance window is closed, admitted or not
(with `next_opens_at_ms` when known).
A waiting or paused instance carries `eligible_at_ms`: its remaining counted
time projected through the environment and product windows, omitted when they
cannot be projected. An early admission shows its actor, reason, and time. A
channel without a pace answers `404`. `GET /v1/channels` shows each channel's
configured `upgrade_pace_ms`, omitted when pacing is off.

A failed target stays held until an explicit retry. Remote and embedded
operators plan that retry with `tenkaictl env retry <env> <product> --reason …`.

### Advisory waivers and grace

A waiver covers one advisory at `release`, `component`, `product`, or
`global` scope until a required expiry. The narrowest match wins. Grace
(`exposure.grace_ms` on the environment, else the subscribed channel) admits
during the window counted from first-seen; it does not auto-recall. See
[advisory feed](offline-bundles.md#advisory-feed).

`GET /v1/exposures/waivers` lists stored waivers with scope, category,
reason, actor, and expiry, whether or not they match a finding today.
Expired waivers stay stored until cleared and are listed only with
`?include_expired=true`. A product-bound credential sees global and
component waivers plus those on its own products.

Environment inspect and the channel list show `exposure_grace_ms` when
declared. Fleet exposure rows carry `grace_ends_at` and `in_grace`, and
advisory-feed matches carry `grace` with one entry per environment that runs
or subscribes to the release and has a grace window.

`exposure.max_inventory_age_ms` on the environment, else the subscribed
channel, requires a recent signed inventory before install. Absent means
off. A waiver for advisory id `scan` covers a missing or stale inventory.

### Channel removal

Removing a channel's head stops that channel delivering the product, without
recalling the release or touching other channels:

```bash
tenkaictl channel remove hello-local stable --expected-head hello-local@1.2.0
```

- Subscribed environments that already run the product keep it. Unsubscribe
  an environment to remove its instance.
- Subscribed environments without it get no install until a new promote.
- Channel holds stay, and promoting onto the emptied channel works as usual.
- An active wave stops at its next step, which re-checks the channel head.
- `--expected-head` refuses the removal when another release heads the
  channel. A channel without a head succeeds, so a retry is safe.

Removal requires the publish credential, like promote, and appends an audit
event and a `channel_head_removed` change event. A retry appends the event
again, so a crash before the first event is recovered by retrying.

## Maintenance windows

Recurring windows are configured per environment with an IANA timezone, ISO
weekdays, a local start time, and an elapsed duration. Each window has a name
(`weekday` below). Schedule changes use a governed action so maintenance
permissions can be separated from deployment permissions.

```bash
tenkaictl env maintenance set prod weekday \
  --timezone Europe/Berlin \
  --weekdays mon,tue,wed,thu,fri \
  --start 22:00 \
  --duration-minutes 120
tenkaictl env maintenance list prod
```

Plans can be computed outside a window, but `apply` records them as blocked and
exits nonzero while the window is closed. While the plan waits, Tenkai pre-pulls
digest-pinned images for software steps (Docker: `docker pull`; Kubernetes: a
short-lived Job labeled `tenkai.pre-pull=true`). Pre-pull does not change
serving workloads. Success or failure is recorded on the plan (`pre-pull
succeeded` or `pre-pull failed for <image>: <cause>`); apply still runs when
the window opens. Set environment property `pre_pull.timeout_ms` to bound the
whole pull (default 300000 milliseconds); apply waits up to that bound while
the window is closed. Leftover pull Jobs and pods are deleted across
restarts. When a window opens, rerun `tenkaictl apply <plan-id>`; blocked
plans do not resume automatically. Invalid rules and ambiguous or skipped DST
starts fail closed. Once execution starts inside a window, it may finish after
that window closes.

A plan computed while the window is closed is checked against the
certificates the server serves and trusts (listener, client CA, runner CA,
outbound CA) and against trust-root signers that record `not_after`. If one
lapses before the window opens, the plan records it as `credential_runway`
and the plan message names the credential, its expiry and the window's
opening, so it can be renewed first. The check is advisory and runs only on
a server with those sources configured.
`GET /v1/trust/runway` repeats it for every plan still waiting, as of now
([trust posture](run-tenkai-server.md#trust-posture)).

Per-product windows use `tenkaictl product maintenance`; see
[ADR 0016](decisions/0016-same-version-remediation.md).

### Emergency start

An emergency start requires a non-empty reason and records the authenticated
principal through a governed action. Denied actions and actions requiring
out-of-band approval remain blocked.

```bash
tenkaictl apply <plan-id> --emergency-reason "restore critical service"
```

### Repair invalid maintenance configuration

If configuration audit evidence is incomplete or invalid, normal applies fail
closed. After inspecting the incident, quiesce deployment automation, reset the
configuration with `tenkaictl env maintenance repair <env>`, and recreate the
intended windows before allowing applies again. Repair installs an empty
schedule, which permits unrestricted execution until the intended windows are
restored.

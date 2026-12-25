# The manifest (`tenkai.toml`)

A manifest describes one immutable release of one product: what to install,
how to check its health, and which gates it must pass. Publish it with
`tenkaictl publish <manifest>`.

```toml
[product]
name = "hello-local"
version = "0.1.0"

[deploy]
workdir = "."                    # relative to the manifest
install = "docker compose up -d" # any command; activates this release
uninstall = "docker compose down"
health = "curl -sf localhost:8080/healthz"  # exit 0 = healthy; failure rolls back
inputs = ["compose.yaml"]          # immutable files/directories used by these commands

[gate]
eval_suite = "my-suite"          # needs stored signed evaluation evidence that passed
bake_window_seconds = 60         # optional SLO bake window; first breach halts
on_fail = "halt"                 # or "rollback" to the previously signed pin

[[gate.slo]]                     # optional; omit to keep today's apply behavior
name = "error_rate"
query = "sum(rate(http_requests_total{status=~\"5..\"}[5m])) / sum(rate(http_requests_total[5m]))"
op = "lte"
threshold = 0.01

[delivery]
has_migration = false            # schema or data migration; needs a human unless the policy opts in
changes_identity_config = false  # identity-provider realm/client change; same
```

This example shows every common field. The minimal working manifest used by the
quickstart is [`examples/hello-local/tenkai.toml`](../examples/hello-local/tenkai.toml).
Deploy commands run with a cleared environment; see
[environment variables](environment-variables.md#set-by-tenkai-for-deploy-commands)
for what they receive.

## Executor

`[deploy] executor` names the software executor for this release
([ADR 0041](decisions/0041-per-release-executor-and-privileged-host-releases.md)):

```toml
[deploy]
executor = "kubernetes-inprocess"
```

| Value | Executor |
| --- | --- |
| `shell` | `deploy.install` behind `tenkai-executor-guard`, as the server's user |
| `host` | `deploy.install` through the root-side host applier ([privileged host releases](host-releases.md)) |
| `helm` | Helm chart at the workdir |
| `kubernetes` (aliases `k8s`, `native`) | `{workdir}/manifests/**` through `kubectl` |
| `kubernetes-inprocess` | `{workdir}/manifests/**` with server-side apply |
| `docker` | `{workdir}/docker/host.json` |
| `apple-container` | `{workdir}/docker/host.json` through the Apple `container` CLI |
| `provision` | Terraform or OpenTofu saved plans ([ADR 0052](decisions/0052-provisioning-executor.md)); needs `[provision] cli` and `cli_version` |

These are the [`TENKAI_SOFTWARE_EXECUTOR`](software-executor.md) names, matched
the same way (ASCII case-insensitively); `fake` is a test selector and is not
accepted here. Publication refuses any other value and names it, and refuses
the field on non-software products. When the field is absent, the process
default applies as before.

The manifest digest is a hash of the manifest text as published, so the value
is covered by the release signature as written: `k8s` and `kubernetes` select
the same executor but are different release content, and changing the value
needs a new `product.version`. A manifest without the field keeps its digest.
Servers older than this field refuse a manifest that declares it, so declare it
only once every server and runtime that reads the catalog understands it.

Apply, rollback, restart, and reconcile observation run each release with the
executor it declares; see
[per-release selection](software-executor.md#per-release-selection). A release
that declares `kubernetes` or `kubernetes-inprocess` may omit `deploy.install`;
every other software release still needs it.

## Instances

`[deploy] instances` says whether this release may run more than once in one
environment ([ADR 0044](decisions/0044-product-instances-and-dependency-bindings.md) §2):

```toml
[deploy]
instances = "many"   # default "one"
```

Omitted is `"one"`: planning a second instance of the product is refused and
names both instances. `"many"` is for software releases whose executor isolates
instances (shell, Helm, Docker, Kubernetes). The product name must be a DNS
label of at most 40 characters, because the default instance uses that name.
Host releases and non-software kinds stay `"one"` because their records are
per product. Publication refuses
any other value and names it. Older binaries refuse a manifest that declares
the field (`[deploy]` denies unknown keys), so omit it until every server that
reads the catalog understands it.

Tenkai does not rewrite object names. A `"many"` release must use
[`TENKAI_INSTANCE`](environment-variables.md#set-by-tenkai-for-deploy-commands)
in its commands, or `${TENKAI_INSTANCE}` in native Kubernetes YAML, so two
instances do not collide. The default instance is named after the product and
keeps today's derived names.

## Workload identity

`[deploy.identity]` asks for a workload certificate
([ADR 0046](decisions/0046-workload-identity-and-peer-policy.md) §1, §4):

```toml
[deploy.identity]
certificate = "server"   # "server", "client" or "both"
reload = "restart"       # "runtime" or "restart"
dns_names = ["api-${TENKAI_INSTANCE}.prod.svc"]
```

- The certificate's identity is `tenkai://<environment>/<instance>`. A
  server certificate also names `dns_names`; a client certificate names
  none.
- `${TENKAI_INSTANCE}` expands to the instance. A `"many"` release must use
  it in every DNS name, so two instances never share one; a literal name is
  refused at publication.
- `reload` says how the workload picks up a renewed certificate: `runtime`
  watches its files, and the runtime renews it in place before it expires;
  `restart` reads them only at start, so on `helm` the runtime renews it
  with a rolling restart of its workloads. A release that reads the
  certificate through a subPath mount or environment variables does not see
  file updates and declares `restart`.
- Only software releases on `helm` or `host` take it.

Planning grants the names to the step, so approving the plan approves them.
The environment's runtime issues a fresh key and certificate from the
[identity issuer](manage-environments.md#identity-issuer) and refuses names
the plan step grants but the signed manifest does not. The private key is
generated on the runtime and never reaches the server, so an environment
without a separate runtime cannot apply the release. Older binaries refuse
a manifest that declares the table.

## OS image

`[os_image]` names the operating system image a host release asks the
on-host updater to boot
([ADR 0051](decisions/0051-host-os-image-updates.md) §2):

```toml
[deploy]
executor = "host"
install = "./stage.sh"       # write the image and arm a one-shot boot; no reboot
confirm = "./confirm.sh"     # make the booted image permanent

[os_image]
digest = "sha256:..."        # the image the updater must boot
boot_deadline_seconds = 900  # how long the host may take to come back
```

- Only releases with `deploy.executor = "host"` take it; publication refuses
  it on any other executor, including the default `shell`.
- `digest` is `sha256:` followed by 64 lowercase hexadecimal characters.
- `boot_deadline_seconds` is between 1 and 86400.
- `deploy.confirm` is required with `[os_image]` and refused without it.

The section is part of the signed manifest, so the signature covers the
image and the deadline. The host applier runs such a release only as the
image steps (stage, reboot, verify and confirm) and refuses an ordinary
install or uninstall of it, so an image release is never recorded applied
before the host booted it; see
[OS image updates](host-releases.md#os-image-updates). Older binaries refuse
a manifest that declares the table.

## Config schema

Optional `[config]` is signed with the release. It names the overlay keys an
environment may set and the secret names the release reads. Values of secrets
are never stored here. `[config.rotate_after]` is optional per declared
secret (`90d`, `12h`, `30m`, `45s`): `secret list` and `status` show age from
the last `secret set` and a `warning` check when overdue. Tenkai never
changes a value on a timer.

```toml
[config]
secrets = ["db-password"]

[config.rotate_after]
db-password = "90d"  # d, h, m, or s; visibility only, never a timer

[config.overlay.replicas]
type = "integer"     # string, integer, boolean, or enum
required = true
default = "1"

[config.overlay.region]
type = "enum"
values = ["eu", "us"]

[config.presets.large]   # optional named sets of overlay values
replicas = "5"
region = "us"
```

Each preset value is checked against `[config.overlay]` at publish: an
undeclared key, a secret name, or a value of the wrong type is refused. An
environment selects a preset and overrides keys on top; see
[presets](manage-environments.md#presets).

`tenkaictl env overlay set` checks each key against the subscribed channel
head. Planning checks the candidate release. A release that omits `[config]`
keeps today's free overlay keys. Servers older than this field refuse a
manifest that declares it (`tenkai.toml` denies unknown tables), so omit it
until every server that reads the catalog understands it; the same holds
for `[config.presets]`. See
[manage environments](manage-environments.md).

## Delivery signals

Optional `[delivery]` flags are part of the signed manifest. Both default to
`false`. Changing them for an already-published version is rejected; bump
`product.version`. Unattended auto approval requires a human when either flag
is true, unless the environment's policy
[approves migrations](plan-approval.md#approve-migrations).

## Immutability

Releases are immutable: re-publishing the same version with different manifest
content or different declared deploy inputs is rejected — bump
`product.version`. Runtime state must live outside declared `inputs`.

## Render before signing

`product.version`, each `[[artifacts]]` digest, and each artifact's SBOM digest
change with every release. Render those pins from a checked-in manifest, then
sign the bytes it wrote:

```bash
tenkaictl release render deploy/tenkai.toml \
  --version 1.4.0 \
  --artifact edge/app=sha256:<image digest> \
  --sbom edge/app=sha256:<sbom digest> \
  --out out/tenkai.toml
```

The input must already be a valid manifest. `--version` sets `product.version`.
`--artifact <repository>=<digest>` sets the digest of the `[[artifacts]]`
entry with that repository. `--sbom` sets that entry's SBOM digest and keeps
its declared media type. The result passes the same structure and
artifact-reference checks `publish` runs, or the command fails naming the
field and writes nothing. Without `--out` the command validates only, so
`tenkaictl release render deploy/tenkai.toml` is the pre-signing check.
Comments and key order of the input are kept. The command reads no catalog,
registry, or server.

See the sample workflow in [examples/ci-publish](../examples/ci-publish/).

To render, sign, publish and promote in one step, use
[`tenkaictl ship`](deploy-from-github.md#ship-every-build-to-a-test-environment).
Deploy commands read the rendered version from
[`TENKAI_VERSION`](environment-variables.md#set-by-tenkai-for-deploy-commands).

## Signing

Release publication fails closed unless `--signature` and `--trust-roots` are
provided. Local development can opt into `--allow-unsigned-development`.
Inspect stored trust evidence or reverify signed content against current trust
roots with:

```bash
tenkaictl release inspect hello-local@0.1.0
tenkaictl release verify hello-local@0.1.0 \
  --trust-roots /etc/tenkai/release-trust.toml
```

The detached envelope and trust-root formats are documented in
[release signing](release-signing.md). Executing a plan separately requires a
signed approval bound to the exact plan and environment; see
[plan approval](plan-approval.md).

## Software compatibility

Software releases can declare a versioned `[compatibility]` profile with immutable
component pins, required and provided contracts, runtime capabilities, facts, and
schema bounds. Version 1 keeps string minima and same-major matching, including
below 1.0. Version 2 accepts `{ minimum, optional = true }` per requirement and
matches 0.y contracts on major and minor. Version 2 publication refuses a
requirement cycle inside one release. Servers older than profile v2 refuse a manifest that declares
`version = 2`. The profile is signed with the manifest. Planning, apply, restart,
and rollback check fresh environment-scoped evidence before mutation;
`--skip-gates` does not bypass these checks. See
[software compatibility preflight](software-compatibility.md) for the contract,
observation format, and CLI/API commands.

## Topology

A release can declare its replicas. A replica is an environment, and a
topology names the environments that each run one replica and the placement
fact they must not share:

```toml
[topology]
name = "ledger-ha"
environments = ["ledger-a", "ledger-b", "ledger-c"]
anti_affinity = "host"   # or "zone"
```

The facts are the environments' `host` and `zone` facts, set by the operator
(`tenkaictl env facts set ledger-a host=node-1`) or reported by an environment
runtime that knows its node. They are not probed: a container's host name is not
the machine it runs on, so a replica without the fact is refused, not guessed. Planning the release for a replica is refused while two
replicas share the fact (`replicas ledger-a and ledger-c both have host=h1`),
while a replica has not reported it, or for an environment that is not one of
the replicas. Apply checks again before it changes anything, for the release
being deployed and the one a failure would restore, and runtime delivery checks
before it hands out new work, so a stored plan cannot outlive a placement
change. A topology needs at least two distinct replicas. Releases without
a `[topology]` plan as before.

`min_available` (optional, at least 1 and fewer than the replicas) keeps a
minimum of replicas serving during a rolling wave. Before the wave runs a plan
that changes a replica that is serving (its `deployment_health.<product>` reads
`healthy`), at least that many of the other replicas must be healthy too, and a
replica with a plan left running (a run in progress, or one a crash interrupted
before it recorded an outcome) does not count. When recovery ends an interrupted
plan, it records the replica as `unhealthy` until a later run succeeds; it still
does not count, but it may be serving, so changing it needs the minimum too.
With too few healthy replicas, the wave refuses before executing, naming the
replicas that are not, and a later `advance` retries once they recover. The
check and the run hold the topology's lease, so two waves cannot take two of its
replicas down at once; the second is told to retry. Rollback runs under the same
guard, applying the topology of each release the plan deploys or would restore
on failure as well as the wave's, and every such release's minimum. A replica
whose plan changes nothing is not held. The topology lease, like the wave lease,
lasts two hours and is refreshed with the environment apply fence while a plan
runs, so an execution longer than that stays exclusive; a lost lease stops the
run before its next mutation (#834). Upgrading a replica that is not serving
takes nothing down, so a first install and the repair of a failed replica
proceed. This can slow upgrades by design.

## Failover drill

`tenkaictl topology drill <release> <replica> --signing-key <seed> --out <file>`
takes one serving replica out of service on explicit request, checks that
`min_available` still holds and the remaining replicas stay healthy, restores
the replica, and writes signed evidence of the loss, the measured recovery,
and the restore. Out of service is Tenkai's serving signal
(`deployment_health.<product>`), the same one a rolling wave reads; remaining
replicas staying healthy is the traffic observation. A drill that would leave
fewer than `min_available` replicas healthy is refused before anything is
taken down. The outage and the previous health are written together, so a
crash mid-drill leaves a restartable record, including the apply-lease
token; the next drill releases that leftover lease, restores the replica
only while it is still out of service, then starts. The
drill holds the same topology lease as a rolling wave, so it cannot run
while a wave is already changing a replica of that topology. It holds the
replica's apply lease while it changes `deployment_health`, so a concurrent
apply cannot overwrite the outage.
It records the latest evidence on the drilled environment. It does not run
unless requested.

### Failover drill evidence

The `--out` file and the drilled environment's `topology_drill_evidence`
property hold the same `tenkai.topology-drill.v2` evidence:

```json
{
  "schema": "tenkai.topology-drill.v2",
  "key_id": "sha256:<64 lowercase hex>",
  "statement": "<base64 of the statement bytes>",
  "signature": "<base64 Ed25519 signature>"
}
```

`statement` is standard padded base64 of the JSON statement bytes that were
signed: `release`, `topology`, `product`, `min_available`, `replicas`,
`passed`, `loss` (`replica`, `at_ms`), `recovery` (`remaining_available`,
`confirmed_at_ms`, `duration_ms`, `traffic_continued`), and `restore`
(`replica`, `at_ms`, `available`). `signature` is the Ed25519 signature
over the ASCII bytes `TENKAI-TOPOLOGY-DRILL-V2`, one NUL byte, and the
statement bytes. `key_id` is `sha256:` and the lowercase hex SHA-256 of the
signer's public key. To verify, check the signature over the decoded bytes,
then parse them; fields a verifier does not know stay covered by the
signature. Evidence recorded by earlier releases keeps the deprecated
`tenkai.topology-drill.v1` form, whose signature covers Tenkai's
re-encoding of an inline statement; this release still verifies it and a
later release removes it.

## Gates

If a release declares `gate.eval_suite`, `apply` blocks unless stored signed
evaluation evidence for that suite is bound to the release artifact, is
fresh, and records `outcome=passed` (fail closed). Record the evidence through
the existing ingest (`tenkaictl eval-evidence` or
`POST /v1/model-evaluation/evidence`). Missing, stale, or invalid evidence
fails closed on every host.
`--skip-gates` is the current v0 break-glass action, and the bypass is recorded
on the Tenkai plan and audit record like any other apply. Under the standalone
architecture, a bypass must carry separately authorized, auditable override
evidence; inability to authorize the override fails closed. Migrated plans
preserve their original bypass evidence and version rather than gaining
implicit authorization.

Ungated solo deploys never open a network connection. The evidence format is in
[evaluation gate evidence](evaluation-gate-evidence.md).

Optional `[[gate.slo]]` queries are evaluated after activation succeeds and
before the step is recorded as succeeded, against a Prometheus-compatible
instant source.
A failing sample inside `bake_window_seconds` halts the rollout, or restores
the plan's previously signed pin when `on_fail = "rollback"`. See
[health and SLO gate evidence](health-gate-evidence.md).

## Product kinds

Products are `software` by default (`product.kind`). Other kinds reuse the same publish, promote,
plan, apply, and rollback path:

| Kind | Page |
| --- | --- |
| `routing_config` | [below](#routing-configuration-products) |
| `model_runtime` | [model runtime](model-runtime.md) |
| `policy_bundle`, `eval_suite`, `agent_definition`, `prompt_package` | [staged products](staged-products.md) |
| `workshop_module` | [workshop modules](workshop-modules.md) |
| `worker_pool` | [worker pools](worker-pool.md) |

The portable subset other tools can emit is the
[delivery manifest profile](delivery-manifest-profile.md).

### Routing-configuration products

Tenkai delivers a versioned model-routing document on its own.
The manifest declares `product.kind = "routing_config"`, a JSON configuration,
and the providers admitted by that release:

```toml
[product]
name = "model-routing"
version = "1.0.0"
kind = "routing_config"

[routing]
config = "routing.json"
allowed_providers = ["local"]
```

The JSON contract is versioned and rejects unknown fields, invalid references,
duplicate routes, unsupported providers, and invalid weights before mutation.
The local executor publishes atomically, observes the resulting digest, and
uses the normal pinned-release plan path for rollback. See
[`examples/routing-local`](../examples/routing-local) and
[ADR 0002](decisions/0002-tenkai-owned-routing-configuration.md).

Evaluation and provenance arrive as signed evidence pushed to Tenkai; no
external service owns release, plan, apply, rollback, or recovery state.

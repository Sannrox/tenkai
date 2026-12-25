# Run reconciliation, `tenkai-server`, and environment runtimes

Tenkai converges environments in one of three ways: an embedded `tenkaictl`
controller, the networked `tenkai-server`, or a server plus pull-only
`tenkai-runtime` processes for environments the server cannot reach. All three
use the same reconciliation contract. Every variable used here is listed in
[environment variables](environment-variables.md).

## Continuous reconciliation in embedded mode

Run the controller to converge every registered environment whenever a
subscribed channel changes:

```bash
tenkaictl reconcile
```

Each environment is planned and executed independently. Generation-fenced
leases prevent overlapping execution, failures use bounded per-environment
backoff, and an orphaned running plan is terminated after its lease expires so
a later tick can converge from durable state. For local operation and tests,
`tenkaictl reconcile --once` performs one deterministic tick and exits nonzero
when any environment fails.

## Run `tenkai-server`

Remote publication and non-local deployment verify signatures against the current
host file `TENKAI_RELEASE_TRUST_ROOTS`. Caller-supplied roots cannot add trusted
signers. Removing a signer from the host file prevents subsequent deployment of
its releases. Configure OIDC grant rules with `products = ["api"]` to confine
publication and promotion to those products; omitted product bindings retain
catalog-wide authority. Fleet management grants retain full catalog authority.

`tenkai-server` hosts the same reconciliation contract as embedded CLI mode,
binds its listener before opening the operational store, serves unauthenticated
liveness (`/healthz`) immediately and readiness (`/readyz`) after the store is
open, and shuts down gracefully on SIGINT or SIGTERM. Shutdown stops
accepting requests, cancels an in-flight deploy command under its fence, lets
the current tick record that outcome, and exits 0, so supervisors that send
SIGTERM (systemd, Docker, Kubernetes) need no `KillSignal` override;
`tenkaictl reconcile` without `--once` stops the same way. A large legacy graph import cannot
delay bind; `/readyz` stays 503 until import finishes, and a restart keeps
already-copied rows. Management mutations require a bearer
token and append request and outcome records to the Tenkai operational
database. Environment runtimes use separate tokens, each scoped server-side to
exactly one environment. Continuous reconcile ticks emit structured diagnostics
documented in [server diagnostics](server-diagnostics.md).

On Linux the server also listens on `/run/tenkai/tenkai.sock` when that
directory exists. Operators in `tenkai-operator` run `tenkaictl status --env
<env>` without the management token, and open the console with
`ssh -L 8080:/run/tenkai/tenkai.sock <host>`. See
[host identity](configure-server-authentication.md#host-identity-linux).

Plaintext HTTP is accepted only on loopback. For remote access, either put a
TLS reverse proxy in front of it or serve TLS natively (see
[native TLS](#native-tls)); never pass tokens or keys on a command line. By default
the server opens the same in-process state backend as `tenkaictl` and requires
no provider service. `--provider-mode remote` is retired: the server refuses
to start and names the embedded SQLite store and PostgreSQL
([ADR 0064](decisions/0064-tenkai-stands-alone.md)). The server reconciles every
`--reconcile-interval` seconds (default 10) and works on at most
`--max-concurrency` environments at once (default 8). A tick evaluates only
environments a store write touched, those whose last pass was not Current,
and those whose recheck is due (about every five to ten minutes); the first
tick after a start or a writer-lease takeover evaluates all of them
([ADR 0063](decisions/0063-change-driven-reconcile-ticks.md)). A tick
requested with `reconcile --once` against the server is one such tick, run
now.

```sh
export TENKAI_MANAGEMENT_TOKEN='replace-from-secret-store'
export TENKAI_RUNTIME_TOKENS='{"replace-from-secret-store":"prod"}'
# Host-owned release signing roots; remote publish never trusts caller-supplied roots.
export TENKAI_RELEASE_TRUST_ROOTS=/etc/tenkai/release-trust.toml
# Once per database, and again after an upgrade; remote publish is refused until then.
tenkaictl --database .tenkai-state/tenkai.db init
cargo run --bin tenkai-server -- --database .tenkai-state/tenkai.db

# In another shell, request an immediate server-side tick.
TENKAI_MANAGEMENT_TOKEN="$TENKAI_MANAGEMENT_TOKEN" \
  tenkaictl --target remote --server-url http://127.0.0.1:8080 \
  reconcile --once
```

### Native TLS

`tenkai-server` serves TLS itself when `--tls-cert` (`TENKAI_TLS_CERT`) names a
PEM certificate chain (#671). The private key is the secret setting
`TENKAI_TLS_KEY` (inline, `TENKAI_TLS_KEY_FILE`, or `$TENKAI_SECRET_DIR/TENKAI_TLS_KEY`),
never an argument.

- **Binding.** A non-loopback `--listen` needs TLS; a plaintext non-loopback
  bind is refused. `--enable-metrics` stays loopback-only because `/metrics`
  is unauthenticated.
- **Versions.** TLS 1.3 only by default; `--tls-min-version 1.2` also accepts
  TLS 1.2.
- **Handshakes.** At most 256 handshakes run at once, each for at most ten
  seconds. Further connections wait in the accept backlog. A failed accept is
  logged as `tenkai.tls_accept outcome=failed` and retried after a backoff
  that grows to one second.
- **Client certificates.** With `--tls-client-ca` (`TENKAI_TLS_CLIENT_CA`), a
  client certificate is verified against that CA when presented and is
  optional otherwise; an untrusted one fails the handshake.
  `--tls-require-runtime-client-cert` additionally refuses `/v1/runtime/*` on
  connections without one (`403`), except enrollment and certificate
  renewal, which are how a runner gets a certificate. Management routes accept either, and
  `/healthz` never requires one. Without a runner CA, bearer tokens are
  still required as before; with one, a runner certificate is the runner's
  identity ([runner certificates](#runner-certificates)).
- **Renewal.** The certificate, key and client CA are read again every five
  seconds and on `SIGHUP`. Changed material applies to new connections; open
  connections keep theirs, and runner leases, which live in the store, are not
  affected. A renewal that does not load is logged as
  `tenkai.tls_reload outcome=failed` and the certificate in use stays.
- **Proxy mode** stays supported: bind loopback without `--tls-cert`.

### Install a server host

Install `tenkai-server` and `tenkai-executor-guard` side by side, as shown in
[release binaries](release-binaries.md#install-a-server-host), or point
`TENKAI_EXECUTOR_GUARD` at the guard. The server resolves the guard at startup:
when it is missing, it logs `tenkai-server warning: shell executor
unavailable`, omits `shell_executor:v1` from `/readyz` capabilities, and the
first shell-executor apply fails with the same instruction. Pass
`--require-executor` to refuse to start instead.

`TENKAI_SOFTWARE_EXECUTOR` is the default for releases that omit
`[deploy] executor`. Unset (or `shell`) keeps the shell path. An unknown
name, or a known name whose adapter is not installed, is refused at start
with that name; `/readyz` lists `software_executor:<kind>` for the default
that actually runs.

A reference systemd unit keeps secrets in an `EnvironmentFile` (never argv),
listens on loopback behind a TLS proxy, and relies on the default SIGTERM stop:

```ini
# /etc/systemd/system/tenkai-server.service
[Unit]
Description=Tenkai control plane
After=network-online.target
Wants=network-online.target

[Service]
User=tenkai
Group=tenkai
# Holds the management and runtime tokens; owner-only mode 0600.
# `install.sh --role server` writes /etc/tenkai/management.token for
# `sudo tenkaictl`. Copy that value into TENKAI_MANAGEMENT_TOKEN here;
# systemd injects it. Do not point TENKAI_MANAGEMENT_TOKEN_FILE at the
# root-only token: this unit runs as `tenkai` and cannot read it.
# Set TENKAI_RELEASE_TRUST_ROOTS here too, to a file `tenkai` can read;
# remote `publish` and `ship` are refused without it.
EnvironmentFile=/etc/tenkai/server.env
StateDirectory=tenkai
ExecStart=/usr/local/bin/tenkai-server \
  --listen 127.0.0.1:8080 \
  --database /var/lib/tenkai/tenkai.db \
  --require-executor
# SIGTERM is the default stop signal and shuts down gracefully.
TimeoutStopSec=60
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
MemoryMax=2G
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Initialise the database once, as the service user, and again after an upgrade:

```bash
sudo -u tenkai tenkaictl --database /var/lib/tenkai/tenkai.db init
```

The server starts and reports ready without it, but refuses `publish` and
`ship`, naming `tenkaictl init`, before anything is published.

A stop cancels an in-flight deploy command under its fence, so
`TimeoutStopSec` only has to cover the current tick recording that outcome; the
next start converges from durable state.

### Run host releases

A release that declares `executor = "host"` installs software on the host
itself as root, for example a single-node cluster
([bare host to cluster](bare-host.md)), while the server stays
the unprivileged `tenkai` user
([ADR 0041](decisions/0041-per-release-executor-and-privileged-host-releases.md)).
Hosts that run no host releases skip this section.

1. Install the root-side applier, its systemd template unit, the polkit rule,
   and its root-owned trust and approval policy next to the server, as
   [privileged host releases](host-releases.md#install) describes; the
   install script's `--with-host-applier` places the binary, unit, and rule. The
   applier's `spool_dir` is the server's spool directory, here
   `/var/lib/tenkai/host-spool`, owned by `tenkai` with mode `0750`.
2. Point the server at it in `/etc/tenkai/server.env`:

   ```bash
   TENKAI_HOST_SPOOL_DIR=/var/lib/tenkai/host-spool
   # The applier's state directory; this is the default.
   TENKAI_HOST_STATE_DIR=/var/lib/tenkai-host
   ```

3. Restart the server. `/readyz` lists `host_executor:v1` once the spool
   directory is usable and `systemctl` is installed; otherwise the server
   logs `tenkai-server warning: host executor unavailable` and every host
   step fails closed, naming the setting.

The applier's record for a product, not the server's view, decides what a
host release has applied: a plan installs the channel's release unless the
record holds exactly that release, and plans its health step alone when the
release is applied but its last health step failed or never ran. A host
release never replaces a product the server records as deployed with another
executor. Each host step starts from the release the
record holds, at the record's generation, and when the release declares
`deploy.health` a `health` step follows. Host steps come first in a plan:
nothing in a plan runs after a failed host step, and releases that run in a
cluster a host release installs fail closed until it exists. Both are part of the plan, so its
digest and approvals cover them; a plan made before another host step changed
the record is refused by the applier. Host releases do not evaluate SLO
gates (`[[gate.slo]]`); a plan that would need one is refused before anything
runs.

To remove a host release, take its product out of the environment's desired
state; the next plan uninstalls it with a host `uninstall` step at the
record's generation, approved like any other change:

```bash
tenkaictl --target remote env unsubscribe <environment> <product> \
  --version <version> --generation <generation>
```

A successful uninstall records the product as no longer deployed, with the
removed release as its rollback target. Releases of the other executors are
removed the same way; see [remove a product](#remove-a-product).

Host steps are always attended. The server never approves a plan with a host
step itself, whatever the environment's approval policy says, and the
applier counts only approvals from the root-owned host approval policy.
Approve with keys the `tenkai` user cannot read, then apply as usual; the
server hands the plan's approval envelopes to the applier.

Each step runs `tenkai-host-apply@<instance>.service`, where the instance is
derived from the plan digest, the step, and its action. The server keeps the
environment lease fresh while the unit runs and stops the unit when it loses
the lease or receives SIGTERM, like a shell deploy command. The unit outlives
a server that dies, so whoever next claims the environment lease to apply a
plan first stops any host unit still running for that environment, and
refuses to go on while one runs. A server paused between its last lease
refresh and the unit's start can still start that one step after its lease
expired, as with the other executors; the applier's per-product lock and
generation keep it from overlapping another step of the same product, and
the server stops it at its next refresh. It accepts only a result that names
the instance it started. A step the applier refused ran
nothing and leaves the deployment as it was. A failed host step stays failed:
nothing is cleaned up or restored, and the server marks the deployment
unknown. The next approved plan moves on from the applier's record: it
installs the channel's release again, or, after you promote the previous
release, returns to it with the rollback or downgrade approvals the host
policy requires. Reconcile neither observes nor restarts host releases. If the
server died after the applier finished a step but before recording it, the
next plan names the release the applier applied and asks you to record it
with `tenkaictl --target remote env reconcile <environment> <product>
--deployed <version> --generation <generation>`, without stopping the server
(see [recover unknown deployment state](upgrade-and-rollback.md#recover-unknown-deployment-state)).

To authenticate with enterprise JWT assertions or with an identity provider
(OIDC) instead of shared bearer tokens, see
[configure server authentication](configure-server-authentication.md).

### Remove a product

Unsubscribing takes an instance out of the environment's desired state; the
next approved plan removes it with a `remove` step through the executor its
deployed release resolves to (ADR 0049). Name the recorded version: the
deployed one, or the failed target's when that is all that is recorded.

```bash
tenkaictl --target remote env unsubscribe <environment> <product> \
  --version <version> --generation <generation>
```

Unsubscribing is refused, naming what is recorded, when `--version` names
another version or is missing while a release is recorded. It is refused,
naming them, while another subscribed instance is bound to it or needs it as
the sole provider of a required contract; unsubscribe those first, and the
next plan removes dependents before their providers. A `shell` release
without `deploy.uninstall` cannot be removed, so unsubscribing it is refused.

A removal deletes what the release declares, through its executor, and
nothing else:

| Executor | Removed | Kept |
|----------|---------|------|
| `helm` | the chart's resources, including PersistentVolumeClaims it declares | resources annotated `helm.sh/resource-policy: keep`; claims from StatefulSet claim templates under the default `Retain` policy |
| `kubernetes`, `kubernetes-inprocess` | every resource in the release's manifests, including declared claims | claims from StatefulSet claim templates, per that StatefulSet's retention policy |
| `docker` | containers and networks | volumes |
| `shell` | whatever `deploy.uninstall` deletes | everything else |
| `host` | what the `uninstall` command deletes | everything else |

Tenkai-owned sealed Secrets of the instance are deleted with it. Helm
removals need Helm 3.13 or later: a removal retried after a crash runs
`helm uninstall --ignore-not-found`.

### Open the web console

Release binaries of `tenkai-server` embed the
[web console](https://github.com/Sannrox/tenkai-console) and serve it at `/ui/`
on the API's origin; `GET /` redirects there. Open
`http://127.0.0.1:8080/ui/`, or the matching URL behind your TLS proxy. The
console works at `/ui/` and under a proxy sub-path (`/<prefix>/ui/`) because
the redirect and every console URL are relative. For nested console routes,
such as the OIDC callback `/ui/auth/callback`, the server adds a relative
`<base href>` (for example `../`) to `index.html` so those relative URLs still
resolve to `/ui/`; it changes nothing else in the bundle. It signs in with OIDC
when `TENKAI_OIDC_CONFIG` has a `[client]` section (walkthrough:
[sign in with Keycloak](console-sign-in-with-keycloak.md)), and otherwise asks
for a bearer token, which it keeps in memory for the tab.

Console responses carry a strict Content-Security-Policy (`default-src
'self'`, no inline or evaluated script, no framing). When OIDC is configured,
`connect-src` also allows the issuer's origin, because the browser calls the
identity provider's discovery and token endpoints directly. Providers whose
token endpoint is on another origin need it in `[client] connect_origins`
([OIDC access tokens](configure-server-authentication.md#oidc-access-tokens-468)).

The bundle is a pinned console release built in with
Cargo feature `ui` ([ADR 0031](decisions/0031-web-console.md)):

```sh
cargo build --release --locked -p tenkai-server --features ui
```

The build downloads the release named in `ui/console.pin` and fails unless its
SHA-256 matches. Offline builders set `TENKAI_UI_BUNDLE` to a downloaded copy of
that zip; the checksum is still enforced. Builds without `ui` serve no console
and need no network. For console development, `--ui-dir <path>` serves a local
console build (a directory with `index.html`) instead of the embedded one.

### Exports over HTTP

With `TENKAI_EXPORT_DIR` and `TENKAI_EXPORT_SIGNING_KEY` (an Ed25519 seed
file) set, an operator without shell access on the host can create and
download the files the CLI otherwise writes there (#682):

| `kind` | Scope | Artifact |
| --- | --- | --- |
| `support-bundle` | hub | signed [support bundle](support-bundle.md), without log events |
| `audit-export` | hub | the next signed [audit export](audit-export.md) of the chain kept under `TENKAI_EXPORT_DIR/audit-chain`, or with `from_sequence` and `to_sequence` a [ranged export](audit-export.md#ranged-export) of entries already in it |
| `recovery-bundle` | `environment`, `plan_id` | ADR 0027 recovery diagnostic |
| `offline-receipt` | `environment`, `upgrade` | the accepted `tenkai.offline-receipt.v1` of an isolated environment |

- `POST /v1/exports` with `{"kind": ..., "reason": ..., ...}` produces one
  export and answers it with `201`. `GET /v1/exports` lists exports newest
  first, `GET /v1/exports/{id}` shows one, and
  `GET /v1/exports/{id}/download?reason=...` returns the artifact as an
  attachment under the name the CLI gives it.
- **Unchanged formats.** A downloaded file is byte for byte what the server
  stored. Support bundles and audit exports verify with
  `tenkaictl support-bundle verify` and `tenkaictl audit verify` like locally
  produced ones, and a receipt imports with `tenkaictl upgrade import-receipt`.
- **Who and why.** Every creation and download needs a reason. Each is kept
  with its principal and time beside the export and shown on inspect, and
  each writes an `export.<kind>.*` audit record naming the export. A
  download is recorded before any byte is sent.
- **Scope.** Management capability only; read-only credentials can neither
  create nor list exports. An environment-scoped credential creates and sees
  only its own environment's recovery bundles and offline receipts.
- **Durability.** An export is assembled in a staging directory and renamed
  into place, so a crash never leaves a partial export. Without
  `TENKAI_EXPORT_RETENTION_DAYS` exports are never deleted by the server.
  With it, each export reports `expires_at_ms`; past it the export cannot
  be downloaded, is listed with `expired: true`, and its artifact is removed
  the next time exports are listed (#818). The record and its events stay,
  and the audit chain and backups are never removed. If the audit chain advanced but an entry's export was
  not stored, audit-export requests store such entries, oldest first, before
  the chain advances again, so the downloaded chain has no gap. A lock on the
  export directory serializes this across overlapping server processes.
- **Key rotation.** After rotating `TENKAI_EXPORT_SIGNING_KEY`, point
  `TENKAI_EXPORT_TRUST_ROOTS` at trust roots naming the earlier key so the
  audit chain continues.
- **Receipts.** The hub keeps an accepted receipt from this version on.
  Importing a receipt accepted by an older version again stores it.
- **Tenant mode** refuses the setting at startup, and a tenant-mode host
  answers every export route with `503`: tenant records live in PostgreSQL.

### Remote CLI

Remote v1 CLI support covers `reconcile --once`, `fleet status`, `fleet watch`,
`env list`, `env inspect`, `env dependencies`, `env subscribe`, `env add`, the `set`, `clear` and
`remove` commands of `env facts`, `env constraints`, `env maintenance`,
`env webhooks` and `env approval-policy`, `status`, `publish`, `promote`,
`release recall`, `plan`, `approval submit`, `apply`, `rollback`, and the
`migrate` family. Unsupported commands fail with an explicit instruction to use
`--target embedded` instead of silently changing execution mode. The HTTP
contract is [remote management lifecycle](management-lifecycle.md).

### Operating profiles

Community embedded and server modes are tenant-free. Enterprise compositions
may plug an auth extension that verifies short-lived, audience-bound assertions
and derives optional tenant context through the versioned
[authenticated request context](auth-request-context.md) contract; Tenkai
remains authoritative for catalog, planning, reconciliation, and recovery.
Tenant mode must pass the deterministic
[tenant isolation conformance](tenant-isolation-conformance.md) harness
before release. Hosts negotiate storage and extension
[runtime capabilities](runtime-capabilities.md) at startup so tenant mode,
multi-replica, HA, and enterprise authentication cannot be requested from a
tenant-free SQLite profile. The public
[enterprise integration boundary](enterprise-integration-boundary.md)
records ownership between the browser-facing enterprise plane and Tenkai’s
delivery authority without coupling community mode to private components.
[Federated identity](federated-identity.md) maps stable opaque identifiers
with issuer and audience binding; governance providers stay authoritative only
for their own evidence.

## Run an environment runtime

Environments with runtime tokens are executed by a pull-only `tenkai-runtime`
in that environment, never by the embedded server executor, preventing split
ownership. The runtime polls
`GET /v1/runtime/environments/{environment}/work` with its bearer token. A
returned plan carries a durable, expiring fencing generation; the runtime
renews that claim, reports inventory, and reports one receipt per step.
Completion is idempotent, updates verified deployed observations, and makes the
plan terminal. The endpoints are specified in
[runtime protocol v1](runtime-protocol-v1.md).

Run one pull-only runtime per assigned environment. The bearer token is read
only from runtime configuration and is not passed to the executor:

```sh
export TENKAI_SERVER_URL=https://tenkai.example.internal
export TENKAI_RUNTIME_ENVIRONMENT=prod
export TENKAI_RUNTIME_TOKEN='replace-from-secret-store'
export TENKAI_RUNTIME_EXECUTOR=/opt/tenkai/bin/environment-executor
tenkai-runtime
```

### Built-in executors on the runtime

With `TENKAI_RUNTIME_EXECUTOR=builtin` the runtime applies releases itself
with the same executors the server uses, instead of an operator program
(ADR 0048). It resolves each release's executor as the server does: the
declared `deploy.executor`, else `TENKAI_SOFTWARE_EXECUTOR`, else `shell`.
Everything it needs comes from the runtime host, never from the server:

```sh
export TENKAI_RUNTIME_EXECUTOR=builtin
export TENKAI_RUNTIME_RELEASE_TRUST_ROOTS=/etc/tenkai-runtime/release-trust.toml
export TENKAI_RUNTIME_WORK_DIR=/var/lib/tenkai-runtime/releases
# Only for helm, kubernetes and kubernetes-inprocess releases:
export TENKAI_RUNTIME_CLUSTER_CONFIG=/etc/tenkai-runtime/kubeconfig
tenkai-runtime
```

- **Release trust.** The runtime verifies every release's signature against
  its own trust roots (release trust-root TOML, owner-only, like the approval
  policy), including key revocation. A release no trusted signer released
  fails its step before anything is written.
- **Work directory.** Verified deploy inputs are rebuilt under
  `<work dir>/<environment>/<product>/<artifact digest>` and checked against
  the signed digest. A retry reuses a matching directory.
- **Cluster access.** Kubernetes releases run only against
  `TENKAI_RUNTIME_CLUSTER_CONFIG`; without it they fail naming it. Every
  `helm` call receives it as `--kubeconfig`. The environment's
  `cluster_config_path` is ignored on the runtime.
- **Shell releases** run under `tenkai-executor-guard`, installed next to
  `tenkai-runtime`, fenced by the runtime's claim.
- **Sealed secrets.** After the local approval policy passes, the runtime
  checks each sealed value against the plan step's digest and opens it with
  its file sealing key (enroll with `--credential-file`). `helm` and host
  releases take them. For `helm`, the executor writes an immutable Secret
  `<instance>-<secret>-<digest8>`, labelled Tenkai owned, into the release's
  namespace through the same cluster configuration, and passes its name as
  `tenkai.secrets.<secret>.name`. A Secret of that name Tenkai does not own
  fails the step, as do an instance or secret name that is not a DNS label
  (lowercase letters, digits and `-`, at most 63). After a successful apply,
  Tenkai's older Secrets of that instance are deleted except the previous
  one of each secret name. Whenever the runtime removes a Helm release (a
  failed install's cleanup, a rollback's outgoing release), it deletes every
  Tenkai-owned Secret of that instance, found by its labels. Other executors,
  operator programs and the server's own apply refuse sealed steps. A
  runtime whose runner key is in a PKCS#11 token opens values with its
  sealing key in the same token (`<key label>-sealing`): only the ECDH runs
  in the token, and the private key never leaves it. A token key that
  cannot derive refuses sealed steps with a named reason.
- **Workload certificates** ([ADR 0046](decisions/0046-workload-identity-and-peer-policy.md) §4).
  For a step that grants one, the runtime recomputes the grant from the
  signed manifest and the issuer the server sent, refuses any difference,
  opens the issuer key and issues a fresh key and certificate. For `helm`,
  the executor replaces the data of one Secret `<instance>-tenkai-identity`
  (`cert.pem`, `key.pem`, `ca.pem`, `grant.json`) in place and passes
  `tenkai.identity.secret` and `tenkai.identity.generation`; the chart
  puts the generation on the pod template, so a rotated issuer rolls the
  workload. A step also grants its restore release's certificate, so a
  failed upgrade puts the previous release back with its own names.
  Removing a release deletes the Secret with the instance's other Secrets.
  The runtime keeps the issuer it verified (still sealed) beside its
  sealing key and, about once a minute, renews each `reload = "runtime"`
  certificate past two thirds of its lifetime in place, re-issuing the grant
  the Secret's certificate proves. A `reload = "restart"` certificate is
  renewed the same way, marked `tenkai.dev/restart-for` on its Secret, and
  then the release's Deployments, StatefulSets and DaemonSets (found by
  Helm's `meta.helm.sh/release-name` annotation) get its digest as the pod
  template annotation `tenkai.dev/identity-certificate`, which rolls them.
  A paused Deployment, a StatefulSet or DaemonSet that updates on delete,
  or a StatefulSet with a rollout partition, is not restarted: the renewal
  reports it and keeps the restart pending until it can roll.
  The runtime's cluster credentials need list and patch on those kinds in
  the environment's namespace. A Secret whose `grant.json` the
  certificate does not prove is logged and left alone.
  Host
  releases get the files under `TENKAI_IDENTITY_DIR`. Other executors and
  the server's own apply refuse these steps.
- **Host releases:** set `TENKAI_HOST_SPOOL_DIR` (and `TENKAI_HOST_STATE_DIR`
  when it is not the default) on the runtime, and install the host applier
  on the runtime's host as for a server ([run host releases](#run-host-releases)).
  Each poll the runtime reports the applier's applied-state records for its
  environment; the server plans host steps from them, and refuses to plan
  them before the first report unless it runs an applier itself. The
  runtime hands each host step to its own applier, which verifies the
  request against its own trust and approval policy. A failed host step is
  never restored automatically, as on the server. Host steps that write
  sealed values need the spool on tmpfs and swap off or encrypted
  ([host releases](host-releases.md#the-command)); the applier writes each
  value to a root-owned 0600 file under `TENKAI_SECRETS_DIR`. Unsubscribing
  a host release plans an approved `uninstall` step, which the runtime runs
  through its applier like any other host step.
- **Not yet:** observed-runtime reports for what the runtime applied.

Upgrade the servers before switching a runtime to built-in mode: an older
server has no release endpoint, and each step fails naming the upgrade.

### Enrolling a runtime

Instead of a long-lived token in `TENKAI_RUNTIME_TOKENS`, a runtime can enroll
once with a short-lived, single-use token and keep its own credential (#630):

```sh
# Operator, with a management credential:
tenkaictl --target remote runtime enroll prod --ttl-seconds 900

# On the host, once:
export TENKAI_RUNTIME_CREDENTIAL_FILE=/var/lib/tenkai-runtime/credential
export TENKAI_RUNTIME_ENROLLMENT_TOKEN='tke_...'
tenkai-runtime
```

- **Exchange.** On first start the runtime posts the token to
  `POST /v1/runtime/environments/{environment}/enroll` and writes the
  credential it gets to `TENKAI_RUNTIME_CREDENTIAL_FILE`, owner-only. It
  never replaces that file, and later starts use it without the token.
- **Single use.** A token works once, before it expires (15 minutes by
  default, 24 hours at most), and only for the environment it was issued
  for. Of two concurrent redemptions, one wins. Unknown, spent, expired and
  foreign tokens are all refused alike, and a refused token is not spent. If
  the runtime stops before writing the file, issue a new token.
- **Storage.** Tenkai stores only SHA-256 digests of tokens and credentials.
  A credential's digest is its id: the runtime prints it at enrollment, and
  `tenkaictl --target remote runtime revoke sha256:... --reason '...'`
  revokes it. The runtime is refused from its next request on. A completion it already
  stored is applied by the server when a runtime of that environment next
  polls after the claim lapsed, so revoking a runtime mid-plan and enrolling
  its replacement does not strand the environment.
- **Hand-off.** Issuing the first enrollment marks the environment
  runtime-managed for good, revoked credentials or not. From then on only its
  runtime runs its plans. Every server execution checks the mark while
  holding the environment's lease, and a runtime claims no work while the
  server holds that lease. So a plan the server began before the enrollment
  finishes there, and the two never run one environment together. A lease
  left by a crashed server is taken over once it expires, as server
  execution takes one over. A plan the server had started is not run again
  from its first step: once its lease is gone, it is failed, as server
  recovery fails it, and a rollback plan recovers the environment. Issuing and redeeming tokens needs a trusted clock. Issue
  enrollments once every server replica runs this version.
- **Sealing key (ADR 0045).** The agent generates an HPKE sealing key pair
  beside the runner key (`sealing-key.pem`, owner-only), or in the same
  PKCS#11 token as `{label}-sealing` when the runner key is hardware-backed.
  It sends the public key at enrollment and at certificate renewal. The
  server records it against that runner. The agent prints
  `sealing key fingerprint sha256:<hex> (sealed_secrets)` at enrollment so
  an operator can compare it out of band. A replica that predates the field
  ignores it after the agent retries without it. Retired or revoked runners
  are omitted from
  `GET /v1/environments/{environment}/recipient-keys`.
  `tenkaictl --target remote secret recipients <env>` lists them;
  `tenkaictl --target remote secret trust <env> sha256:<hex>` pins one.
  On first use a TTY shows fingerprints and asks; a non-TTY client refuses
  an unpinned key by fingerprint. `secret set` seals only to pinned keys,
  and the server refuses a wrap for a key it does not offer
  ([sealed secrets](manage-environments.md#sealed-secrets)).
- **Local approval policy (ADR 0045 §4).** Before a runtime opens a sealed
  value it recomputes the plan digest and evaluates the plan's approval
  envelopes against a policy installed on that host
  (`TENKAI_RUNTIME_APPROVAL_POLICY`, the same TOML shape as
  `host-approval-policy.toml`). Gate skips, requester identity and
  criticality are server state, so the policy is evaluated at its strictest
  quorum, as the host applier does. Offline revocation
  (`TENKAI_KEY_REVOCATIONS` with `TENKAI_KEY_REVOCATION_TRUST_ROOTS`) and
  signer windows apply. Without the policy a sealed step is refused with a
  named reason. Other steps are unchanged. Keep the policy file and its
  parent directory owned by the runtime user and not group- or
  other-writable, so the server cannot replace the file.

### Trust posture

`GET /v1/trust` (read capability, fleet-wide credentials only) shows what
this host trusts and how long its certificates last (#676):

- **Signing.** Each configured trust-root file (`release`,
  `plan_approval`, `package_migration_approval`, `bundle_import`,
  `key_revocation`) with its
  signers' key ids and identities, each marked `revoked` when the installed
  key revocation list revokes it, and that list's sequence and signer.
  The list also carries `issued_at`, when its authority signed it, and
  `installed_at`, when the installed file was last written by an install
  or bundle import (#811). A root whose signers omit `not_before` and
  `not_after` says `signer_validity: "not_recorded"`: those signers are
  trusted until removed or revoked. A root that records a window says
  `recorded` and lists each signer's `not_before` / `not_after` (Unix
  milliseconds, #812).
- **TLS.** Every certificate in the listener chain (`TENKAI_TLS_CERT`), the
  TLS client CA, the runner CA and the outbound CA bundle
  (`TENKAI_CA_BUNDLE`), with subject, `not_after`, days left and a status:
  `ok`, `warning` (fewer than `TENKAI_TRUST_WARNING_DAYS`, default 30),
  `critical` (fewer than `TENKAI_TRUST_CRITICAL_DAYS`, default 7) or
  `expired`. An unreadable file is `critical`. Each readable certificate
  carries `sha256_fingerprint`, as `openssl x509 -fingerprint -sha256`
  prints it (#809).
- **Runner client certificates.** `runtime_client_cert_required` is `true`
  when `TENKAI_TLS_REQUIRE_RUNTIME_CLIENT_CERT` is in force (#809).

Each entry says its `source`: `loaded` is the material the server uses
now (the listener chain, client CA and runner CA), so a renewal that
failed to load keeps its warning; `file` is a file as it is on disk.
Release, bundle-import and revocation-authority trust roots are read from
disk on each use, so their `file` entry is what is in force. The
package-migration approval roots are loaded once at start: they appear
twice, as `file` and as `loaded`, and a changed file takes effect after a
restart (#811). Outbound clients read the CA bundle at start, so restart
after replacing it. Signer
`revoked` flags follow the revocations this process enforces, and the
installed list is shown only once it verifies against its authorities.
The worst certificate status also appears on `/readyz` as `trust`, from a
snapshot refreshed every minute, without failing readiness. Only public
certificates and trust roots are read, never key files, and files are
named without their directories.
**Runway (#811, #812).** `GET /v1/trust/runway` (same audience) lists each
environment's latest plan that has yet to apply (`computed` or `blocked`),
the next maintenance window it waits for (`window_opens_at_ms`, absent when
it may apply now), and `blocked_by`: the first TLS certificate or trust-root
signer that lapses at or before that window. It is computed on each request
with the same check plan creation uses
([maintenance windows](manage-environments.md#maintenance-windows)).
A signer without a recorded `not_after` is not checked.
`artifacts` (#920) lists the stored signed artifacts this host keeps: the
installed revocation list, the newest backup in `TENKAI_BACKUP_DIR`, and the
newest audit export in `TENKAI_AUDIT_EXPORT_DIR`. Each shows its file name,
`signer_key_id`, the earliest `signer_not_after` any configured trust root
records for that key, and a `status` graded with the certificate thresholds.
None of them carries an expiry of its own. Rotated audit keys are read from
`TENKAI_AUDIT_TRUST_ROOTS`, which the posture now lists as `audit_export`. An
artifact that cannot be read grades `critical` with an `error`; one not
written yet is left out.
**Announcements (#775).** When the worst certificate status turns
`warning`, `critical` or `expired`, host webhooks that list `trust.expiring`
are notified once per turn, as for `backup.stale` and `clock.drift`.
On a multi-replica hub only the writer announces.
**Change events (#784).** With `TENKAI_TRUST_CHANGE_EVENTS=true` each such
turn also appends one `trust_threshold_crossed` change event, resource
`trust/warning`, `trust/critical` or `trust/expired`, to `/v1/events`, and
a return to `ok` after one appends `trust/ok` once. Whether a turn is new
is read from the store, not remembered: it is skipped while the latest
trust event names the same status, so a restart or a writer takeover does
not repeat it. The `trust/ok` marker lets the next turn count, including
for an unreadable certificate, and a renewed certificate that lapsed again
while no server ran is announced from its expiry. Only the writer appends, and the check and the append are one
fenced transaction. The setting is off by default: releases before #775
fail a change-event page that holds a kind they do not know, so enable it
only once every replica, and any release you may roll back to, includes
#775. On a tenant-mode hub the event lands in the hub partition, which
tenant `/v1/events` pages do not include. Plans computed while a window is closed flag a certificate
that lapses before it opens ([maintenance windows](manage-environments.md#maintenance-windows)).

### Runner certificates

With a runner CA, a runtime agent's identity is a short-lived client
certificate instead of a long-lived bearer (#674).

```sh
# Once: create the runner CA, or bring your own certificate and key.
tenkaictl runner-ca init --dir /etc/tenkai/runner-ca
export TENKAI_RUNNER_CA_CERT=/etc/tenkai/runner-ca/runner-ca.pem
export TENKAI_RUNNER_CA_KEY=/etc/tenkai/runner-ca/runner-ca-key.pem
export TENKAI_TLS_CLIENT_CA=/etc/tenkai/runner-ca/runner-ca.pem

# On the runner host, with an enrollment token as above:
export TENKAI_RUNTIME_CERTIFICATE_DIR=/var/lib/tenkai-runtime/certificate
```

- **Enrollment.** The agent generates its key in the certificate directory
  (owner-only) and sends only a CSR with the enrollment token. The server
  issues a certificate valid for 24 hours whose only identity is
  `urn:tenkai:runner:<environment>:<runner id>`, whatever names the CSR
  asked for. The runner id is the registry id of the credential the
  enrollment produced. A CSR the server cannot sign is refused before the
  token is spent.
- **Admission.** The agent presents its certificate on every request. A
  certificate issued by the runner CA, valid now, names the runner. The
  runner may act only in that environment, and only while its credential is
  enrolled and not revoked in the [registry](#runner-registry). A
  certificate from any other CA the TLS client CA trusts names no runner. A
  presented runner certificate that fails is refused, not retried as a
  bearer.
- **Keys.** The runner CA key is separate from release and approval signing
  keys. A production profile should keep it under the same controls as
  those.
- **Renewal.** The agent renews its certificate over
  `POST /v1/runtime/environments/{environment}/certificate` once a third of
  its lifetime is left, with a CSR over the same key, admitted by the
  current certificate. Once a certificate has expired (an agent offline
  for a day), the agent renews with its enrolled bearer credential, on that
  route only. Like enrollment, the route is exempt from the runtime
  client-certificate requirement. An agent with a certificate directory
  never uses its bearer for work, so a runner keeps one lease identity
  across renewals.
- **Rotation (#769).** `TENKAI_RUNNER_CA_CERT` may list several CAs: the
  first issues, with its key in `TENKAI_RUNNER_CA_KEY`, and every listed CA
  is admitted. Enrollment and renewal return the whole list as the runner's
  trust bundle, which runners present with their certificate. Use the same
  file as `TENKAI_TLS_CLIENT_CA`. Rotate in three steps, so that no server
  ever refuses a certificate another one issued:
  1. **Accept.** Old CA first, new CA second, old key, on every server.
     Nothing changes for runners yet.
  2. **Issue.** New CA first, old CA second, new key, on every server.
     Runners move to the new CA as they renew.
  3. **Retire.** Every runner renews within two thirds of a certificate's
     lifetime (16 hours). One lifetime (24 hours) after the last server
     finished step 2, remove the old CA. Its certificates are refused from
     then on.

  The server rereads the TLS client CA on its own; restart it to reload the
  runner CA.
- **Isolated sites (#770).** A dark site runs its own server, and that
  server is its runners' registry and CA. Runners enroll there, and
  revocation there takes effect from the runner's next request, with no
  list to carry. Rotation follows the steps above with the site's own CA
  files. A connected source never names a site's runners, so offline
  bundles carry no runner revocations or runner trust bundle. A runner cut
  off from its server past its certificate's expiry claims no new work.
  When contact returns, it renews with its enrolled bearer on the renewal
  route and reports under the same lease identity. A plan whose lease lapsed
  meanwhile has its stored completion applied by the server's lapsed
  completion recovery.

### Attested runners

An environment may require each enrollment and certificate renewal to carry
host evidence its runner signed with its own key (#675). Off by default.

```sh
tenkaictl env runner-attestation set prod --max-age-ms 600000   # embedded
tenkaictl --target remote env runner-attestation set prod --max-age-ms 600000 \
  --generation <n> --reason "bind runners to their hosts"
tenkaictl env runner-attestation set prod --max-age-ms 600000 --require-hardware-key
tenkaictl env facts set prod architecture arm64                  # what to compare
# On the runner host, optionally, the checks to run and sign:
export TENKAI_RUNTIME_PREFLIGHT_CONFIG=/etc/tenkai/runner-preflight.toml
# Hardware-backed runner key (TPM 2.0 PKCS#11 on Linux):
export TENKAI_RUNTIME_KEY_STORE=hardware
export TENKAI_RUNTIME_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/libtpm2_pkcs11.so.1
export TENKAI_RUNTIME_PKCS11_TOKEN=tenkai-runner
export TENKAI_RUNTIME_PKCS11_PIN_FILE=/etc/tenkai/runner-pkcs11-pin
```

- **Evidence.** The agent runs the host preflight checks of
  `TENKAI_RUNTIME_PREFLIGHT_CONFIG` (none without it) on its own host, adds
  its probed host facts, and signs a `tenkai.runner-attestation.v2`
  statement with its runner key (ECDSA P-256, `ecdsa-p256-sha256`): the key
  of its CSR, over the exact bytes it sends
  ([wire format](runtime-protocol-v1.md#runner-attestation-statement)). The runner key never becomes a plan approval or `preflight`
  trust root; operator-signed `preflight_evidence` is unchanged.
- **Checks.** The server verifies the signature against the CSR key and
  refuses evidence that is missing, older than `max_age_ms`, failed, signed
  by another key, for another environment, or whose facts contradict the
  environment's operator-declared facts. On renewal the CSR key must be the
  presented certificate's key, and on the expired-certificate bearer path
  the runner's last bound key: no key rotation under the policy. Each
  refusal names its reason (`attestation_missing`, `evidence_stale`,
  `evidence_failed`, `signature_invalid`, `key_changed`, `no_bound_key`,
  `fact_mismatch (architecture)`, `hardware_key_required`, ...); an enrollment
  refusal spends no token. With `--require-hardware-key`, a file runner key
  is refused as `hardware_key_required` at enrollment and at renewal. The
  certificate records whether the key is hardware-backed.
- **Declared facts.** Each fact records who set it. Only facts set with
  `env facts set` or the facts route are declarations; facts a runtime
  reports, or set before this release, are not, so declare the facts to
  compare after upgrading. While the policy is on, a runtime inventory
  report that contradicts a declared fact is refused whole (`409`,
  `inventory_contradicts_declared_fact`) and overwrites nothing.
- **Certificates only.** While the policy is on, the environment's work
  routes (work, heartbeat, self-release, completion, inventory) admit only
  a runner certificate. A bearer alone, enrolled or static, is refused
  with `attestation_requires_client_certificate`; it still renews an
  expired certificate on the renewal route, under the same evidence
  checks. So a copied bearer cannot outlive one certificate. Runner
  certificates reach the server only with native TLS: the policy needs a
  runner CA (`TENKAI_RUNNER_CA_CERT`) and `TENKAI_TLS_CLIENT_CA`, and the
  server refuses to enable it otherwise. Behind a TLS-terminating proxy it
  cannot be enabled. `tenkaictl env runner-attestation set` against
  embedded state does not check this; use the remote route.
- **Binding.** The certificate carries the evidence digest and the runner
  key fingerprint in a private, non-critical extension (OID under 2.25).
  The runner registry shows the latest bound evidence and the latest
  refusal per runner, and each refusal other than `attestation_missing`
  raises one `runner.attestation_refused` operational event per runner,
  reason and binding ([operational events](deploy-webhooks.md#operational-events)).
- **Compatibility.** The server advertises the policy only by answering
  `428` to a request without evidence, naming the statement schemas it
  verifies, and the agent sends evidence only then, in a schema the server
  named. Servers of this release verify v2 and the deprecated v1 of earlier
  agents; agents of this release send v1 to a server that names no schemas.
  So servers and agents upgrade in either order under the policy. With the
  policy off nothing changes, and agents of earlier releases keep working.
  Enable the policy only once the environment's agents run 0.6.0 or later
  and have a certificate directory: an older agent cannot
  attest, so it fails renewal (registry: `attestation_missing`) and, once its
  certificate expires, stops claiming work. An agent without a certificate
  directory, or a static `TENKAI_RUNTIME_TOKENS` runtime, stops claiming
  work at once.
- **Hardware keys (#785).** `TENKAI_RUNTIME_KEY_STORE=hardware` generates the
  runner key in a PKCS#11 token so it cannot be exported: TPM 2.0 on Linux
  (`tpm2-pkcs11`), or a software PKCS#11 token in CI. The certificate
  directory then holds a locator (`key.store`), never the private key.
  `--require-hardware-key` refuses a file key with `hardware_key_required`.
  Hosts without a hardware store keep working when that flag is off
  (`TENKAI_RUNTIME_KEY_STORE=file`, the default). The hardware-backed bit is
  the agent's signed report, like host facts.
- **Limit.** A file key copied with its certificate directory has the same
  fingerprint. The policy catches fact drift and bounds a copied credential
  to one certificate lifetime (24 hours) unless the copy also passes
  attested renewal. A hardware-backed key cannot be copied that way:
  renewal then proves the same physical host.

### Runner registry

`tenkaictl --target remote runner list` (`runner` is an alias of `runtime`)
shows every runner: each enrolled credential, active or revoked, and each
token in `TENKAI_RUNTIME_TOKENS` as a read-only `static` runner (#673).
`runner inspect sha256:...` shows one. The HTTP surface is `GET /v1/runners`,
`GET /v1/runners/{id}` and `POST /v1/runners/{id}/revoke` with
`{"reason": "..."}`; all need the management capability, and an
environment-scoped credential sees only its environment's runners.

- **Ids, never secrets.** A runner's id is the `sha256:` digest of its
  credential or token. No listing returns a credential, token or enrollment
  token.
- **Instances.** For each instance that presented the runner's credential:
  its instance id, the agent version it sends in `x-tenkai-runtime-version`,
  its last work pull, heartbeat and inventory report, and whether it holds a
  runtime plan lease now, and its `skew` against the server's version:
  `current`, `behind` (one minor release behind, supported during a rolling
  upgrade), `unsupported` (further behind, or another major) or `ahead`.
  Before 1.0 the minor number is the compatibility line. `/readyz` and
  fleet status report the server's own `version`. Activity is written at
  most every 30 seconds per
  instance and kind, so it can trail by that much, and a failed write never
  fails the runtime's request.
- **Auth (#809).** `client_certificate` once the runner CA has issued the
  runner a certificate, at enrollment with a CSR or at a renewal; `bearer`
  for a static token or an enrolled credential never issued one. It is
  read from what the server issued, not from what a request presented: an
  agent with a certificate never uses its bearer for work, though the
  bearer stays valid for renewal unless certificates are required. A
  runner certified before this release, or by a replica one release
  behind, reads `bearer` until its next renewal, within a day.
- **Sealing fingerprint.** `sealing_fingerprint` is `sha256:<hex>` of the
  runner's recorded HPKE public key when it advertised one. Inspect shows
  it; `GET /v1/environments/{environment}/recipient-keys` lists unrevoked
  keys for clients that pin them.
- **Revocation.** A reason is required, and it and the revoking principal
  are shown on inspect. The earlier bodyless
  `POST /v1/runtime-credentials/{id}/revoke` keeps working for released
  clients and records that no reason was given. A static runner cannot be revoked: remove its token
  from `TENKAI_RUNTIME_TOKENS`.
- **Rolling upgrades.** The registry's tables are additive. Older servers
  ignore them and the version header.
- **Scope.** Enrollment is for single-tenant hosts; tenant mode refuses it.
- **Compatibility.** Token-configured runtimes keep working. Enrollment and
  credentials are additive tables in SQLite and PostgreSQL, which an older
  server ignores.

The runtime stays pull-only: it opens every connection, and Tenkai has no
path to the host.

### Upgrading the runtime agent

The runtime agent is a component like any other (#685). It ships as signed
releases of the product `tenkai-runtime`, whose deploy inputs are exactly
`tenkai-runtime` and `tenkai-runtime-guard`. Publishing, compatibility
profiles, plans, approvals, rollback and receipts work as for every product,
and the agent runs its own step:

```sh
tenkai-runtime install --home /var/lib/tenkai-runtime   # once, on the host
export TENKAI_RUNTIME_HOME=/var/lib/tenkai-runtime      # then run current/tenkai-runtime
```

- **Fetch.** The agent pulls the two binaries from the server over its
  runtime credential (`POST /v1/runtime/environments/{environment}/self-release`),
  which serves them only to the runtime holding the plan's current claim.
  The agent needs no access to the server's files, and the server opens no
  connection to the host. A binary whose transfer is interrupted is fetched
  again from the start, up to three times before the step fails.
- **Before any switch.** The downloaded binaries, with their modes, must hash
  to the artifact digest of the signed release the plan names, and so must
  the staged copy; changed content is refused.
  The new version must answer `tenkai-runtime protocol`, within ten seconds,
  with the runtime
  protocol this agent speaks to the server (same major, this minor); one that
  does not is refused. Neither refusal stages or switches anything.
- **Switch.** The agent copies the release's binaries to
  `versions/<artifact digest>/` and checks the new version starts. It records the
  switch in `pending.json`, repoints `current` (keeping `previous`), and
  exits, so its supervisor starts the new version. The new version reports
  the step's receipt. Every write is a rename, so a crash leaves the old or
  the new layout.
- **Rollback.** `tenkaictl rollback` plans the previous release, which the
  agent switches back to the same way.
- **A version that does not start.** Before every start the supervisor runs
  `tenkai-runtime prestart` from a version known to run (`previous`, else
  `current`). While a switch is unreported it counts the new version's
  starts in the home, and after three it reverts: it restores the previous
  version and marks the new one failed on this host, so it is not switched
  to again. The previous version then reports the step as failed. The count
  does not depend on how fast the new version fails or on supervisor start
  limits. `tenkai-runtime revert` reverts at once, by hand.
  [`examples/runtime-agent-systemd`](../examples/runtime-agent-systemd/tenkai-runtime.service)
  holds the unit.
- **Rules.** The agent's own release must be its plan's last step; a plan
  that runs other products as well finishes them first. Without
  `TENKAI_RUNTIME_HOME` the step fails, and nothing changes on the host.
  The agent confirms its claim just before switching, so a runtime that has
  taken over the plan meanwhile is never raced. A
  runtime-run component now records the version it replaced, as server
  execution does, so `tenkaictl rollback` works for every component a
  runtime runs.

The configured executor receives only non-secret arguments:
`--action`, `--product`, `--target-version`, `--release-digest`,
`--artifact-digest`, `--workdir`, and `--idempotency-key`. It must durably
deduplicate the idempotency key before mutating its target. The runtime renews
its generation-fenced claim while the executor runs, terminates the executor
when renewal fails, and reports one fixed-shape receipt per step without
capturing command output. `tenkai-runtime --once` performs one deterministic
pull for supervisors and tests.

### Run the runtime under launchd

On macOS, run the runtime as a LaunchDaemon from its home, so Tenkai
upgrades and rolls it back as on Linux.
[`examples/runtime-agent-launchd`](../examples/runtime-agent-launchd/com.github.sannrox.tenkai-runtime.plist)
holds the daemon. Like the systemd unit, it runs `prestart` from a version
known to run before every start, then `current/tenkai-runtime`, and starts it
again whenever it exits, including after a switch. As root, with
`tenkai-runtime-darwin-aarch64` and `tenkai-runtime-guard-darwin-aarch64`
from a [verified Release](release-binaries.md#verify-and-install-by-hand)
renamed to `tenkai-runtime` and `tenkai-runtime-guard` in one directory:

```sh
sudo ./tenkai-runtime install --home /var/db/tenkai-runtime
sudo mkdir -p /etc/tenkai-runtime
sudo install -m 0600 -o root -g wheel /dev/null /etc/tenkai-runtime/env
# One shell assignment per line for TENKAI_SERVER_URL,
# TENKAI_RUNTIME_ENVIRONMENT, TENKAI_RUNTIME_TOKEN and TENKAI_RUNTIME_EXECUTOR.
sudo vi /etc/tenkai-runtime/env
sudo cp com.github.sannrox.tenkai-runtime.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.github.sannrox.tenkai-runtime.plist
```

It logs to `/var/log/tenkai-runtime.log`. `sudo launchctl kickstart -k
system/com.github.sannrox.tenkai-runtime` restarts it after the settings
change; `sudo launchctl bootout system/com.github.sannrox.tenkai-runtime`
stops it and keeps the home.

## Execution leases and fencing

Environment execution uses short-lived, generation-fenced Tenkai leases. An
expired lease is taken over atomically; a paused older controller cannot
refresh or release the replacement generation and revalidates ownership before
each deployment step. A local supervisor holds the process fence while mutation
commands receive `TENKAI_FENCING_GENERATION`; controller death closes its
control pipe, terminates the complete command group, and releases the fence
before replacement work starts. The lease is the only execution claim; claim
objects written by earlier releases are no longer read. During a rolling
deploy, an older replica may refuse an environment whose apply a newer replica
took over, until that replica is replaced.
On multi-host hubs only the writer-lease holder ticks; see
[multi-host reconcile ticks](reconcile-tick-fencing.md).

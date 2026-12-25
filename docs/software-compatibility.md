# Software compatibility preflight

Software releases can declare a `[compatibility]` profile in `tenkai.toml`.
Version 1 and version 2 are valid. The complete profile is part of the manifest
digest and release signature. It describes component pins, required and provided
contracts, runtime capabilities, environment facts, and data-schema bounds.
Compatibility is checked before execution independently of process health and
ordinary evaluation gates.

Existing manifests without a profile retain their previous behavior. Specialized
product kinds keep their own admission rules and cannot declare this profile.
Adding a profile requires a new release version; changing published metadata
cannot reuse its signature or immutable version identity. Servers older than
profile v2 refuse a manifest that declares `version = 2`. Publish v2 once every
server that reads the catalog understands it.

## Declare the profile

```toml
[compatibility]
version = 1
max_evidence_age_ms = 60000
capabilities = ["containers"]

[compatibility.facts]
architecture = "arm64"

[compatibility.schema]
minimum = 2
maximum = 4
migration = "stable"

[compatibility.components.web.pin]
kind = "digest"
value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[compatibility.components.web.requires]
database = "1.2.0"

[compatibility.components.database.pin]
kind = "revision"
value = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

[compatibility.components.database.provides]
database = "1.3.0"
```

Version 2 accepts the same string form, which stays a required minimum, and a
table form that can mark a requirement optional:

```toml
[compatibility]
version = 2
max_evidence_age_ms = 60000

[compatibility.components.api.pin]
kind = "digest"
value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[compatibility.components.api.requires]
database = "1.2.0"
"connector.capture" = { minimum = "0.1.0", optional = true }

[compatibility.components.api.provides]
"platform.customer-api" = "1.0.0"
```

An optional requirement with no provider is compatible. A provider that is
present is still version-checked, including when several providers make the
contract ambiguous. Quote dotted contract names so TOML treats them as a single
key.

Version 2 publication refuses a requirement cycle inside one release: a
component that requires a contract another component in the same profile
provides, including when a component requires a contract it provides itself.
The refusal names the components and the contracts on the cycle. Version 1
profiles with a satisfied self-requirement stay readable.

Component identities are unique within the environment's checked software graph.
A digest pin is a canonical lowercase SHA-256 digest. A revision is a complete
40- or 64-character hexadecimal source revision. Component pins identify the
candidate's constituent inputs, rather than a mutable image tag. The environment
owner is responsible for observing these inputs and the retained installed
components; Tenkai does not infer their compatibility from a running process.

Contract versions are stable semantic versions without prerelease or build
suffixes. A provider satisfies a requirement when its major matches and its
version is at least the declared minimum, including patch level. `1.3.0`
satisfies `1.2.0`; `2.0.0` and `1.1.0` are incompatible. Profile version 2 also
requires the minor to match below 1.0, because a 0.y minor may break the surface:
`0.1.4` satisfies `0.1.0`, and `0.2.0` is a different minor and is incompatible.
Version 1 keeps the same-major rule for 0.y contracts. One matching provider
(deployed or a recorded observation) satisfies a requirement with no binding.
Several matching providers with no binding are unmet: reconcile records a
durable hold naming the contract, the dependent instance, and the candidate
instances, and an explicit `plan` refuses with the same names. Tenkai never
picks a provider by name, order, or version. A binding
(`tenkaictl env bind <env> <dependent> <contract>=<provider>`) selects exactly
one candidate, including one deployed provider plus one observation of the
same contract. Binding to an instance that does not provide a satisfying
version is refused, naming the dependent, the contract, and the provider.
Before the dependent is deployed, it can be bound to a provider that is only
subscribed: the binding is checked against the release at the head of the
provider's channel. A deployed dependent is bound only to a deployed provider.
Two components of one instance that provide the same contract count as one
provider.

A required contract is also satisfied by the `provides` of a release whose last
deployment in the same environment succeeded. That record is durable in the
operational store and does not expire. Planning, apply, restart, and rollback
all use it. A contract offered both by a deployed release and by an observation,
or by several deployed releases, is ambiguous until a binding selects one.
A provider the same plan installs or upgrades counts too: with a new provider
and its dependents subscribed, one plan installs them all, providers first. When
a provider's step fails, the steps that depend on it are skipped, and each
release is checked again right before it is deployed, so a provider that fails
leaves its dependents undeployed (see
[after a failed step](management-lifecycle.md#after-a-failed-step)). Two
providers in one plan are ambiguous like two deployed ones. A provider whose
step cannot run before the dependent's does not count: one that is held, paced,
stopped or refused, one going back a version, the runtime agent's own release,
or, for a host release, any release that is not one. A dependent going back a
version cannot count on a provider in its plan either.
Hand-recorded evidence remains for providers Tenkai does not install. The
observation is the candidate instance `observed`.

When reconcile (including the environment tick after a channel promotion) would
deploy a release whose required contract is satisfied neither in that
environment nor by the plan it is making,
Tenkai records a durable hold on that environment and product, names the unmet
contract and minimum, and makes no change to that product. Other products still
plan. The hold is re-evaluated when the deployed set changes and on every
reconcile; once the contract is satisfied, the release continues through the
normal plan, approval, and gate path. The hold grants no execution authority.
An explicit `plan` still refuses an unmet required contract
(`missing_contract`, `incompatible_contract`, or `ambiguous_contract` with
named candidates). A dependent that is already at its target and only gained a
second provider does not block the plan for other products; the plan refuses
once it has a step for that dependent. When such a plan takes away one of the
two providers, it does not restart the dependent: the next plan does.
Optional requirements never hold. Stale or missing evidence and other compatibility failures still fail the tick. An unbound
required contract with several matching providers holds on reconcile the
same way a missing required contract does.

The schema range is inclusive. Migration state is `stable` or `pending` and must
match exactly. Tenkai checks this declaration; it does not run migrations or
reverse them during rollback. Facts use the existing admitted environment fact
keys. Capabilities are explicit identifiers observed by the environment owner.

Version 1 and version 2 admit at most 128 components and 128 contracts per
component. Evidence age is between 1 millisecond and one day. Identifiers contain
only ASCII letters, digits, dots, underscores, or hyphens and are at most 128
bytes. Observations stay evidence version 1 with string minimums; optional is a
profile declaration.

## Record observations

Name the published release and add only what Tenkai cannot know:

```sh
tenkaictl env compatibility record local --release app@1.0.0 \
  --contract database=1.3.0 --capability containers \
  --schema-version 3 --migration stable
tenkaictl env compatibility check local app@1.0.0
```

The command takes the manifest digest and the component pins, `requires`
minimums, and `provides` from the signed manifest, and uses the current time as
the observation time. Tenkai does not observe the environment: every flag is a
statement by the environment owner. `--contract` and `--capability` repeat.
`--schema-version` and `--migration` are required when the profile declares a
schema range. Run it again to refresh expired evidence. With
`--target remote` the time comes from the machine running the command, and a
server refuses an observation dated after its own clock.

A complete JSON observation is still accepted in place of `--release`, for
retained components or an earlier observation time. It is bound to the exact
target release's manifest digest and environment. Components include the candidate
constituents. Do not re-state contracts Tenkai already deployed: those come
from the provider release's signed `provides`. `contracts` describes other
observed external providers. Required contracts from installed release profiles
are checked against deployed `provides` and the observation, so a candidate
cannot silently break a declared dependent. A plan that would remove, roll
back, or upgrade a provider so an installed remaining dependent's required
contract is no longer satisfied is refused, naming the dependent and the
contract. Unbinding a required contract on an installed dependent is refused
the same way. Losing an optional provider or unbinding an optional contract
is allowed and re-renders. A required contract that had
no matching deployed provider before the plan stays on observation rules. Reused component identities across
products are refused at planning, whether the other product is deployed or part
of the same plan; instances of one `instances = "many"` product share theirs.
The refusal names the component and both products.
A binding change re-renders the dependent as a same-version remediation and is
part of plan content identity.

```json
{
  "version": 1,
  "environment": "local",
  "release_digest": "<64-character manifest SHA-256>",
  "observed_at_ms": 1790000000000,
  "components": {
    "web": {
      "pin": { "kind": "digest", "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
      "requires": { "database": "1.2.0" },
      "provides": {}
    }
  },
  "contracts": { "database": "1.3.0" },
  "capabilities": ["containers"],
  "schema_version": 3,
  "migration": "stable"
}
```

Replace the digest and timestamp with the actual release digest and observation
time. Do not repeat a deployed or component-provided contract in `contracts`,
since that would declare two providers.

```sh
tenkaictl env compatibility record local observation.json
```

The same commands work with `--target remote`. The remote routes are:

| Request | Authority | Result |
| --- | --- | --- |
| `POST /v1/environments/{environment}/compatibility/evidence` | Management, scoped to the environment | JSON `null` after immutable recording |
| `GET /v1/environments/{environment}/compatibility/{product@version}` | Read, scoped to the environment | Versioned report, or `null` for a legacy release without a profile |

Runtime credentials cannot record management evidence. Tenant mode refuses these
routes until its catalog lifecycle supports the same isolation contract.
Observations contain only pins, contract versions, capability identifiers, schema
state, and timestamps. They must contain no credentials, command output, files,
or workdir paths. Each stored observation is content-addressed and immutable;
repeating identical evidence is idempotent and does not refresh its age. Recording
an observation does not change environment configuration or deployed versions.

## Dependency document

At apply and same-version restart, a software release that declares
cross-release requirements receives a version 1 JSON document derived from
stored successful deployments and, when bound, the dependent's digest-bound
observation (ADR 0043 §6, ADR 0044 §4). For each required or optional
contract the document names the providing product, its release version, the
provided contract version, and the provider instance when it is not the
product name, or `state: absent` for an optional contract with no
provider. A binding to `observed` names product `observed`. Required contracts
are never absent. A contract this release already provides is omitted. The
bytes are identical on every replica and on retry. The document carries no
endpoints or credentials.

```json
{
  "version": 1,
  "contracts": {
    "database": {
      "state": "present",
      "product": "postgres",
      "release": "1.3.0",
      "contract": "1.3.0"
    },
    "connector.capture": { "state": "absent" }
  }
}
```

When a plan changes the providers of an already-installed dependent, the same
plan re-renders that dependent after the provider step as `restart`; a
dependent whose contract is ambiguous before the plan restarts in the next one. A
same-version restart is not a mixed-direction version change. Host releases are
never restarted (ADR 0041); they receive the file on install or upgrade. A
release with no cross-release requirements receives no document. Executors
deliver the document as described in [software executor](software-executor.md).

## Interpret refusal and refresh evidence

The newest observation for the exact environment and release is used. Conflicting
observations with the same newest timestamp fail closed. Missing, malformed,
stale, future-dated, mismatched, or ambiguous evidence cannot authorize execution.
A healthy process is still refused when its contract or pin is incompatible.

Reports contain a version, the target manifest digest, typed failure reasons
with requirement identifiers, and `satisfied_by` naming the deployed
`product@version` that satisfied each required contract. They omit observed
fact values, payloads, and private paths. CLI `check` prints the report and
exits unsuccessfully when any failure remains. `component_changed` lists in
`fields` which of `pin`, `provides`, and `requires` differ from the signed
manifest. Examples include
`missing_capability`, `component_changed`, `incompatible_contract`,
`unsupported_schema`, and `stale_evidence`.

A required contract that is not yet in the environment records a durable hold
instead of failing reconcile. `tenkaictl status` classifies that subscribed
product as `waiting` and names the unmet contract and minimum. Other products
keep `current`, `behind`, `missing`, `unhealthy`, and channel delivery holds.
`GET /v1/environments/{environment}/status` includes the hold on the status
row when present.

`tenkaictl env dependencies <env>` lists subscribed and deployed products in
contract plan order (providers before dependents). Each required or optional
contract names a unique providing product, release, and instance, `absent` for an optional
contract with no provider, or `ambiguous` when several instances
provide it. Holds are listed first and name candidate instances when the
contract is ambiguous. `--format json` is the same view as
`GET /v1/environments/{environment}/dependencies`. `--format dot` prints the
provider→dependent edges as Graphviz. Selecting a product in JSON includes
impact: whether remove, upgrade, or rollback would be refused because a
remaining installed dependent would be unsatisfied, naming that dependent and
contract. The payload contains no endpoints or credentials.

Planning checks the target profile. A plan over several releases installs and
upgrades providers before dependents, removes dependents before providers, and
keeps name order among releases with no edge. Remove and downgrade order uses
the currently deployed contracts, including requirements the target drops. A
cycle across releases is refused at planning, naming the releases and
contracts. A plan that would invert a contract edge to satisfy host, agent, or
removal order is refused, naming the contract and the two releases. Apply checks current evidence again before
any executor mutation; a prior passing report grants no execution authority.
Pull-only runtime work dispatch and heartbeat renewal also recheck current
evidence. `--skip-gates` does not bypass compatibility. Plan signatures, approvals, fencing,
and artifact verification still apply normally.

Rollback checks the previous release against current observations and schema
state before removing the outgoing release or activating the previous one.
Restart also checks compatibility before activation. Keep fresh evidence for
rollback targets when preparing an upgrade; a historical successful deployment
does not prove that an older release fits today's schema.

When an upgrade fails, the automatic restore of the previous release accepts
expired evidence, because that release was admitted when it was deployed. An
observation that contradicts its profile, such as an unsupported schema, still
refuses the restore.

The [compatibility preflight research](research/software-compatibility-preflight.md) records the
primary sources behind the dependency-graph approach and the stricter evidence
requirements specific to Tenkai.

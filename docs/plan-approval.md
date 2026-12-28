# Plan approval format

Tenkai requires authorization bound to the exact executable plan immediately
before execution. Tenkai owns this contract. A policy adapter that an
environment requires supplies evidence through the same envelope as the
built-in standalone policy.

The detached JSON envelope uses `schema: "tenkai.plan-approval.v1"`:

```json
{
  "schema": "tenkai.plan-approval.v1",
  "key_id": "sha256:<sha256-of-public-key>",
  "statement": {
    "plan_digest": "sha256:<digest>",
    "environment": "prod",
    "purpose": "execute_plan",
    "skip_gates": false,
    "issued_at": 1784800000000,
    "expires_at": 1784800300000,
    "policy_provider": "builtin",
    "policy_evidence_id": "decision-123",
    "policy_digest": "sha256:<digest>"
  },
  "signature": "<base64 Ed25519 signature>"
}
```

The canonical signed bytes are independent of JSON serialization. They begin
with `TENKAI-PLAN-APPROVAL-V1` and a NUL byte. The plan digest, environment,
and purpose follow as UTF-8 strings prefixed by unsigned 64-bit big-endian
lengths. The issue and expiry times follow as signed 64-bit big-endian
integers, then `skip_gates` as one byte (`0` or `1`). The provider name,
evidence id, and policy digest then use the same length-prefixed string
encoding. An approval for normal gated execution cannot authorize
`--skip-gates`; the bypass must be explicitly signed.

The plan digest is SHA-256 of Tenkai's versioned executable-plan encoding. It
includes the plan id, content id, environment, creation time, desired-state
inputs, ordered executable steps, and the approval brief (#1089). Lifecycle
status and other mutable audit fields are excluded. An approval bound to one
brief cannot cover a plan whose brief changed.

## Approval brief

Every plan carries a bounded brief computed at planning. Embedded human
`tenkaictl plan`, and `tenkaictl plan show <plan-id>` on either target, print
it before step detail. Environment inspect (the versioned API) returns it on
`latest_plan.approval_brief`. json-v1 `plan` stays resource ids and counts.
The brief names the proposer and actor chain, blast radius
(environment, instances, product criticality, whether a restore pin exists),
counts of rendered target-change kinds, flagged risky changes, attached
evidence (`preview` when the environment is a preview, `gates` when a
non-empty SLO spec could be resolved), and what the live policy would have
done without a human (`auto` or `require_human`) plus the agent budget
(`inside`, `over`, or `not_configured`). Overlay, digest, or parse errors
omit `gates` so planning still succeeds; apply still evaluates gates unless
`--skip-gates`. A malformed policy file is named as
`malformed plan approval policy`, and a configured path whose file is gone as
`missing plan approval policy`. If
criticality or delivery-signal lookup fails, the brief records
`require_human` with reason `approval signals unavailable`.

Risky-change codes are a fixed list, not heuristics:

- `deleted_volume` — a `volumes` field drops a live volume
- `changed_ports` — a `ports` field differs
- `widened_grant` — Role/ClusterRole `rules` differ, or an identity grant
  names a server provider or client its restore grant does not
- `destroyed_resource` — a provision saved plan deletes a resource
- `replaced_resource` — a provision saved plan deletes and recreates a resource

A plan that carries `destroyed_resource` or `replaced_resource` always
requires a human, like a downgrade or a rollback. The brief lists the
affected addresses. Provision changes are two plans: `provision_prepare`
computes and seals the saved plan; apply binds its digest into desired
state. The runtime re-renders the summary from the opened saved plan
before it applies.

Plans stored before this field omit the brief and keep their original digest.

Production signing uses the same PKCS#11 (or lab) signer as releases and
offline bundles. A production deploy profile refuses file-based signing keys;
see [release signing](release-signing.md#production-signer).
`tenkaictl dev sign-approval` remains laptop dogfood.

Trust roots use the same strict Ed25519 key representation as release signing:

```toml
version = 1

[[signers]]
key_id = "sha256:<sha256-of-the-32-byte-public-key>"
identity = "deployment-approver@example.com"
public_key = "<base64-encoded-32-byte-Ed25519-public-key>"
groups = ["release"]   # optional; used by multi-party quorum
# optional Unix milliseconds (#812)
# not_before = 1700000000000
# not_after = 1800000000000
```

Apply verifies the signature, exact plan and environment scope, purpose, issue
time, expiry, signer validity window when recorded, policy fields, and current
trust membership before claiming the execution lease. Removing a key therefore
revokes every not-yet-executed approval made by that key; adding a replacement
key does not alter existing envelopes. Unknown fields, duplicate roots,
malformed values, and missing or mismatched inputs fail closed.

## Multi-party approval

The v1 envelope is unchanged. An environment policy may require N distinct
human signers from named groups per purpose. Distinctness is by key and by
principal: two envelopes from the same key or the same identity count once.
Purpose is derived from the plan and apply flags (`execute_plan`, `rollback`,
`skip_gates`, `downgrade`). `debug_elevate` is the purpose for write access in
a debug session. When no matching `[[quorum]]` is set, one trusted
envelope still authorizes. Host steps are approved again on the root side
against a separate, root-owned policy that never counts automatic approvals
([privileged host releases](host-releases.md#approvals)).

```toml
[[signers]]
key_id = "sha256:<sha256-of-the-32-byte-public-key>"
identity = "release-approver@example.com"
public_key = "<base64-encoded-32-byte-Ed25519-public-key>"
groups = ["release"]

# On the environment approval policy, not the trust file:

[[quorum]]
purpose = "execute_plan"
n = 2
groups = ["release", "sre"]
exclude_requester = true

[[quorum]]
purpose = "execute_plan"
n = 2
min_criticality = "critical"
groups = ["release", "sre"]
```

`min_criticality` selects the most specific matching rule for the
environment's (and, at apply, the plan products') effective criticality.
A rule with `n = 2` and `min_criticality = "critical"` blocks a
single-approver plan at that level. Optional
`continue_after_failure_max_criticality` on the same policy refuses
continue-after-failure waves above that level.

`exclude_requester` means the principal that calls apply cannot be one of the
N. Automatic approval cannot satisfy `n > 1`. Apply accepts one envelope
file, a JSON array of envelopes, or a directory of envelope files. Envelopes
collected on separate media are imported together that way.

```sh
tenkaictl apply <plan-id> \
  --approval ./envelopes \
  --approval-trust-roots plan-approvers.toml
```

`POST /v1/plans/{plan_id}/approve` accepts one envelope at a time.
`GET /v1/plans/{plan_id}` returns the stored plan, including each step's
`target_changes`.
`GET /v1/plans/{plan_id}/approvals` lists collected envelopes, each with
when it was signed (`signed_at`) and when it expires, and how many are
still missing. With `TENKAI_PLAN_APPROVAL_TRUST_ROOTS` set on the server it
also lists, per group the rule names, the identities and key ids that may
approve this environment's plan by hand, each marked once its approval is
collected (#817). Signers scoped to other environments, or only to
automatic or preflight signing, are left out. The rule is unchanged: N
signers from any listed group. Apply unions those stored envelopes with the request set
and refuses until N valid, unexpired envelopes are present; the refusal lists
what is missing. See [ADR 0037](decisions/0037-multi-party-plan-approval.md).

```sh
tenkaictl apply <plan-id> \
  --approval approval.json \
  --approval-trust-roots plan-approvers.toml

tenkaictl approval inspect <plan-id>
```

Successful verification records immutable, credential-free evidence containing
the signer identity, key id, exact scope, validity interval, provider evidence
id, and policy digest. The detached signature and public key are not copied
into this operator-facing record.

The continuous reconciler leaves non-local plans in `awaiting_approval`. A
server operator can configure `TENKAI_PLAN_APPROVAL_DIR` and
`TENKAI_PLAN_APPROVAL_TRUST_ROOTS`; placing an envelope at
`$TENKAI_PLAN_APPROVAL_DIR/<plan-id>.json` lets the next tick revalidate and
execute that exact plan. Missing files, incomplete configuration, stale plans,
and invalid or expired approvals remain pending or fail closed.

## Debug sessions

`debug_sessions` on the environment approval policy says whether a human with
the `debug` capability may open a debug session on one of its instances
([ADR 0061](decisions/0061-time-boxed-audited-debug-sessions.md)):

- `forbid` (default): no session opens. A policy without the field, and an
  environment without a policy, forbid.
- `read`: read-only sessions.
- `elevate`: read-only sessions, and write after a `debug_elevate` quorum.

```toml
debug_sessions = "read"
debug_session_max_ms = 3600000   # optional; at most and by default 4 hours
```

A server older than these fields refuses a policy file that sets them. Set
them only after every replica runs a release that knows them.
`GET /v1/environments/{environment}/approval-policy` reports the effective
values. Opening and closing sessions is described in
[debug sessions](debug-sessions.md).

Under `elevate`, write access is approved with a separate envelope schema,
`tenkai.debug-elevation-approval.v1`, signed with the same plan-approval keys
under its own signing domain and counted against the `debug_elevate`
`[[quorum]]` rule. The requester never counts toward it
([elevation](debug-sessions.md#elevation)).

## Unattended approval policy

An environment may opt into automatic signing of the same envelope. Auto
approval is never inferred from provider absence and is never the default.

### Set it up

After `tenkaictl init`, run this on the Tenkai host, as the user that owns the
database:

```sh
tenkaictl env add staging --auto-approve
```

It registers `staging` if needed, creates a signing key that can approve only
`staging`, trusts that key, and sets the policy. It then prints the two
settings the server or `tenkaictl reconcile` must run with.

| What | Where |
| --- | --- |
| Key and policy | `auto-approval/staging.ed25519` and `auto-approval/staging.policy.toml` beside the database |
| Trust entry | the file `TENKAI_PLAN_APPROVAL_TRUST_ROOTS` names, else `plan-approval-trust.toml` beside the database |
| Envelopes | the directory `TENKAI_PLAN_APPROVAL_DIR` names, else `approvals` beside the database |

Export the settings the server already uses before you run the command, so the
trust entry lands in the file the server reads. If you may not write that
file, the error prints the content to give it by hand. Repeating the command changes
nothing, and finishes a run that was interrupted. It never replaces a key or a
policy, and never brings back a key, policy or trust entry you removed.

To start over with a new key, remove the environment's key, policy file and
trust entry, run `tenkaictl env approval-policy clear staging`, and repeat the
command.

The key is a seed file, so a production deploy profile refuses the command.
There, and for a remote server, create the files below yourself.

### Approve migrations

A release that declares `has_migration` waits for a person. To let those
through as well, add `--approve-migrations` when you set the environment up,
or add this line to its policy file:

```toml
auto_approve_migrations = true
```

Rolling the software back does not undo a migration, so use this only where
you can recreate the data. It applies to upgrades only: downgrades, rollbacks,
skipped gates and `changes_identity_config` still wait. A server older than
this field refuses a policy file that sets it. Set it only after every replica
runs a release that knows it.

### Policy file

```toml
version = 1
mode = "auto"          # or "manual"
ttl_ms = 3600000
auto_signer_key = "/var/lib/tenkai/lab-auto-approver.ed25519"

# skip_gates, downgrade, and rollback always require a human. Extra products:

[[require_human]]
product = "payments"

# Optional: refuse execution without a fresh, passing host preflight.
[require_preflight]
max_age_ms = 86400000
```

`require_preflight` applies to human and automatic approvals alike. See
[host preflight](host-preflight.md).

The signer key is a 32-byte Ed25519 seed, mode `0600`, not a symlink. Its
public key must already be in `TENKAI_PLAN_APPROVAL_TRUST_ROOTS`. Tenkai
stores only the canonical policy file path on the environment:

Automatic signing keys must have explicit trust-root scopes:

```toml
[[signers]]
key_id = "sha256:<key digest>"
identity = "lab-auto-approver"
public_key = "<base64 public key>"
environments = ["lab"]
providers = ["builtin-auto"]
```

Migrate existing automatic signer entries to these scopes before enabling auto
approval. Unscoped entries cannot verify automatic approvals. A scoped key
cannot approve another environment or claim to be a human signer. Empty scopes
on existing human signer entries retain their previous authority; never install
an automatic signing key as an unscoped human root.

```sh
tenkaictl env approval-policy set lab /etc/tenkai/lab-approval-policy.toml
tenkaictl env approval-policy show lab
tenkaictl env approval-policy clear lab
```

Remote operators read the effective policy with
`tenkaictl --target remote env approval-policy show lab` or
`GET /v1/environments/{environment}/approval-policy`. The response lists
automatic signer key ids, the rules that still require a human, TTL, and
the policy digest. It never includes seed bytes or file contents. Remote
`set` and `clear` take `--generation` and `--reason`, and the path names a
file on the server host. Environment inspect includes
`latest_plan.approval`: `policy` when the live policy auto-signed, `human`
when a person signed, `development` for the local unsigned bypass, or
`required` with the reason a human signature is still needed. Inspect verifies a pending human envelope at
`$TENKAI_PLAN_APPROVAL_DIR/<plan-id>.json` for computed and blocked plans.
A present human envelope that cannot execute is `required`; it does not fall
through to automatic approval. Automatic envelopes stay on the live policy
path. A pending unsigned local bypass is `development` while this host
permits unapproved local development, including before execution records
evidence; otherwise inspect follows the live policy. Running and completed plans keep recorded provenance. A stale automatic envelope is `policy` with reason
`stale automatic approval will refresh`.

When `mode = "auto"` and the plan does not match a require-human rule, the
next reconcile tick signs `$TENKAI_PLAN_APPROVAL_DIR/<plan-id>.json` with
`policy_provider = "builtin-auto"`, `policy_evidence_id = "auto"`, and
`policy_digest` bound to the policy document, then executes. These plans stay
`awaiting_approval` until a human-signed envelope appears: skip-gates,
every downgrade or rollback, and any upgrade that crosses a published release
declaring `has_migration` (unless the policy
[approves migrations](#approve-migrations)) or `changes_identity_config` in
`[delivery]`. Downgrades require a human even when no release declares either flag. Those
flags are signed with the release; they are not extra `[[require_human]]` matchers. A restart
re-activates the deployed release and ignores its flags.

While `mode = "auto"`, `reconcile` and `status` say why such a plan waits: the
rule that needs a human, or the host setting that is missing. `status` in
embedded mode reads the settings of the shell it runs in, so run it with the
same ones as `reconcile`.

Execute re-checks the live policy. Clearing the policy path, switching
`mode` to `manual`, adding a require-human match, or removing the signer key
leaves pending automatic envelopes unexecuted. Human-signed envelopes
(`policy_provider` other than `builtin-auto`) are unchanged. An automatic envelope
must match the current policy digest and configured signer at execution time,
including direct apply and rollout waves. One that does not is left out, and
other valid approvals still count. Reconciliation replaces an outdated
automatic envelope only when the current policy still permits automatic approval. Production
environments should keep `mode = "manual"` or leave the property unset.
A configured policy path whose file is missing is not "no policy": approval,
quorum, preflight, and continue-after-failure checks refuse until the file is
restored or the path is cleared.

For local development only, an operator may use:

```sh
tenkaictl apply <plan-id> \
  --allow-unapproved-development \
  --development-reason "exercise local executor"
```

This bypass is rejected for every environment except the built-in `local`
environment and is recorded with its reason and policy digest. It is never
inferred from provider absence.

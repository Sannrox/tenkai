# Catalog application contract v1

The Catalog is a versioned in-process application boundary shared by the
embedded CLI and server host. It is not a separately deployed service.
Its Rust contract version is `CATALOG_CONTRACT_VERSION = 1`.

## Operations and invariants

- **Publish** accepts a manifest, immutable content descriptors, signature and
  provenance evidence, and an authenticated request identity. A product version
  can acquire one content identity only. Artifact bytes stay in an OCI registry,
  blob store, or the embedded filesystem content-store adapter. When the
  manifest names `[[artifacts]]`, publication verifies each content digest
  against a live registry adapter and binds those references into the release
  identity. A registry is not a second catalog.
- **Lookup** returns immutable release identity, manifest and artifact digests,
  and an opaque content locator. Missing, malformed, untrusted, or recalled
  releases fail closed.
- **Promote** changes one channel head through one governed operation. The
  caller must present an `AuthenticatedRequestContext` with
  `DeliveryCapability::Publish` before canary evaluation (`Management`
  implies `Publish`). The authorization
  decision, audit record (including `principal_id` and `principal_kind`), and
  head mutation share the adapter's atomic commit boundary; a transport must
  not acknowledge a partial result.
- **Channel remove** clears one product's head on one channel through the
  same publish capability and promotion lock. It does not recall the release,
  uninstall instances, or clear a delivery hold. An in-flight wave is not
  refused; it fails closed if the head no longer matches.
- **Recall** is an ordered, authenticated mutation (`tenkaictl release recall`)
  that makes subsequent lookup and planning fail closed. The first-writer
  `tenkai.release_recall` claim records who recalled one release; the release
  object then carries `recalled_at` / `recalled_by`. A product range
  (`tenkaictl release recall <product> --from <version> [--before <version>]
  --reason <text>`) records `tenkai.release_recall_range` with inclusive
  `--from` and exclusive `--before` (omit `--before` for open-ended). Lookup
  consults ranges at read time, so every published release inside the range
  is recalled, including a later publish, with the same fail-closed effect.
  `release recall <product> --close <from> --before <version>` sets the upper
  bound of an open-ended range; a range never widens. `release recall <product>
  --from <from> --exclude <version> --reason <text>` subtracts one version from
  that range at lookup; `--remove-exclusion` recalls it through the range again.
  An exclusion lifts only the range. `release inspect` reports
  `"recalled": true` for a recalled release, names the range that currently
  recalls it, and lists under `recall_ranges` every range whose bounds cover it
  with that range's exclusions. `recall_removal_scope` names the environments of
  a recall limited with `--env`.
  `GET /v1/releases/{release}/recall`
  and `GET /v1/products/{product}/recall-ranges` project those recorded facts,
  including remaining `deployed_release` instances, over `tenkai.http.v1`.
  A recall may name the environments its removal covers (`--env`, or
  `environments` on `POST /v1/releases/{release}/recall`); omitted, removal
  covers the fleet. An unlisted holder keeps running the release and is
  reported as `recalled, removal not in scope` on status, env inspect, and
  the recall read. `POST /v1/releases/{release}/recall/widen` appends
  environments or switches to fleet-wide; the scope never narrows. Lookup
  and planning onto the recalled release stay fail-closed everywhere.
  Recall does not delete
  immutable descriptors or bytes. Planning will not target a recalled channel
  head unless the operator admits an upgrade whose blocking advisory set is a
  proper subset of the current pin (`--allow-recalled-upgrade
  --recalled-upgrade-reason`, recorded as `recalled_upgrade` on the signed
  plan). A deployed recalled release in the removal scope otherwise rolls off to a non-recalled
  head without restoring the recalled pin. Rollback onto recalled content is
  denied unless the Plan records an audited `--allow-recalled-recovery
  --recovery-reason` inside the signed executable digest. A queued plan that
  would install or restore recalled content without one of those admissions
  fails before
  it starts, with the recall as its reason; a running plan stops at its next
  step. Among an environment's queued plans, one that moves it off a recalled
  release is selected first. Holds and maintenance windows still apply to it.
  Ordinary lookup and
  channel-head planning stay fail-closed. A signed `tenkai.recall-notice.v2` file carries
  the same recall to an isolated spoke
  ([recall notices](recall-notices.md)) under the trust rules of
  [ADR 0036](decisions/0036-offline-key-revocation.md). See
  [ADR 0016](decisions/0016-same-version-remediation.md).

Publication has the same atomic authorization and audit requirement as
promotion. Authorization, audit, and state writes commit together in the
Tenkai-owned store.

Registered release provenance is an optional immutable Catalog fact. See
[registered release provenance](release-provenance.md) for its compiled profile
registry, canonical digest, replay, inspection, and authority boundaries.

An optional `[change_set_pin]` binds the release to one accepted external
change-set closure. When present, publication requires matching
`tenkai.change_set_publication_evidence.v1` and fails closed on missing,
unauthorized, unaccepted, incomplete, unknown-contract, or mismatched member
evidence. After admission, Tenkai-owned stored pin evidence is sufficient for
inspect, promote, plan, apply, rollback, recall, and recovery. See
[change-set closure pins](change-set-pin.md) and
[ADR 0018](decisions/0018-change-set-closure-pin.md).
`workshop_module` releases require this pin and bind the module, type, and
runtime digests; see [Workshop module delivery](workshop-modules.md).

## Transport conformance

Embedded and remote adapters must run the same behavior cases:

1. publishing identical content is idempotent and conflicting content fails;
2. immutable lookup returns identical identities and digest metadata;
3. malformed trust evidence and recalled content fail closed;
4. promotion is ordered, authorized, audited, and visible atomically;
5. retrying a request identity does not duplicate a mutation or audit event;
6. deadlines and unavailable required providers never become success.

A remote API may add wire-version negotiation, authentication, rate limits, and
pagination, but must translate into this contract without exposing database rows
or stored records. Compatibility is additive within v1. Removing fields, changing
digest meaning, or changing failure semantics requires a new contract version
and dual-version conformance fixtures. Remote publish, promote, channel remove, subscribe, and
recall use the [management lifecycle](management-lifecycle.md) header
([ADR 0030](decisions/0030-remote-management-lifecycle.md)); they do not reuse
spoke runtime RPCs.

## Cache and failure behavior

Digest-keyed immutable metadata may be cached, but cache hits never authorize a
publication, promotion, or deployment. Retained OCI references and local cache
files cannot grant execution authority; apply re-verifies each digest against
the environment mirror. Channel heads and recall state require
bounded freshness or revalidation at plan approval and again before execution.
A stale or partitioned cache fails closed when freshness cannot be proven; it
must never make mutated or recalled content deployable. Required Catalog or
content-store failure blocks the operation. Optional projections remain visible
and durably retryable, and are never needed for Catalog recovery.

Catalog extraction is permitted only when ADR 0001's measured scale,
availability-isolation, ownership, compatibility, operations, and reversible
migration criteria are met.

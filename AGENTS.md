# Repository Guidelines

## Project Structure & Ownership

`tenkai` is a Rust 2024 local-first, constraint-based delivery control plane.
It is the operational owner of releases, channels, environments, plans,
execution, rollback, and recovery. Tenkai is self-contained: it owns all of its
state, types, and contracts, and has no runtime, build, or wire dependency on
an external graph or governance service. Evidence flows in: producers push
signed evidence to Tenkai, which never pulls evidence from or exports delivery
state to another system
([ADR 0064](docs/decisions/0064-tenkai-stands-alone.md)).

Source code lives in `src/` (application core) and `crates/` (`tenkai-wire`,
`tenkai-http`, `tenkai-server`, `tenkaictl`, `tenkai-executor`, `tenkai-runtime`,
`tenkai-host-applier`, `tenkai-keys`, `tenkai-sqlite`, and optional
`tenkai-postgres`). `src/lib.rs` exports
the application core. Shipped binaries ([release binaries](docs/release-binaries.md))
are `tenkaictl` (embedded and remote CLI), `tenkai-server` (network service,
plus the `tenkai-server-postgres` hub build), `tenkai-executor-guard` (local
process fencing), `tenkai-runtime` and `tenkai-runtime-guard` (pull-only
environment runtime), and `tenkai-host-applier` (root-side applier for
[privileged host releases](docs/host-releases.md), Linux only).
`tenkai-worker-lifecycle-fixture` (live worker-lifecycle observation host) is
source-built.
The Postgres delivery-effect harness is the `tenkai-delivery-conformance`
binary in `crates/tenkai-postgres`, behind feature `postgres`; see
[delivery-effect conformance](docs/delivery-effect-conformance.md). Keep domain
logic in the library and treat CLI, HTTP, gRPC, SQLite, and external-service clients as
adapters around shared application contracts. Protocol definitions live in
`proto/`, documentation in `docs/`, examples in `examples/`, and operational
scripts in `scripts/`. The Rust toolchain is pinned at 1.96.1.

Read `README.md`, `DESIGN.md`, and
`docs/decisions/0001-standalone-core-and-service-evolution.md` before changing
system boundaries or ownership. GitHub Issues are the planning source of truth.
The workflow Skills (shaping, delivering, verifying, assessing, documenting,
releasing, and advancing the issue frontier) come from the shared agent kit
(see `## Shared agent skills`); `.agents/skills/tenkai/` is the
repository-only operating Skill.

## Build, Test, and Development Commands

- `cargo fmt --check` verifies Rust formatting.
- `cargo test --locked --workspace` runs the unit and integration test suite.
- `cargo build --workspace --all-targets --locked` verifies all binaries and test targets compile.
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` runs
  strict linting when Clippy is available. `make validate` (`scripts/validate-clippy.sh`)
  adds a library-only pass that rejects `unwrap`, `expect`, `panic!`, and `unsafe`;
  tests, examples, and binary entry points are exempt, and a site that must
  stay carries `#[expect(<lint>, reason = "...")]`. The pass refuses `#[allow]`
  and an `#[expect]` without a reason. Modules that deny
  `clippy::disallowed_methods` take time from `tenkai::clock::Clock`;
  `clippy.toml` lists the raw reads they refuse. A second list,
  `scripts/clippy-wrappers/clippy.toml`, refuses raw calls that have a wrapper in
  all library and binary code: build HTTP clients with `tenkai::outbound_tls`,
  and replace files with `tenkai::atomic_state`.
- `make test` runs the default test suite.
- `make validate` runs every `scripts/validate-*.sh` (format, clippy, shell,
  diff, make dry-run, shared agent-kit stubs, rust filenames, secrets, relative
  Markdown links and anchors, HTTP API contract, dependency graph, and unused
  dependencies). A dependency only generated code uses is listed under
  `[package.metadata.cargo-shear]` in its crate's `Cargo.toml`. The
  dependency-graph check fails when the core crate gains a normal dependency
  not in `scripts/dependency-graph.toml`, or a workspace crate depends on one
  in the same or a higher layer there; editing that file is a reviewed
  architecture decision.
- `make test-integration` runs all checked-in integration-test targets.
- `bash scripts/check-workflows.sh` lints `.github/workflows/` with pinned
  `actionlint` and `zizmor`; suppressions live in `.github/zizmor.yml`, one
  reason each. CI runs it as `Lint workflows`.
- `python3 scripts/ci/fuzz.py --seconds 60 [--target <name>]` fuzzes the
  untrusted-input parsers (`fuzz/`, its own cargo-fuzz workspace) on nightly
  with `cargo-fuzz`. The `Fuzz` workflow runs it weekly. `tests/fuzz_corpus.rs` replays every seed in `fuzz/corpus/` and
  every saved crash in `fuzz/regressions/` in `cargo test`; a crash is fixed
  in its own Issue and its input committed under `fuzz/regressions/<target>/`.
- `python3 scripts/ci/mutants.py run --group sqlite`, then `report --group sqlite`,
  mutation-tests one group of the fencing and convergence code with
  `cargo-mutants`. The `Mutants` workflow runs every group weekly, never on a
  Pull Request, and publishes the survivors. `scripts/ci/mutants.toml` holds
  the scope and the known survivors, one reason each. A new survivor gets a
  test that catches it, or an entry there.
- `python3 scripts/ci/prove.py` proves with a bounded model checker that a
  stored grant rule never narrows what the grant file grants
  (`src/oidc_verifier/grant_merge/proofs.rs`); `--install` fetches the pinned
  prover first, and `--replay` prints the rules that break a failed proof. The
  `Proofs` workflow runs it weekly and on Pull Requests that change that code.
  Fix the code, or file the bug and keep the proof.
- `python3 scripts/ci/prove_lease.py` checks the proofs that the hub writer
  lease (`docs/decisions/models/hub-writer-lease/`) and spoke standby promotion
  (`docs/decisions/models/spoke-standby/`) are safe at every size, on x86-64
  Linux; `--install` fetches the pinned proof system first, and `--model` picks
  one. The `Lease proof` workflow runs it on Pull Requests that change a model
  or its proof.
- `python3 scripts/ci/check_models.py` model-checks every configuration under
  `docs/decisions/models/` and compares each result with the one on the first
  line of its `.cfg`; `--install` fetches the pinned model checker first,
  `--model` picks one folder, and `--quick` leaves out the configurations
  marked `Weekly.`. The `Model check` workflow runs it weekly, and with
  `--quick` on Pull Requests that change a model or the code it mirrors. It
  does not read that code: change the model with it.
- `python3 -m unittest discover -s scripts/tests -t .` runs the script tests
  (scripts under `scripts/release/` and `scripts/ci/`, and the structure of the
  release, fuzz, mutants, proofs, lease proof and model check workflows);
  `scripts/tests/requirements.txt` pins PyYAML by hash. CI runs it, with
  `bash scripts/package-release-binaries.sh self-test` and
  `bash scripts/test-install-script.sh`, as `Release tests`.
- `make update` formats Rust, refreshes build-generated protobuf bindings, and
  regenerates the HTTP API contract in `api/`, without changing the locked
  dependency graph.

The Makefile is a thin façade over `scripts/make-targets/`. Validation and
update fan out over sorted `scripts/validate-*.sh` and `scripts/update-*.sh`
files. `WHAT=<one test filter> make test` and the equivalent integration target
run one explicit Cargo test filter without shell evaluation.
- `cargo run --bin tenkaictl -- init` initializes embedded local state.
- `cargo run --bin tenkaictl -- inspect` inspects embedded state without
  starting the server.
- `cargo run --bin tenkaictl -- reconcile --once` performs one deterministic
  reconciliation tick.
- `cargo run --bin tenkai-server -- --database .tenkai-state/tenkai.db` starts
  the loopback development server when the required tokens are configured.

Use "Try it in five minutes" in `README.md` for an end-to-end local deployment. Never
weaken signing, approval, authentication, or provider requirements merely to
make a development command pass; use the documented development-only flags and
recorded reasons.

The repository does not install or require Codex hooks. Run the four Make
targets explicitly; external-provider tests remain opt-in and must be invoked
with their documented prerequisites.

## Architecture and Integration Policy

Preserve the embedded/server equivalence: both hosts use the same application
core, transaction boundaries, recovery semantics, and versioned contracts.
Transport is not a domain boundary. Keep the Catalog as an application port
until the extraction criteria in ADR 0001 are met.

Treat these boundaries as authoritative:

- Tenkai owns operational persistence, recovery state, and the record types
  it stores (`proto/tenkai/`).
- Evidence is pushed in and stored signed. Optional integrations (gate
  providers, webhooks, notifications) are adapters; their failures remain
  visible and durably retryable, and they are never recovery material.
- If policy or an approved plan requires evidence, the affected operation
  fails closed when evidence is absent, stale, invalid, or unavailable.
- Signed releases, executable plans, approval evidence, fencing generations,
  and environment scope must remain content-bound and versioned.
- Remote and embedded modes must not acquire implicit development permissions.
- Stored formats stay readable: record field numbers and evidence schema
  identifiers already on disk keep their meaning, including legacy
  identifiers such as `chisei.model_evaluation_evidence.v1`.

For integration and evidence work, read `docs/provider-contracts.md`. For transport work, read
`docs/runtime-protocol-v1.md`. For signing or approval work, read
`docs/release-signing.md` and `docs/plan-approval.md`. For persistence changes,
read `docs/operational-storage.md`.

## Ontology Policy

Tenkai's ontology is the closed set of schema kinds, relation names, and
identifier rules in `src/ontology.rs`. Those names identify catalog, plan,
environment, and execution records in the operational store. They are not a
portable ontology database, and this repository has no tracked portable
ontology artifact.

Do not use Tenkai's operational SQLite database as a portable ontology
database. For kind and identifier questions, read `src/ontology.rs` and the
persistence modules that store those records. Do not infer kinds the module
does not define.

## Agent boundaries

[Which check enforces each agent rule](docs/research/agent-rule-enforcement.md)
maps the rules in this file to checks.

- **Always** work in a claimed delivery lane (one Issue, one branch, one
  worktree, one Pull Request). Run the documented Make and Cargo commands.
  Treat GitHub Issues as planning truth.
- **Ask first** before claiming an Issue whose assignment is older than six
  hours with neither branch nor Pull Request, before taking over another
  lane, and before rewriting protected `main`.
- **Never** commit secrets, bearer tokens, signing keys, provider credentials,
  or `.tenkai-state/`. Never put hostnames, home paths, or other private
  environment inventory on public Issues or Pull Requests. Never split one
  Issue across lanes or carry a second Issue in one lane.

## Coding Style & Naming

`make validate` enforces Rust formatting, file names
(`scripts/validate-rust-filenames.sh`), and identifier case. Prefer explicit domain types and
validated state transitions over loosely structured strings or hidden side
effects. Keep provider-specific behavior behind application ports and keep
protocol conversion at adapter boundaries.

Errors that affect trust, authorization, consistency, fencing, or recovery
must be explicit and actionable. Do not silently downgrade, skip, or reinterpret
invalid evidence. Preserve backward compatibility deliberately; migrations
must retain the original semantics and evidence version.

## Testing Guidelines

Add focused deterministic tests for changes touching planning, reconciliation,
leases, process fencing, persistence, migrations, signing, approvals,
authorization, provider behavior, rollback, or protocol compatibility. Test
failure and recovery paths, not only success paths. Avoid external-service
dependencies in the normal suite; isolate and document service-dependent tests.

Release logic lives in scripts under `scripts/release/`, tested in
`scripts/tests/release/` with standard-library `unittest` (the root `tests/`
holds Cargo integration tests). A release invariant no workflow linter
expresses is a test over the parsed workflow YAML that asserts structure
(triggers, permissions, job graph, step order, which script a step runs),
never step names or wording. Never grep raw workflow text.

Verification should be proportional to the change. At minimum, format and run
the narrowest relevant tests. Before delivery, prefer the shared
`verify-change` Skill to select and report the appropriate broader checks.
Before commit or PR, run `make validate` and `autoreview` and fix actionable findings (see
`deliver-ready-issue`).

## Commit & Pull Request Guidelines

Recent history uses short imperative subjects, often Conventional Commit
style: `fix(reconciler): preserve fencing generation`,
`feat(catalog): reject changed immutable releases`,
`docs: clarify provider failure semantics`, and
`chore: update vendored protocols`. Keep commits narrow and describe the
affected subsystem when useful. Pull requests should contain a concise behavior
summary, tests run, linked issue or decision context, and any protocol,
persistence, migration, configuration, operational, or security implications.

Do not combine architectural boundary changes with unrelated cleanup. Capture
accepted architectural or project outcomes with the shared
`capture-project-decision` Skill. Use `assess-change-impact` for changes that
cross product, trust, protocol, ontology, execution, or operational boundaries.
Do not put hostnames, FQDNs, home directories, absolute worktree paths, LAN
or employer network names, or other private environment inventory on public
Issues, Pull Requests, comments, or commit messages.

### Verified commits on GitHub

Lane branches are published with GitHub-verified commits and landed by the
shared lane script, from the lane worktree:

```sh
bash "${AGENT_KIT_HOME:-$HOME/.agents/agent-kit}/skills/deliver-ready-issue/scripts/issue-lane.sh" push <issue>
bash "${AGENT_KIT_HOME:-$HOME/.agents/agent-kit}/skills/deliver-ready-issue/scripts/issue-lane.sh" land <issue> --pr <pr>
```

`push` publishes the local `HEAD` tree to the claim branch as a Verified
commit and resets the worktree to it, so local `HEAD` is the Pull Request head.
`land` squash-merges that reviewed head once the checks pass and confirms the
merge and the closed Issue. Never pass `--no-gpg-sign` for local commits; if GPG
fails, stop and fix it. The repository allows only squash merges, and `main`
refuses force pushes, deletion, and unsigned commits. If the user approves
relaxing that protection, restore it immediately after the correction.

## Parallel delivery lanes

A delivery lane is one Issue, one branch, one isolated checkout, one Pull
Request, and one owner. Several agents may deliver several Issues at the same
time, on one machine or on many, only as separate lanes. One Issue is never
split across lanes, and one lane never carries a second Issue.

### Claims live on GitHub

Machines cannot see each other's worktrees, so a claim is only what GitHub
shows. An Issue is claimed, and therefore active, when any of the following
exists:

1. an open Pull Request, draft or ready, that references the Issue;
2. a branch `<type>/<issue>`, or any branch matching `*/<issue>-*`;
3. the authenticated login assigned to the Issue less than six hours ago.

An assignment older than six hours with neither branch nor Pull Request is an
ownership hint, not a veto: report it and ask the maintainer before claiming.
A claim is stale once its Issue is closed or its Pull Request has merged; its
owner or the maintainer removes it. Any other takeover first preserves the
existing branch, Pull Request, and evidence and requires the maintainer's
confirmation, unless the lead of the same parallel run owns the stalled lane.

A lane claims before it implements, under Publish or Land authority or with an
explicit claim authorization under Implement, using
`bash "${AGENT_KIT_HOME:-$HOME/.agents/agent-kit}/skills/deliver-ready-issue/scripts/issue-lane.sh" claim <issue>`:

- the branch `<type>/<issue>` is created on GitHub from the default branch by
  an atomic ref creation, so when two machines race exactly one claim
  succeeds and the other sees `claimed`;
- the authenticated login is assigned to the Issue, which shows the claim in
  the Issue list and timestamps it in the Issue timeline.

`<type>` is derived deterministically so that every machine computes the same
branch: the Conventional Commit type in the Issue title, with `bug` mapped to
`fix`; otherwise the type label (`bug` → `fix`, `enhancement` → `feat`,
`documentation` → `docs`); otherwise `chore`. Lane branches carry no slug
because the name is the claim; the Pull Request title carries the description.
Human topic branches may keep `<type>/<issue>-<slug>`. A claim is any branch
matching `*/<issue>` or `*/<issue>-*`, including legacy `codex/<issue>` and
`codex/<issue>-<slug>`.

An Implement-only lane cannot claim and is invisible to other machines. Say so
in the report, or ask for claim authority before starting.

### Isolation on each machine

Local isolation protects lanes that share a machine; it is not a claim.

- Each lane checks out its claim branch in `.worktrees/issue-<issue>` inside
  the repository, ignored by Git. A fresh clone dedicated to the lane, as on a
  cloud agent, is equivalent. The base SHA is recorded in the lane report.
- The primary checkout belongs to the maintainer. Agents never switch its
  branch, reset it, stash it, or run long jobs in it while another lane is
  active.
- A worktree serves exactly one Issue. Finished lanes are removed; a worktree is
  never reused for a different Issue or renamed to hide its origin.
- Shared Git state is mutated in short, serialized slots: `git fetch --prune`,
  worktree creation and removal, local branch deletion, and merging belong to
  the lead of a parallel run or happen one lane at a time on a shared machine.
  A lane commits and publishes its own branch from its own worktree; that is
  not a shared mutation. Nobody holds a slot across implementation, test runs,
  or a remote wait.

### Limits, collisions, and landing

The three-lane limit counts claims visible on GitHub per repository: open
implementation Pull Requests plus claim branches without one. Assigned or
planned work with neither is not a running lane.
`bash "${AGENT_KIT_HOME:-$HOME/.agents/agent-kit}/skills/deliver-ready-issue/scripts/issue-lane.sh" capacity`
prints the count; `issue-lane.sh claim` refuses when remaining capacity is
zero.
`check` inspects one Issue; `release` removes a finished claim.

Parallel lanes must not collide. Collision surfaces in this repository are
`proto/`, operational persistence, the planner, execution, catalog versus
environment state, and the release path (`.github/workflows/`,
`scripts/release/`, `scripts/tests/release/`, `RELEASING.md`). Lanes that would both change one of these surfaces run in
sequence, not in parallel.

A lane publishes its first Verified commit to the claim branch as a draft Pull
Request that closes the Issue and may list public lane fields only: claim
branch, repo-relative worktree (for example `.worktrees/issue-N`, never an
absolute path), base SHA, published SHA, and authority ceiling. Never hostname,
FQDN, home path, absolute worktree path, LAN or employer network name, or other
environment inventory. Keep absolute paths and machine or host names in the
private agent session only. It marks the Pull Request ready when verification
and review are complete. Immediately before publishing, the lane fetches and
confirms that the default branch is an ancestor of its head; it refreshes onto
`main` only for a conflict, a failing gate, an explicit request, or a sibling
landing on a shared surface, not merely because `main` advanced. Publish and
land with `issue-lane.sh push` and `land` (see "Verified commits on GitHub").

After each merge, fetch, recompute the frontier, and let the remaining lanes
recheck `mergeable` against the new `main`.

The lead of a parallel run keeps a ledger per lane: Issue, branch, base SHA,
owner, state, Pull Request, evidence, blockers, and cleanup. Report verified
outcomes, not launched work. Keep hostnames and absolute checkout paths in the
session with the maintainer, never on GitHub. The executable lead procedure is
`references/parallel-delivery.md` of the shared `deliver-ready-issue` Skill.

## Shared agent skills

The workflow Skills (`advance-issue-frontier`, `assess-change-impact`,
`capture-project-decision`, `deliver-ready-issue`, `prepare-release`,
`refactor-docs`, `shape-work-item`, `technical-documentation`, `verify-change`)
are canonical in [Sannrox/agent-kit](https://github.com/Sannrox/agent-kit).
The opt-in `ci-audit` skill reports what each CI job costs and catches and
gates every new job.
There is no pin: this repository always uses the latest `main`.
`.agents/skills/<name>/` holds only a generated stub that points to the shared
skill; read the installed skill under `~/.agents/agent-kit/` (or
`$AGENT_KIT_HOME`). Run `bash scripts/validate-workflow-skills.sh` to clone or
update it; `make validate` runs it too.

- Repository-specific facts the shared Skills need come from this file: the
  structure, architecture, parallel-lane and testing sections, plus
  `## Agent skill profile` below for anything they do not already say. Edit
  this file, not the stubs.
- `make validate` refuses an edited stub or vendored
  `scripts/validate-workflow-skills.sh`; change them upstream in agent-kit, then run
  `bash scripts/validate-workflow-skills.sh --render` here when it reports
  drift.
- Repository-only Skills (`.agents/skills/tenkai/`) live next to the stubs as
  full folders and stay local.

## Agent skill profile

Facts the shared agent-kit skills read that the sections above do not already
state.

Feature: a new observable operator or integration outcome.

### Issue conventions

- Issue bodies use `## Tenant or operator problem`, `## Observable outcome`,
  `## Acceptance evidence`, `## Primary area`, `## Boundaries and
  dependencies`, `## GitHub dependencies`, and `## Compatibility and risk`.
- `## GitHub dependencies` is exactly `none` or one reference per line
  (`- #12`, `- Sannrox/<repo>#34`). The frontier script evaluates only this
  section. Gates, related work, and boundaries stay as prose in
  `## Boundaries and dependencies`.
- An Issue without `## GitHub dependencies` predates it: read
  `## Boundaries and dependencies` or `## Dependencies` as its dependency
  section. An explicit statement that a prerequisite is complete counts as
  delivered; `None` means no dependency.
- Labels: one `type:*`, one `status:*` (`status:triage`, `status:ready`,
  `status:blocked`), plus relevant `area:*` and `risk:*`. The frontier uses
  `status:ready` and `status:blocked`; do not invent new labels.
- Documentation Skills default to report-only unless asked to apply fixes.

### Compatibility and failure obligations

Fresh and upgraded graph records and runtime state, audit coupling, old
clients and manifests, error semantics, and rollback or recovery impact.
Record (`proto/tenkai/record.proto`) and evidence-schema changes need
explicit versioning, migration, and failure semantics. Embedded and server hosts keep equivalent
behavior.

### Additional impact boundaries

- immutable catalog facts versus mutable environment and deployment state;
- planning and canary evidence versus apply, rollback, and reconciliation;
- local execution versus the agent and disconnected execution paths;
- Tenkai ontology records versus their stored record and evidence formats;
- signing, approval, namespace authorization, audit, lineage, gates, and
  secrets;
- public `proto/`, manifest, CLI, configuration, status, and operator behavior.

### Verification matrix

Rows beyond `## Testing Guidelines`:

| Surface | Required evidence |
| --- | --- |
| public or multi-component behavior | affected integration test plus the normal suite |
| CLI or apply flow | focused command/parser tests plus deterministic local behavior |
| protocol (`proto/`) | generated build, client/example coverage, stored-record compatibility (`crates/tenkai-wire/tests/record_compat.rs`) |
| ontology or state | fresh and upgrade behavior; graph and runtime-state compatibility; stored JSON documents (`src/stored_documents.rs`) |
| configuration or manifest | parsing/default tests, examples, operator documentation |
| external integration (gate provider, webhook, notification) | deterministic CLI or local integration checks; live service tests only with intentional prerequisites |
| packaging, features, or binaries | `cargo build --workspace --all-targets --locked` |
| release scripts or workflows | `bash scripts/check-workflows.sh` and `python3 -m unittest discover -s scripts/tests -t .` |
| any diff | no `.tenkai-state/`, databases, or runtime state staged |

### Release audit

- `docs/release-readiness.md` is the canonical gate list for versions,
  contracts, security, and validation commands;
- `Cargo.toml` version, lockfile, and the release workflow;
- the web console pin `ui/console.pin`: a range that adds HTTP surfaces needs
  a `tenkai-console` release built against them, released first (the pin
  takes only final `vX.Y.Z` tags), or a stated reason it stays;
- operator notes `docs/releases/X.Y.Z.md`, linked from `docs/README.md` and
  `docs/release-readiness.md`;
- public CLI, `proto/`, manifest, and stored-record compatibility;
- ontology, graph-record, runtime-state, and configuration migration impact;
- environment variables, defaults, examples, and operator documentation;
- signing, approval, security, recovery, rollback, and operator actions;
- after an authorized `vX.Y.Z` or `vX.Y.Z-rc.N` tag, the dispatcher starts
  the Release binaries workflow from main; it attaches the community hosts
  for `linux-x86_64`, `linux-aarch64` and `darwin-aarch64`, the `.deb` and
  `.rpm` packages, the Homebrew formula, `SHA256SUMS`, and the other assets
  listed in `docs/release-binaries.md`; tags before that workflow have none. Do not
  rewrite existing Release notes when only uploading assets;
- credit contributors through GitHub's generated release notes.

## Security & Configuration

Never commit secrets, bearer tokens, signing keys, provider credentials, local
SQLite databases, `.tenkai-state/`, deployment payloads, or generated runtime
state. Path and diff denylists are `scripts/validate-secrets.sh`. `tenkai-server` refuses a plaintext
bind outside loopback; put authenticated TLS termination in front of remote
deployments. `TENKAI_RUNTIME_TOKENS` scopes each runtime credential to one
environment. Management credentials must not be passed on command lines.

Treat break-glass actions as separately authorized, reasoned, and auditable.
Never make rollback or recovery depend on an external service.
Never put hostnames, FQDNs, home directories, absolute worktree paths, LAN
or employer network names, or other private environment inventory on public
Issues, Pull Requests, comments, or commit messages.

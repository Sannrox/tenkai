# Which check enforces each agent rule

Research for issue [#1668](https://github.com/Sannrox/tenkai/issues/1668).

Date: 2026-12-24. Revision: `31917789`.

[AGENTS.md](../../AGENTS.md) states rules in prose. A prose rule holds only
when an agent reads and remembers it. This page maps every never, always, must,
do-not, cannot, and ask-first rule there to the earliest check that can decide
it. Rules stated twice have one row.

Conclusion: a check decides 13 rules and part of 11 more, 7 have a gap that a
check can close, each with its own Issue, and 15 need judgment.

## How to read the verdicts

- **Enforced**: a check decides the rule. `AGENTS.md` points at the check.
- **Partly**: a check decides the part named; the rest needs judgment, for the
  reason given.
- **Checkable**: a check could decide the rule, or the open part of it. The
  linked Issue adds it.
- **Judgment**: no check can decide it, for the reason given.

A check stops a merge in one of two ways. GitHub requires `Build & Test`,
`Clippy` (which runs `make validate`), and `Rustfmt`. The other CI jobs are
marked *optional job* below: `issue-lane.sh land` refuses a failed one, but it
can merge while one is still running.

Repository settings were read on the date above. The test functions named in
the first table were run at this revision; other checks were read from source.

## Trust, evidence, and stored formats

| Rule | Verdict | Check, or why not |
| --- | --- | --- |
| No runtime, build, or wire dependency on an external service | Partly | `scripts/validate-dependency-graph.sh` holds the core crate to an allowlist. Whether an adapter's new network call makes Tenkai depend on a service is a design question. |
| Never pull evidence from, or export delivery state to, another system | Judgment | An outbound call looks the same whether it delivers a webhook or pulls evidence. |
| Never weaken signing, approval, or authentication to make a development command pass | Judgment | A check sees the changed requirement, not the motive. Tests of each requirement fail when it is removed. |
| Optional integrations are never recovery material; never make rollback or recovery depend on an external service | Partly | `scripts/egress-conformance.sh` runs install, upgrade, and rollback drills without a route out (*optional job*, on pull requests that touch its paths). A recovery path without a drill needs review. |
| A required piece of evidence that is absent, stale, or invalid fails the operation closed | Partly | Tests per evidence type, for example `promotion_refuses_missing_stale_and_invalid_evidence`. A new evidence type needs its own test. |
| Releases, plans, approvals, fencing generations, and environment scope must stay content-bound and versioned | Partly | Tests per record, for example `canonical_approval_is_stable_and_content_bound`. Nothing can tell that a new record should have been bound. |
| No implicit development permissions in remote or embedded mode | Checkable | `unsigned_development_policy_must_be_explicit` and `unsigned_development_releases_are_confined_to_local_environment` cover publication. The per-command remote refusals are not covered: [#1703](https://github.com/Sannrox/tenkai/issues/1703). |
| Record field numbers and evidence schema identifiers on disk keep their meaning | Checkable | `record_compat.rs` and the `Proto breaking` job (*optional job*) decide it for records. JSON evidence is covered only in part: [#1704](https://github.com/Sannrox/tenkai/issues/1704). |
| Trust, fencing, and recovery errors must be explicit and actionable | Judgment | Whether a message helps an operator is a reading question. |
| Do not silently downgrade, skip, or reinterpret invalid evidence | Judgment | Silence is the absence of a test. The clippy pass refuses panics, not a swallowed error. |
| Migrations must retain semantics and evidence version | Partly | `record_compat.rs` decides the bytes. Whether a migration keeps the meaning is specific to each migration. |
| Do not use the operational database as a portable ontology database, or infer kinds `src/ontology.rs` does not define | Judgment | It governs how a reader uses the data, outside this code. |
| Bind plaintext development servers to loopback | Enforced | `tenkai-server` refuses any other plaintext bind (`a_plaintext_non_loopback_bind_is_refused`). |
| A runtime credential must be scoped to exactly one environment | Enforced | `TENKAI_RUNTIME_TOKENS` maps each token to one environment (`runtime_credentials_are_environment_scoped`). |
| Management credentials must not be passed on command lines | Checkable | No flag takes one today; nothing stops a new one: [#1702](https://github.com/Sannrox/tenkai/issues/1702). |
| Break-glass actions are authorized, reasoned, and auditable | Partly | `emergency_override_requires_a_reason`. Whether a new action is break-glass is a design question. |

## Code, tests, and workflows

| Rule | Verdict | Check, or why not |
| --- | --- | --- |
| A library site that must keep `unwrap`, `expect`, `panic!`, or `unsafe` carries a reasoned `#[expect]` | Checkable | `scripts/validate-clippy.sh` refuses the bare construct but accepts `#[allow]` and a missing reason: [#1701](https://github.com/Sannrox/tenkai/issues/1701). |
| `snake_case` files, hyphens only in `src/bin/`; standard case for identifiers | Enforced | `scripts/validate-rust-filenames.sh`; the compiler's naming lints, which `scripts/validate-clippy.sh` turns into errors. |
| Core dependencies and crate layers | Enforced | `scripts/validate-dependency-graph.sh`. |
| The `Fuzz` workflow never runs on a pull request | Enforced | `scripts/tests/ci/test_fuzz.py` (*optional job*). |
| External-service tests stay opt-in | Partly | `Build & Test` runs the default suite without a database or cluster, so a test that needs one fails there. The runner has a network and a container engine, so a test that needs only those passes. |
| Test failure and recovery paths, not only success | Judgment | Which failures matter depends on the change. |
| Never grep raw workflow text, or assert step names or wording | Judgment | Today's workflow tests parse the YAML. A scan for violations would itself be a text match over code that reads a path. |
| Do not combine boundary changes with unrelated cleanup | Judgment | Relatedness is a reading question. |
| The console pin takes only final `vX.Y.Z` tags | Enforced | `ConsolePin::parse`, checked by `tests/console_pin.rs`. |
| Do not rewrite existing release notes when only uploading assets | Partly | `scripts/release/github-release.sh` refuses a published release. GitHub locks published assets and tags, but a maintainer can still edit notes by hand. |

## Secrets and private information

| Rule | Verdict | Check, or why not |
| --- | --- | --- |
| Never commit `.tenkai-state/` or databases | Enforced | `scripts/validate-secrets.sh`, by path. |
| Never commit bearer tokens, signing keys, or provider credentials | Checkable | The same script refuses two token variables, known key files, and private-key blocks. Other token variables and provider credentials pass: [#1700](https://github.com/Sannrox/tenkai/issues/1700). A raw key in any other file looks like any other text. |
| Never put host names, home paths, or other private inventory in public text | Checkable | The lane script knows this machine's values and could refuse them: [agent-kit#103](https://github.com/Sannrox/agent-kit/issues/103). Text posted with other tools, and names of other machines, need judgment. |

## Commits, claims, and lanes

`push`, `claim`, `land`, and `takeover` are commands of the shared
`issue-lane.sh`.

| Rule | Verdict | Check, or why not |
| --- | --- | --- |
| Never publish unsigned commits (`--no-gpg-sign`) | Partly | `main` requires signatures, and `push` publishes verified commits. A local unsigned commit is replaced before anyone sees it, so nothing reports it. |
| Avoid rebase merges | Enforced | The repository allows only squash merges. |
| Do not rewrite protected `main` | Enforced | Branch protection refuses force pushes and deletion, also for administrators. |
| Always work in a claimed lane | Partly | `push` and `land` refuse a lane the caller does not own. A human topic branch is allowed, so CI cannot require a claim. |
| Ask before claiming an Issue with an old assignment | Judgment | `check` reports the age. Only the maintainer knows whether the owner is still working. |
| Ask before taking over another lane | Enforced | `takeover` refuses a lane that is not stalled on this machine without `--yes`. |
| Never split one Issue across lanes | Enforced | `claim` creates the branch atomically and refuses a second claim. |
| Never carry a second Issue in one lane | Checkable | `land` requires the lane's Issue but accepts more: [agent-kit#104](https://github.com/Sannrox/agent-kit/issues/104). |
| An Implement-only lane cannot claim | Judgment | The authority ceiling exists only in the conversation. |
| At most three lanes | Enforced | `claim` counts lanes before and after it creates the branch. |
| Never switch, reset, or stash the primary checkout, or run long jobs in it | Judgment | It happens in a local shell, and this repository requires no hooks. |
| Never reuse a worktree for another Issue | Partly | `push` refuses a branch that does not carry the Issue number. A renamed local directory is invisible to it. |
| Parallel lanes must not collide on a shared surface | Judgment | The choice comes before either diff exists. Conflicts that remain are caught at landing. |
| Refresh onto `main` only for a stated reason | Judgment | The reason is not in the commit. |

## Shared skills and Issues

| Rule | Verdict | Check, or why not |
| --- | --- | --- |
| Never edit the stubs or the vendored validator | Enforced | `scripts/validate-workflow-skills.sh` compares them with agent-kit. |
| Do not invent new labels | Judgment | The allowed set is the live label list, so an invented label is a member once it exists. |
| Documentation skills report only, unless asked to apply fixes | Judgment | The request exists only in the conversation. |

## What changed in AGENTS.md

Rules a check fully decides are shortened to name the check, where the prose
still said more than that. Partly enforced and checkable rules keep their
wording until the check exists.

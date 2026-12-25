# ADR 0068: Continue independent steps after a failed step

- Status: Accepted
- Date: 2026-12-25
- Issue: [#1636](https://github.com/Sannrox/tenkai/issues/1636)
- Owner: Tenkai maintainers
- Builds on: [ADR 0043](0043-product-dependencies.md),
  [ADR 0044](0044-product-instances-and-dependency-bindings.md)

## Context

An apply stopped at its first failed step. A plan often covers products that
have nothing to do with each other, so one failure held back all the others: a
new product that could not pull its image kept eight unrelated upgrades from
running. The operator had to fix that failure and plan again first.

## Decision

After a failed step, the apply continues with every step that is not linked to
it, and skips the rest.

- **Linked** means that a contract connects the two instances, in either
  direction, in the release a step deploys or the one it leaves. A binding to
  another provider removes the link. Two steps of one instance are linked, and
  a skipped step holds back its own links in turn.
- **Strict steps** are ordered by more than their contracts: host, cluster
  namespace, provision, re-wrap and issuer steps, routing configuration and
  model runtimes, and the runtime agent's own release. They never run after a
  failure, and nothing runs after one of them fails. A step whose release
  cannot be read is strict too.
- A blocked step, a cancel, an interrupted command, a lost lease and an
  execution error still stop the whole plan.
- The plan ends as failed with the first failure's detail. A skipped step is
  reported as `skipped` with the instance that failed. It deploys nothing and
  records no failed target, so the next plan includes it again.

The links are read when a step fails, not stored. The plan, its digest and its
approvals do not change: they already cover every step, and an approval never
promised that all of them run.

## Consequences

- A plan that failed may have deployed any of its other steps, not only those
  before the failure. Per-step results and `status` say which.
- One apply can report several failures. The first one names the plan's.
- Delegated delivery still stops at the first failed step. So did an environment
  runtime until the [amendment](#amendment-issue-1746).

## Rejected alternatives

- **Ask operators to split plans.** Every operator would repeat the dependency
  analysis the planner already did.
- **Continue with every step.** Dependents would be applied against a provider
  that failed.
- **A setting to choose.** Nobody asked for the old behaviour, and a second
  mode doubles the states to test.

## Amendment (Issue #1746)

An environment runtime follows the same rule. It receives the plan without the
contracts of its releases, so the server works out the links and sends them
with the claimed work: for each step, the earlier steps that must have
succeeded ([protocol](../runtime-protocol-v1.md#steps-after-a-failure)). The
runtime skips by those links and reads no contracts, so the rule stays in one
place.

- **Beside the plan, not in it.** The links are computed when the plan is
  claimed. They are not stored, not in the plan digest and not approved, as in
  an apply on the server. A new plan field would change the digest: during a
  rolling upgrade, an older server or runtime drops the field, computes another
  digest and refuses plans that are already approved.
- **What the runtime decides itself.** A step the plan orders strictly by its
  own shape, such as a host step, never runs after a failure, whatever the
  server sends.
- **Mixed versions stop at the first failure.** The server sends the links only
  to a runtime that names the capability, and a runtime without links runs
  nothing after a failure.
- **Skipped receipts keep their old text.** An older replica reads any other
  text as a failed deployment, and would hold back the release. The plan's
  detail names the instance that failed instead.

Rejected: sending the contracts, which puts a second copy of the rule in the
runtime; and asking the server after each failure, which an environment that is
offline cannot do.

# Tenkai documentation

Tenkai is for governed delivery to environments you do not fully control:
customer-owned, disconnected, or regulated sites, where the server is not
trusted, every change is approved and signed, and runtimes verify what they
apply. If that is not your problem, read
[when not to use Tenkai](../README.md#when-not-to-use-tenkai).

A first unsigned local deploy is [Try it in five minutes](../README.md#try-it-in-five-minutes)
in the root README. A first governed deploy (signed, approved, rollback) is
[Governed deploy in 15 minutes](../README.md#governed-deploy-in-15-minutes).
Signing, approval, and what a runtime verifies are under
[Trust and identity](#trust-and-identity). What Tenkai protects against whom,
how to verify a download, and how to report a vulnerability are in the
[security overview](security.md).

Operator, integrator, and contributor docs. Agents start at
[llms.txt](llms.txt). Pick a section by what you need:

- **[Tutorials](#tutorials)**: learn Tenkai by running a guided path end to end.
- **[How-to guides](#how-to-guides)**: carry out one operational task.
- **[Reference](#reference)**: look up a contract, format, flag, or protocol.
- **[Explanation](#explanation)**: understand why Tenkai is built the way it is.

Several pages still mix these types; each is listed under its main purpose and
will be split over time. Contributor and agent workflow live in
[CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md).

## Tutorials

| Tutorial | What you do |
| --- | --- |
| [Governed deploy in 15 minutes](../README.md#governed-deploy-in-15-minutes) | Sign, approve, apply, and roll back hello-local on a laptop |
| [Sign in to the web console with Keycloak](console-sign-in-with-keycloak.md) | Connect a local Keycloak, sign in to `/ui/` with OIDC, and see your grants |
| [Local minikube dogfood](local-dogfood-minikube.md) | Deliver to a laptop Kubernetes cluster, then repeat with signed multi-environment releases and a software canary |
| [Local Apple `container` cluster](local-dogfood-container-cluster.md) | Create a `container` cluster on Apple silicon, point `local` at its kubeconfig, and apply hello-minikube |
| [Hello minikube example](../examples/hello-minikube/) | The scripts and manual steps behind the minikube path |

## How-to guides

### Agent-facing tasks

| Task | Page |
| --- | --- |
| Machine-oriented index | [llms.txt](llms.txt) |
| Deploy with approval | [tasks/deploy-with-approval.md](tasks/deploy-with-approval.md) |
| Roll back | [tasks/roll-back.md](tasks/roll-back.md) |
| Find why a deploy is blocked | [tasks/explain-blocked-deploy.md](tasks/explain-blocked-deploy.md) |
| Govern agent deployments | [tasks/govern-agent-deployments.md](tasks/govern-agent-deployments.md) |
| Deliver to a disconnected site | [tasks/disconnected-site.md](tasks/disconnected-site.md) |
| Drive `tenkaictl` as an agent | [tenkai skill](../.agents/skills/tenkai/SKILL.md) |

### Operate

| Task | Page |
| --- | --- |
| Install and verify release binaries | [release-binaries.md](release-binaries.md) |
| Run reconciliation, `tenkai-server`, and environment runtimes | [run-tenkai-server.md](run-tenkai-server.md) |
| Install the root-side applier for privileged host releases | [host-releases.md](host-releases.md) |
| Run a cluster on a bare host with one Tenkai | [bare-host.md](bare-host.md) |
| Configure server authentication (bearer tokens, enterprise JWT, OIDC) | [configure-server-authentication.md](configure-server-authentication.md) |
| Sign in against a customer directory (site-local OIDC, no LDAP bind) | [directory-sign-in.md](directory-sign-in.md) |
| Manage environments and maintenance windows | [manage-environments.md](manage-environments.md) |
| Report deployment frequency, lead time, failure rate and time to restore | [delivery-report.md](delivery-report.md) |
| Notify an external system after apply | [deploy-webhooks.md](deploy-webhooks.md) |
| Upgrade, roll back, and recover a product | [upgrade-and-rollback.md](upgrade-and-rollback.md) |
| Deliver Tenkai's own server and console | [deliver-tenkai.md](deliver-tenkai.md) |
| Deploy releases from GitHub | [deploy-from-github.md](deploy-from-github.md) |
| Publish a signed release from CI | [examples/ci-publish](../examples/ci-publish/) |
| Back up and restore embedded state | [backup-restore.md](backup-restore.md) |
| Export a redacted support bundle | [support-bundle.md](support-bundle.md) |
| Export and verify signed audit records | [audit-export.md](audit-export.md) |
| Run the on-site key ceremony | [key-ceremony.md](key-ceremony.md) |
| Run a dark-site local model with site-agent workers | [dark-site.md](dark-site.md) |
| Run a one- or two-node SQLite spoke with a warm standby | [spoke-standby.md](spoke-standby.md) |
| Diagnose a server and watch fleet drift | [server-diagnostics.md](server-diagnostics.md) |
| Observe and execute rollout waves | [rollout-waves.md](rollout-waves.md) |
| Import a signed recall notice and propose a fix-forward wave | [recall-notices.md](recall-notices.md) |
| Run a topology failover drill | [manifest.md#failover-drill](manifest.md#failover-drill) |
| Run a stateful package migration | [package-migrations.md](package-migrations.md) |
| Upgrade across connected, intermittent, and isolated environments | [connectivity-upgrades.md](connectivity-upgrades.md) |
| Build a signed full-stack offline bundle | [offline-bundles.md](offline-bundles.md#build) |
| Import and inspect a signed advisory feed | [offline-bundles.md](offline-bundles.md#advisory-feed) |
| Declare or import environment and product criticality | [manage-environments.md](manage-environments.md#criticality) |
| Run a signed stateful upgrade drill | [examples/package-migration](../examples/package-migration/) |
| Roll out a model, then its routing | [examples/model-routing-rollout](../examples/model-routing-rollout/) |
| Walk through a model-runtime canary | [examples/model-runtime-canary](../examples/model-runtime-canary/) |
| Deliver a workshop module | [examples/workshop-module](../examples/workshop-module/) |
| Drill a two-environment change-set closure | [examples/two-environment-closure](../examples/two-environment-closure/) |

### Maintain and verify Tenkai

| Task | Page |
| --- | --- |
| Tag a release | [RELEASING.md](../RELEASING.md), [release-readiness.md](release-readiness.md) |
| Fail over a multi-replica Postgres hub | [ha-failover-runbook.md](ha-failover-runbook.md) |
| Run the hub HA qualification drill | [ha-failover-runbook.md#qualification-criteria-903](ha-failover-runbook.md#qualification-criteria-903) |
| Promote a one- or two-node SQLite spoke standby | [spoke-standby.md](spoke-standby.md) |
| Compose two local Postgres hubs | [multi-replica-hub-runbook.md](multi-replica-hub-runbook.md) |
| Run the 1,000-environment scale drill | [fleet-workload.md](fleet-workload.md) |
| Check rollout-time budgets | [software-executor.md](software-executor.md#rollout-time-budget) |
| Drill Tenkai delivering `tenkai-server` | [deliver-tenkai.md](deliver-tenkai.md) |

## Reference

| Topic | Page |
| --- | --- |
| Environment variables | [environment-variables.md](environment-variables.md) |
| Capabilities and roadmap | [capabilities.md](capabilities.md) |

### Products and executors

| Topic | Page |
| --- | --- |
| The manifest (`tenkai.toml`) and product kinds | [manifest.md](manifest.md) |
| Software executors (Helm, Kubernetes, Docker host) | [software-executor.md](software-executor.md) |
| Signed software compatibility preflight | [software-compatibility.md](software-compatibility.md) |
| `model_runtime` products | [model-runtime.md](model-runtime.md) |
| vLLM, TGI, and NIM Kubernetes executor | [vllm-kubernetes.md](vllm-kubernetes.md) |
| Policy, eval-suite, agent, prompt, and workshop-module products | [staged-products.md](staged-products.md) |
| Worker pools | [worker-pool.md](worker-pool.md) |
| Dark-site local model profile | [dark-site.md](dark-site.md) |
| Small-footprint dark-site spoke profile | [spoke-standby.md](spoke-standby.md) |
| Workshop modules | [workshop-modules.md](workshop-modules.md) |
| Preview environments | [preview-environments.md](preview-environments.md) |
| Change-set pins | [change-set-pin.md](change-set-pin.md) |
| Advisory plan priors | [plan-priors.md](plan-priors.md) |
| Telemetry spans and metrics | [telemetry.md](telemetry.md) |

### Contracts and formats

| Topic | Page |
| --- | --- |
| Catalog contract | [catalog-contract.md](catalog-contract.md) |
| Delivery manifest profile | [delivery-manifest-profile.md](delivery-manifest-profile.md) |
| Command results (`--output json-v1`) | [command-results.md](command-results.md) |
| 1.0 listed surface | [plans/1.0-surface.md](plans/1.0-surface.md) |
| Remote management lifecycle (HTTP) | [management-lifecycle.md](management-lifecycle.md) |
| Runtime protocol v1 | [runtime-protocol-v1.md](runtime-protocol-v1.md) |
| Runtime capabilities | [runtime-capabilities.md](runtime-capabilities.md) |
| Provider contracts | [provider-contracts.md](provider-contracts.md) |
| Evaluation gate evidence | [evaluation-gate-evidence.md](evaluation-gate-evidence.md) |
| Health and SLO gate evidence | [health-gate-evidence.md](health-gate-evidence.md) |
| Post-deploy webhooks | [deploy-webhooks.md](deploy-webhooks.md) |
| Model-release evidence | [model-release-evidence.md](model-release-evidence.md) |
| Offline bundles | [offline-bundles.md](offline-bundles.md) |
| Development fixtures | [development-fixtures.md](development-fixtures.md) |

### Trust and identity

| Topic | Page |
| --- | --- |
| Security overview, release verification and vulnerability reporting | [security.md](security.md) |
| System threat model | [threat-model.md](threat-model.md) |
| Release signing | [release-signing.md](release-signing.md) |
| Release provenance | [release-provenance.md](release-provenance.md) |
| Family release manifests | [family-release-manifests.md](family-release-manifests.md) |
| Release trains | [release-trains.md](release-trains.md) |
| Plan approval | [plan-approval.md](plan-approval.md) |
| Debug sessions | [debug-sessions.md](debug-sessions.md) |
| Host preflight | [host-preflight.md](host-preflight.md) |
| Key rollover and offline revocation | [key-rollover.md](key-rollover.md) |
| On-site key provider and ceremony | [key-ceremony.md](key-ceremony.md) |
| Authenticated request context contract | [auth-request-context.md](auth-request-context.md) |
| Federated identity | [federated-identity.md](federated-identity.md) |

### Storage and conformance

| Topic | Page |
| --- | --- |
| Postgres tenant store | [postgres-tenant-store.md](postgres-tenant-store.md) |
| Delivery-effect conformance | [delivery-effect-conformance.md](delivery-effect-conformance.md) |
| Tenant isolation conformance | [tenant-isolation-conformance.md](tenant-isolation-conformance.md) |

### Releases

- [1.0 listed surface](plans/1.0-surface.md)
- [Family versioning and tagging](decisions/0040-family-versioning-and-release-policy.md)
- [RELEASING.md](../RELEASING.md)
- [Release 0.10.0 notes](releases/0.10.0.md)
- [Release 0.9.1 notes](releases/0.9.1.md)
- [Release 0.9.0 notes](releases/0.9.0.md)
- [Release 0.8.0 notes](releases/0.8.0.md)
- [Release 0.7.1 notes](releases/0.7.1.md)
- [Release 0.7.0 notes](releases/0.7.0.md)
- [Release 0.6.0 notes](releases/0.6.0.md)
- [Release 0.5.0 notes](releases/0.5.0.md)
- [Release 0.4.2 notes](releases/0.4.2.md)
- [Release 0.4.1 notes](releases/0.4.1.md)
- [Release 0.4.0 notes](releases/0.4.0.md)
- [Release 0.3.2 notes](releases/0.3.2.md)
- [Release 0.3.1 notes](releases/0.3.1.md)
- [Release 0.3.0 notes](releases/0.3.0.md)
- [Release 0.2.0 notes](releases/0.2.0.md)

## Explanation

| Topic | Page |
| --- | --- |
| Architecture | [DESIGN.md](../DESIGN.md) |
| Govern agent deployments | [tasks/govern-agent-deployments.md](tasks/govern-agent-deployments.md) |
| Design history (founding plan and what was decided since) | [design-history.md](design-history.md) |
| Architecture decisions (ADRs) | [decisions/README.md](decisions/README.md) |
| Operational storage and recovery authority | [operational-storage.md](operational-storage.md) |
| Multi-host reconcile ticks | [reconcile-tick-fencing.md](reconcile-tick-fencing.md) |
| Enterprise integration boundary | [enterprise-integration-boundary.md](enterprise-integration-boundary.md) |

### Research

- [Embedded golden-path usability](research/embedded-golden-path-usability.md)
- [Rollout-control simplification](research/rollout-control-simplification.md)
- [Staged-document product kinds](research/staged-document-product-kinds.md)
- [Additional model serving executors](research/additional-model-serving-executors.md)
- [Completion-gated Docker initialization jobs](research/docker-initialization-jobs.md)
- [Software compatibility preflight](research/software-compatibility-preflight.md)
- [OpenShift compatibility of the Kubernetes executors](research/openshift-executor-compatibility.md)
- [OpenShift cluster updates through CVO and MCO](research/openshift-cluster-version-updates.md)
- [Which check enforces each agent rule](research/agent-rule-enforcement.md)

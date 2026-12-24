# Deploy releases from GitHub

GitHub is the artifact source; Tenkai is the delivery plane. A new tag in the
product repository becomes publish → promote → apply, with the same gates,
health probes, and rollback as any other product. The example below delivers
a graph service, `sekai-chisei`, as an ordinary product; Tenkai does not depend
on it.

1. **The product repo owns its manifest**: for example `deploy/tenkai.toml` in
   sekai-chisei, pinning the container image tag that matches
   `product.version`. Keep its deploy commands self-contained (no repo
   checkout needed). See [the manifest](manifest.md).
2. **A release workflow publishes the image**: on tag `v*`, GitHub Actions
   builds and pushes `ghcr.io/<owner>/<repo>:<version>`. The tag also carries
   the detached release signature `deploy/tenkai.sig.json`; see
   [release signing](release-signing.md).
3. **Publish the manifest straight from the tag**, with no checkout:

```bash
release_signature=$(mktemp)
gh api "repos/Sannrox/sekai-chisei/contents/deploy/tenkai.sig.json?ref=v0.2.0" \
  --jq .content | base64 -d > "$release_signature"
gh api "repos/Sannrox/sekai-chisei/contents/deploy/tenkai.toml?ref=v0.2.0" \
  --jq .content | base64 -d | tenkaictl publish - \
    --signature "$release_signature" \
    --trust-roots /etc/tenkai/release-trust.toml
rm -f "$release_signature"
tenkaictl promote sekai-chisei@0.2.0 stable
tenkaictl plan --env local
# Apply needs a signed approval of that exact plan; see plan-approval.md.
tenkaictl apply <plan-id> \
  --approval approval.json \
  --approval-trust-roots /etc/tenkai/plan-approvers.toml
```

## Publish from CI without a fleet management token

A GitHub Actions job publishes with the `publish-release` step from this
repository. It authenticates as a machine principal with
`tenkaictl login --client-credentials`, never with `TENKAI_MANAGEMENT_TOKEN`,
and refuses to run when that token is set. The runner holds the client secret
as an environment-protected secret. The Tenkai server still only verifies the
access token. The step takes no signing key: sign the manifest first.

The server's database must be initialised first; see
[install a server host](run-tenkai-server.md#install-a-server-host).

Grant the CI client's group `capabilities = ["publish"]`, optional
`channels = ["stable"]`, and `kind = "service"`. See
[configure server authentication](configure-server-authentication.md#ci-client-credentials-login)
and the sample workflow in [examples/ci-publish](../examples/ci-publish/).

```yaml
- id: tenkai
  uses: Sannrox/tenkai/.github/actions/publish-release@<tag or commit SHA>
  with:
    manifest: deploy/tenkai.rendered.toml
    signature: ${{ runner.temp }}/tenkai.sig.json
    trust-roots: ${{ runner.temp }}/release-trust.toml
    server-url: ${{ vars.TENKAI_SERVER_URL }}
    client-id: ${{ vars.TENKAI_OIDC_CLIENT_ID }}
    client-secret: ${{ secrets.TENKAI_OIDC_CLIENT_SECRET }}
    channel: stable        # optional; empty publishes only
    # tenkaictl: ./tenkaictl  # default: tenkaictl on PATH
```

The step's `release` output is the published `product@version`. Pin the step
to a Tenkai release tag or full commit SHA, and install a `tenkaictl` of the
same release.

Re-running the same job is safe: the same version with the same signed
manifest is a no-op, even after its artifacts were pruned from the artifact
store, and promoting it again changes nothing. A changed
manifest for the same version fails the step; bump `product.version`. Signing stays fail-closed; do
not pass `--allow-unsigned-development`.

## Ship every build to a test environment

`tenkaictl ship` renders, signs, publishes and promotes one build. The
schedule stays in your CI system or cron; the checked-in manifest is read and
never rewritten:

```bash
export TENKAI_RELEASE_SIGNING_KEY=/run/secrets/nightly.ed25519
export TENKAI_RELEASE_TRUST_ROOTS=/etc/tenkai/release-trust.toml
tenkaictl ship deploy/tenkai.toml --channel nightly
```

- **Version.** Without `--version`, a manifest at `1.2.3` ships as
  `1.2.4-0.<UTC timestamp>` and one at `1.3.0-rc.1` as
  `1.3.0-rc.1.0.<UTC timestamp>`. Each build upgrades the one before it, and a
  later `1.2.4-rc.1`, `1.2.4` or `1.3.0-rc.2` still upgrades the last build. Two
  builds in the same second get the same version, and the second is refused.
  A manifest whose version is not a semantic version needs `--version`.
- **Images.** Tag the image with the version you pass as `--version`, and name
  that tag as `$TENKAI_VERSION` in the deploy commands. `--artifact` and
  `--sbom` pin declared `[[artifacts]]` as in
  [release render](manifest.md#render-before-signing). Publishing such a
  release needs `TENKAI_OCI_STORE` on the host that publishes: the server, or
  this machine with `--target embedded`. A digest that store does not hold is
  refused.
- **Provenance.** The source URL and revision come from the Git checkout that
  holds the manifest, without credentials. Pass `--source-uri` and
  `--revision` outside one, or when `origin` is a local path.
- **Signing.** The key is a seed file or a `pkcs11:` locator. `ship` checks the
  signature against the trust roots first, so a missing or untrusted key
  publishes nothing. There is no unsigned mode. Give the runner its own release
  key, so you can revoke it without touching the key that signs your releases,
  and trust that key only on servers that take these builds.
- **Retry.** If promotion fails after publication, the error names the
  `tenkaictl promote` command that finishes the job. Running `ship` again
  without `--version` ships a new build. Running it again with the same
  `--version` is refused, because each run signs new provenance; promote the
  published release instead.

The environment picks up each build on the next reconcile once it subscribes
to the channel. It waits for a signed approval unless you turn on
[automatic approval](plan-approval.md#set-it-up). After the first `ship` has
created the channel, run once on the Tenkai host:

```bash
tenkaictl env add staging --auto-approve
tenkaictl env subscribe staging my-app=nightly
```

A build that fails its health probe is rolled back and held until the next one.

Sample scheduled workflow: [nightly.yml](../examples/ci-publish/nightly.yml).

Container executors are just shell commands in the manifest; Apple `container`
and Docker both work.

The instance Tenkai deploys should be a separate *workload* instance
(different ports and data) from the control-plane instance Tenkai talks to: the
control plane cannot safely restart its own backend mid-apply.

Tenkai's own server and console follow the same rule, as the `tenkai-server`
catalog product. See [deliver Tenkai with Tenkai](deliver-tenkai.md).

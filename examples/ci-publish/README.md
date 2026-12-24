# Publish a signed release from CI

Sample GitHub Actions workflow for a product repository. It is not a live
workflow in this Tenkai checkout. Copy `publish.yml` into the product repo
as `.github/workflows/publish.yml` and replace the placeholders.

The job renders and signs the manifest, then publishes and promotes it with
the `publish-release` step from `.github/actions/publish-release`, which
authenticates as a machine principal with
`tenkaictl login --client-credentials`. It does not use the fleet
`TENKAI_MANAGEMENT_TOKEN`. Tenkai verifies the access token and never holds
the client secret.

## Server grant

Map the CI client's group (or role) to publish, optionally confined to one
channel:

```toml
[[grants.rules]]
value = "ci-publishers"
capabilities = ["publish"]
channels = ["stable"]
products = ["api"]
kind = "service"
```

See [configure server authentication](../../docs/configure-server-authentication.md#ci-client-credentials-login).

## Secrets on the runner

| Name | Use |
| --- | --- |
| `TENKAI_OIDC_CLIENT_SECRET` | Confidential OIDC client secret. Environment-only; never argv |
| `TENKAI_TRUST_ROOTS` | Public trust-root TOML for `--trust-roots` |
| `TENKAI_RELEASE_SEED` | 32-byte Ed25519 seed used by the product's signing step, not by `tenkai-server` |

`TENKAI_OIDC_CLIENT_ID` and `TENKAI_SERVER_URL` may be variables. Render the
checked-in manifest with `tenkaictl release render` (`--version`, and
`--artifact` / `--sbom` when the release names images), then sign those bytes. The sample writes the rendered manifest next to the source
so `deploy.workdir` still resolves, and the signature under `$RUNNER_TEMP`.
See [the manifest](../../docs/manifest.md#render-before-signing).
The server keeps only public trust roots. Rotate by overlapping public keys,
then removing the old key; see [release signing](../../docs/release-signing.md).
Do not use `--allow-unsigned-development`. `tenkaictl dev sign-release` is
laptop dogfood, not the production signer.

## Scheduled builds

`nightly.yml` ships the default branch to the `nightly` channel every night
with one `tenkaictl ship` command, which signs the release itself. Grant the
client `channels = ["nightly"]`, and give this workflow its own release key
in `TENKAI_NIGHTLY_SEED_BASE64` (the 32-byte seed, base64-encoded). See
[ship every build to a test environment](../../docs/deploy-from-github.md#ship-every-build-to-a-test-environment).

## Idempotent re-run

The same version with the same signed manifest is a no-op, and the promote
changes nothing. A changed manifest for the same version fails the step; bump
`product.version`.

//! `tenkaictl ship`: render, sign, publish, and promote one build.
//!
//! Everything that can be refused locally (rendering, provenance, the signing
//! key, the trust roots) is checked before the first catalog write.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use semver::{BuildMetadata, Prerelease, Version};
use tenkai::manifest::{self, LoadedManifest};
use tenkai::release_signing::{
    ENVELOPE_SCHEMA, Provenance, ReleaseStatement, SignatureEnvelope, TrustRootKind, TrustRoots,
    verify_release,
};
use tenkai::{catalog, client, signer};
use tenkai_http::RemoteFailure;

use crate::authorization::embedded_management_actor;
use crate::catalog_args::ShipArgs;
use crate::release_render::{parse_assignments, render_text};
use crate::remote_catalog::inspect_release;

/// One release, rendered, signed, and verified against the trust roots.
struct Signed {
    loaded: LoadedManifest,
    envelope: SignatureEnvelope,
    roots: TrustRoots,
    spec: String,
    release_id: String,
}

pub(crate) async fn embedded(ctx: &mut client::Ctx, args: ShipArgs) -> Result<()> {
    let actor = embedded_management_actor()?;
    // Promotion needs this schema. A release is immutable, so refuse the
    // shipment before it publishes one that cannot reach a channel (#1743).
    tenkai::ontology::require_canary_schema(ctx).await?;
    let signed = sign(&args)?;
    let signature = SignatureFile::write(&signed.envelope)?;
    let options = catalog::PublishOptions {
        signature: Some(signature.0.clone()),
        trust_roots: Some(args.trust_roots),
        artifact_registry: tenkai::oci_artifact::selected_registry().ok().flatten(),
        ..Default::default()
    };
    match catalog::publish_loaded(ctx, signed.loaded, &options).await {
        Ok(published) => println!("{published}"),
        Err(error) => {
            let absent = matches!(ctx.get(&signed.release_id).await, Ok(None));
            return Err(error.context(unpublished(&signed.spec, &args.channel, absent)));
        }
    }
    let promoted = catalog::promote_expecting(ctx, &actor, &signed.spec, &args.channel, None).await;
    println!(
        "{}",
        promoted.with_context(|| unpromoted(&signed.spec, &args.channel))?
    );
    Ok(())
}

pub(crate) async fn remote(client: &tenkai_http::RemoteClient, args: ShipArgs) -> Result<()> {
    let signed = sign(&args)?;
    let request = tenkai::management_lifecycle::publish_request(
        signed.loaded,
        signed.envelope,
        signed.roots,
    )?;
    match client.publish_release(&request).await {
        Ok(published) => println!("{}", published.message),
        Err(error) => {
            let absent = nothing_to_promote(client, &signed.spec, &error).await;
            return Err(error.context(unpublished(&signed.spec, &args.channel, absent)));
        }
    }
    let promoted = client
        .promote_release_expecting(&signed.spec, &args.channel, None)
        .await;
    println!(
        "{}",
        promoted
            .with_context(|| unpromoted(&signed.spec, &args.channel))?
            .message
    );
    Ok(())
}

/// Whether a failed remote publication left nothing to promote: the request
/// never arrived, or the server refused it and does not hold `spec`. A lost
/// response, or a gateway answering for the server, may hide a publication
/// that still lands, so a lookup proves nothing then.
async fn nothing_to_promote(
    client: &tenkai_http::RemoteClient,
    spec: &str,
    error: &anyhow::Error,
) -> bool {
    match error.downcast_ref::<RemoteFailure>() {
        Some(RemoteFailure::NotSent(_)) => true,
        Some(RemoteFailure::Rejected {
            status: 400..=499, ..
        }) => inspect_release(client, spec, "ship")
            .await
            .is_err_and(|error| {
                matches!(
                    error.downcast_ref::<RemoteFailure>(),
                    Some(RemoteFailure::Rejected { status: 404, .. })
                )
            }),
        _ => false,
    }
}

/// Every ship signs new provenance, so an already published version is
/// refused, and `promote` finishes it. When the version is `absent` that
/// advice would fail too, so the cause stands alone.
fn unpublished(spec: &str, channel: &str, absent: bool) -> String {
    if absent {
        return format!("publishing {spec} failed");
    }
    format!(
        "publishing {spec} failed; if it is already published, use `tenkaictl promote {spec} {channel}`"
    )
}

/// Shipping again would stamp a new version, so name the step that is missing.
fn unpromoted(spec: &str, channel: &str) -> String {
    format!(
        "{spec} is published but not on channel {channel}; finish with `tenkaictl promote {spec} {channel}`"
    )
}

fn sign(args: &ShipArgs) -> Result<Signed> {
    tenkai::ontology::validate_identifier("channel", &args.channel)?;
    let raw = std::fs::read_to_string(&args.manifest)
        .with_context(|| format!("reading manifest {}", args.manifest.display()))?;
    let now = chrono::Utc::now();
    let version = match &args.version {
        Some(version) => version.clone(),
        None => stamped_version(&manifest::parse_raw(&raw)?.product.version, now)?,
    };
    let rendered = render_text(
        &raw,
        Some(&version),
        &parse_assignments("--artifact", &args.artifacts)?,
        &parse_assignments("--sbom", &args.sboms)?,
    )?;
    let source_dir = match args.manifest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let loaded = manifest::load_text(rendered, source_dir)?;
    let manifest_digest = manifest::digest(&loaded.raw);
    let artifact_digest = manifest::identity_digest(
        &loaded.workdir,
        &loaded.manifest.immutable_inputs(),
        &loaded.manifest.artifacts,
    )?;
    let provenance = Provenance {
        source_uri: match &args.source_uri {
            Some(uri) => uri.clone(),
            None => source_uri(source_dir)?,
        },
        revision: match &args.revision {
            Some(revision) => revision.clone(),
            None => git(
                source_dir,
                "--revision",
                &[
                    "describe",
                    "--always",
                    "--dirty",
                    "--abbrev=40",
                    "--exclude=*",
                ],
            )?,
        },
        builder: "tenkaictl ship".into(),
        built_at_unix_ms: now.timestamp_millis(),
        materials: Default::default(),
    };
    provenance.validate()?;
    let key = signer::open_key("ship --signing-key", &args.signing_key)?;
    let mut envelope = SignatureEnvelope {
        schema: ENVELOPE_SCHEMA.into(),
        key_id: String::new(),
        statement: ReleaseStatement {
            manifest_digest,
            artifact_digest,
            provenance,
        },
        signature: String::new(),
    };
    signer::sign_release(&key, &mut envelope)?;
    let roots = TrustRoots::load(&args.trust_roots, TrustRootKind::Release)?;
    verify_release(
        &envelope,
        &roots,
        &envelope.statement.manifest_digest,
        &envelope.statement.artifact_digest,
    )
    .context("the signing key is not accepted by the release trust roots")?;
    let product = &loaded.manifest.product;
    let spec = format!("{}@{}", product.name, product.version);
    let release_id = tenkai::ontology::release_id(&product.name, &product.version);
    Ok(Signed {
        loaded,
        envelope,
        roots,
        spec,
        release_id,
    })
}

/// A version above `base` and above every earlier stamp of it, yet below the
/// next version a person would choose: numeric `0` sorts under any named
/// pre-release, and the timestamp is its own numeric identifier.
fn stamped_version(base: &str, now: chrono::DateTime<chrono::Utc>) -> Result<String> {
    let mut version = Version::parse(base).with_context(|| {
        format!("product.version {base:?} is not a semantic version; pass --version")
    })?;
    let stamp = now.format("%Y%m%d%H%M%S");
    version.pre = if version.pre.is_empty() {
        version.patch = version
            .patch
            .checked_add(1)
            .context("product.version has no next patch; pass --version")?;
        Prerelease::new(&format!("0.{stamp}"))?
    } else {
        Prerelease::new(&format!("{}.0.{stamp}", version.pre))?
    };
    version.build = BuildMetadata::EMPTY;
    Ok(version.to_string())
}

fn source_uri(dir: &Path) -> Result<String> {
    remote_url(&git(dir, "--source-uri", &["remote", "get-url", "origin"])?)
}

/// A Git remote as a provenance URL. Credentials and local paths stay out of
/// the signed statement.
fn remote_url(remote: &str) -> Result<String> {
    let spelled = match remote.split_once(':') {
        Some((host, path)) if !host.contains('/') && !path.starts_with("//") => {
            format!("ssh://{host}/{}", path.trim_start_matches('/'))
        }
        _ => remote.to_string(),
    };
    let mut url = url::Url::parse(&spelled)
        .ok()
        .filter(url::Url::has_host)
        .context("the Git remote \"origin\" is not a network URL; pass --source-uri")?;
    if url.set_username("").is_err() || url.set_password(None).is_err() {
        bail!("the Git remote \"origin\" is not a network URL; pass --source-uri");
    }
    url.set_query(None);
    url.set_fragment(None);
    // An unescaped `@` left in the path can be the tail of a password.
    if url.path().contains('@') {
        bail!("the Git remote \"origin\" may contain credentials; pass --source-uri");
    }
    Ok(url.into())
}

/// Read one provenance value from the Git checkout that holds the manifest.
fn git(dir: &Path, flag: &str, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| format!("running git for the release provenance; pass {flag}"))?;
    if !output.status.success() {
        bail!(
            "git {} failed for the release provenance; pass {flag}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let value = String::from_utf8(output.stdout).context("git output is not UTF-8")?;
    Ok(value.trim().to_string())
}

/// The envelope as the file embedded publication reads, removed on drop.
struct SignatureFile(PathBuf);

impl SignatureFile {
    fn write(envelope: &SignatureEnvelope) -> Result<Self> {
        let file = Self(std::env::temp_dir().join(format!(
            "tenkai-ship-{}.signature.json",
            uuid::Uuid::new_v4()
        )));
        tenkai::atomic_state::write_file(&file.0, &serde_json::to_vec(envelope)?, None)
            .with_context(|| format!("writing {}", file.0.display()))?;
        Ok(file)
    }
}

impl Drop for SignatureFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamped_versions_sort_between_the_manifest_and_the_next_release() {
        let at = |second: i64| chrono::DateTime::from_timestamp(1_800_000_000 + second, 0).unwrap();
        for (base, stamped, next) in [
            ("1.2.3", "1.2.4-0.20270115080000", "1.2.4-alpha"),
            ("1.2.3+build.7", "1.2.4-0.20270115080000", "1.2.4"),
            ("1.3.0-rc.1", "1.3.0-rc.1.0.20270115080000", "1.3.0-rc.2"),
        ] {
            assert_eq!(stamped_version(base, at(0)).unwrap(), stamped);
            let version = |text: &str| Version::parse(text).unwrap();
            let later = version(&stamped_version(base, at(1)).unwrap());
            assert!(version(base) < version(stamped), "{base}");
            assert!(version(stamped) < later, "{base}");
            assert!(later < version(next), "{base}");
        }
        let error = stamped_version("nightly", at(0)).unwrap_err();
        assert!(error.to_string().contains("--version"), "{error}");
    }

    #[test]
    fn provenance_names_the_remote_without_credentials_or_local_paths() {
        for (remote, uri) in [
            (
                "git@git.example.com:team/app.git",
                "ssh://git.example.com/team/app.git",
            ),
            (
                "git.example.com:/team/app.git",
                "ssh://git.example.com/team/app.git",
            ),
            (
                "https://bot:hunter2@git.example.com/team/app",
                "https://git.example.com/team/app",
            ),
            (
                "https://git.example.com/app?token=hunter2",
                "https://git.example.com/app",
            ),
        ] {
            assert_eq!(remote_url(remote).unwrap(), uri);
        }
        for broken in [
            "https://bot:hun@ter/2@git.example.com/app",
            "bot:hun@ter2@git.example.com:team/app",
        ] {
            let error = remote_url(broken).unwrap_err().to_string();
            assert!(!error.contains("ter"), "{error}");
        }
        for local in ["/srv/app.git", "../app", "file:///srv/app.git"] {
            let error = remote_url(local).unwrap_err().to_string();
            assert!(error.contains("--source-uri"), "{error}");
            assert!(!error.contains("srv"), "{error}");
        }
    }
}

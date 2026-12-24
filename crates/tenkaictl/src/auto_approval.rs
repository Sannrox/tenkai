//! `tenkaictl env add --auto-approve`: the key, trust entry and policy that
//! let one environment approve its own plans (#1687).
//!
//! Everything lives beside the embedded database unless the host already
//! names its trust roots. Each step keeps what it finds, so an interrupted
//! run is finished by repeating the command.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use tenkai::approval_policy::{ApprovalPolicy, POLICY_PROVIDER, PolicyMode};
use tenkai::plan_approval::{TRUST_ROOTS_ENV, TrustRootKind, TrustRoots, TrustedSigner};
use tenkai::signer::{ContentSigner, open_or_create_seed_file};
use tenkai::{atomic_state, client, plan};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, Value};

const APPROVAL_DIR_ENV: &str = "TENKAI_PLAN_APPROVAL_DIR";
const TTL_MS: i64 = 60 * 60 * 1_000;

/// Enable automatic approval for the registered environment `env`.
pub(crate) async fn enable(
    ctx: &mut client::Ctx,
    database: &Path,
    env: &str,
    approve_migrations: bool,
) -> Result<()> {
    refuse_other_user(database)?;
    let database = database
        .canonicalize()
        .with_context(|| format!("resolving {}", database.display()))?;
    let state = database.parent().unwrap_or(Path::new("/"));
    let directory = state.join("auto-approval");
    let key_path = directory.join(format!("{env}.ed25519"));
    let policy_path = directory.join(format!("{env}.policy.toml"));
    let bound = plan::plan_approval_policy(ctx, env).await?;
    if let Some(bound) = bound.as_ref().filter(|bound| **bound != policy_path) {
        bail!(
            "environment {env} already has the approval policy {}; edit it, or run `tenkaictl env approval-policy clear {env}` first",
            bound.display()
        );
    }
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    // Two runs may mint the same key.
    let lock = File::create(directory.join(".lock"))?;
    lock.lock()?;

    // The policy is written last, then bound. Once either is there, a missing
    // file or trust entry was taken away on purpose and is not brought back.
    if bound.is_some() && !policy_path.exists() {
        bail!(
            "{} was removed; restore it, or run `tenkaictl env approval-policy clear {env}` and then this command for a new policy",
            policy_path.display()
        );
    }
    let complete = policy_path.exists();
    if complete && !key_path.exists() {
        bail!(
            "{} was removed; to create a new key, also remove {} and its entry in the trust roots",
            key_path.display(),
            policy_path.display()
        );
    }
    let signer = open_or_create_seed_file("env add --auto-approve", &key_path)?;
    let trust = setting(TRUST_ROOTS_ENV, state.join("plan-approval-trust.toml"))?;
    trust_signer(&trust, env, &signer, !complete)?;
    ensure_policy(&policy_path, &key_path, approve_migrations)?;
    let approvals = setting(APPROVAL_DIR_ENV, state.join("approvals"))?;
    if bound.is_none() {
        println!(
            "{}",
            plan::set_plan_approval_policy(ctx, env, &policy_path).await?
        );
    }
    println!("{env} approves its own plans once reconcile or the server runs with:");
    println!("  {APPROVAL_DIR_ENV}={}", approvals.display());
    println!("  {TRUST_ROOTS_ENV}={}", trust.display());
    Ok(())
}

/// A key only root can read would leave the server unable to approve.
fn refuse_other_user(database: &Path) -> Result<()> {
    let owner = std::fs::metadata(database)
        .with_context(|| format!("inspecting {}", database.display()))?
        .uid();
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != owner {
        bail!(
            "run env add --auto-approve as the user that owns {}, so Tenkai can read the key it creates",
            database.display()
        );
    }
    Ok(())
}

/// The absolute path the host setting `name` holds, or `default`.
fn setting(name: &str, default: PathBuf) -> Result<PathBuf> {
    match std::env::var_os(name) {
        Some(path) => std::path::absolute(&path).with_context(|| format!("resolving {name}")),
        None => Ok(default),
    }
}

/// Trust `signer` in the plan-approval roots at `path`, for automatic
/// approvals of `env` only. Existing entries and comments stay as they are.
/// Without `may_add` a missing entry is an error.
fn trust_signer(path: &Path, env: &str, signer: &impl ContentSigner, may_add: bool) -> Result<()> {
    let mut entry = TrustedSigner::new(
        signer.key_id(),
        format!("auto-approval-{env}"),
        base64::engine::general_purpose::STANDARD.encode(signer.public_key()),
    );
    entry.environments = vec![env.into()];
    entry.providers = vec![POLICY_PROVIDER.into()];
    let block = toml::to_string(&BTreeMap::from([("signers", [&entry])]))?;

    // Replace the file a link names, not the link.
    let path = &path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    // Databases may share the trust file, so its directory is the lock.
    let directory = path
        .parent()
        .with_context(|| format!("{} is not a file", path.display()))?;
    let lock = File::open(directory).with_context(|| format!("opening {}", directory.display()))?;
    lock.lock()?;

    let current = match atomic_state::read_optional(path)? {
        Some(raw) => {
            String::from_utf8(raw).with_context(|| format!("{} is not UTF-8", path.display()))?
        }
        None => String::new(),
    };
    let mut document: DocumentMut = current
        .parse()
        .with_context(|| format!("parsing {}", path.display()))?;
    // A file without signers is not valid roots yet; this entry completes it.
    let signers = match document.get("signers") {
        Some(_) => {
            toml::from_str::<TrustRoots>(&current)
                .with_context(|| format!("parsing {}", path.display()))?
                .signers
        }
        None => Vec::new(),
    };
    if let Some(known) = signers.iter().find(|it| it.key_id == entry.key_id) {
        if known.environments == entry.environments && known.providers == entry.providers {
            return Ok(());
        }
        bail!(
            "{} trusts {} beyond automatic approval of {env}; its entry must be:\n\n{block}",
            path.display(),
            entry.key_id
        );
    }
    if let Some(other) = signers.iter().find(|it| it.identity == entry.identity) {
        bail!(
            "{} already trusts another key as {}: {}; if nothing uses that key any more, remove its entry and run the command again",
            path.display(),
            entry.identity,
            other.key_id
        );
    }
    if document.is_empty() {
        document["version"] = toml_edit::value(1);
    }
    append_signer(&mut document, &block)?;
    let text = document.to_string();
    toml::from_str::<TrustRoots>(&text)
        .map_err(anyhow::Error::from)
        .and_then(|roots| roots.validate(TrustRootKind::PlanApproval))
        .with_context(|| format!("{} is not a valid trust-roots file", path.display()))?;
    // The whole file: an entry alone does not fit every form of it.
    let by_hand = |cause: &str| {
        anyhow::anyhow!(
            "{} does not trust the automatic signer of {env} ({cause}); to trust it, make this the content of the file and run the command again:\n\n{text}",
            path.display()
        )
    };
    if !may_add {
        return Err(by_hand("its entry was removed"));
    }
    let mode = match std::fs::metadata(path) {
        Ok(found) if found.permissions().readonly() => {
            return Err(by_hand("the file is read-only"));
        }
        Ok(found) => found.permissions().mode() & 0o777,
        Err(_) => 0o644,
    };
    atomic_state::write_file(path, text.as_bytes(), Some(mode))
        .map_err(|error| by_hand(&format!("{error:#}")))
}

/// Add the one signer in `block` to `document`, in the form it already uses.
fn append_signer(document: &mut DocumentMut, block: &str) -> Result<()> {
    let block: DocumentMut = block.parse()?;
    let signer = block["signers"]
        .as_array_of_tables()
        .and_then(|signers| signers.get(0))
        .context("rendering the trust entry")?;
    // Keep the position unset, so the entry lands after every table there.
    let signer: Table = signer
        .iter()
        .map(|(key, item)| (key, item.clone()))
        .collect();
    match document.get_mut("signers") {
        Some(Item::ArrayOfTables(signers)) => signers.push(signer),
        Some(Item::Value(Value::Array(signers))) if !signers.is_empty() => {
            signers.push(signer.into_inline_table());
        }
        _ => {
            let mut signers = ArrayOfTables::new();
            signers.push(signer);
            document["signers"] = Item::ArrayOfTables(signers);
        }
    }
    Ok(())
}

/// Create the policy at `path`, or check that the one there does what was
/// asked. It is never rewritten: an operator may have edited it.
fn ensure_policy(path: &Path, key: &Path, approve_migrations: bool) -> Result<()> {
    if !path.exists() {
        let key = key
            .to_str()
            .with_context(|| format!("{} is not UTF-8", key.display()))?;
        let mut text = format!(
            "version = 1\nmode = \"auto\"\nttl_ms = {TTL_MS}\nauto_signer_key = {}\n",
            toml::Value::from(key)
        );
        if approve_migrations {
            text.push_str("auto_approve_migrations = true\n");
        }
        return atomic_state::write_file(path, text.as_bytes(), Some(0o600));
    }
    let policy = ApprovalPolicy::load(path)?;
    if policy.mode != PolicyMode::Auto || policy.auto_signer_key.as_deref() != Some(key) {
        bail!(
            "{} was edited and no longer approves with {}; it is not replaced",
            path.display(),
            key.display()
        );
    }
    if approve_migrations && !policy.auto_approve_migrations {
        bail!(
            "{} leaves migrations to a person and is not replaced; set auto_approve_migrations = true there",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shape of an operator's trust file gains the entry and keeps its
    /// own content.
    #[test]
    fn a_signer_joins_any_form_of_trust_file() {
        let key = |id: char| format!("\"sha256:{}\"", id.to_string().repeat(64));
        let block = format!(
            "[[signers]]\nkey_id = {}\nidentity = \"auto\"\npublic_key = \"b\"\n",
            key('b')
        );
        let table = format!(
            "# on call\n[[signers]] # ann\nkey_id = {}\nidentity = \"ann\"\npublic_key = \"a\"\n",
            key('a')
        );
        let inline = format!(
            "signers = [{{ key_id = {}, identity = \"ann\", public_key = \"a\" }}] # on call\n",
            key('a')
        );
        for (signers, count) in [
            (table.as_str(), 2),
            (inline.as_str(), 2),
            ("signers = []\n", 1),
            ("# none left\n", 1),
        ] {
            let mut document: DocumentMut = format!("version = 1\n{signers}").parse().unwrap();
            append_signer(&mut document, &block).unwrap();
            let text = document.to_string();
            let roots: TrustRoots = toml::from_str(&text).unwrap();
            assert_eq!(roots.signers.len(), count, "{text}");
            assert_eq!(roots.signers[count - 1].identity, "auto", "{text}");
            assert_eq!(text.contains("# on call"), count == 2, "{text}");
        }
    }
}

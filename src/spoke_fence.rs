//! The fence between copies of one spoke store (#1693, ADR 0066).
//!
//! Restoring a backup rewinds every lease inside the store, so a store alone
//! cannot tell whether another copy was promoted after it. The shared lease
//! folder can: each promotion spends one of its tokens, the promotion's
//! epoch. A host with [`LEASE_DIR_ENV`] set checks before every environment
//! lease grant and renewal, and so right before each deploy command, that
//! its store was promoted where it lies and that no later promotion exists.
//! A folder that cannot be read refuses as well.
//!
//! The check and the deploy command are two steps. A host that stalls between
//! them can still start one command after a later promotion. That command
//! carries the older generation, because execution generations start at the
//! promotion's epoch ([`next_execution_generation`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result};

use crate::storage::OperationalStore;

/// The folder that `spoke-standby promote --lease-dir` claims.
pub const LEASE_DIR_ENV: &str = "TENKAI_SPOKE_LEASE_DIR";
/// The lease in the shared folder whose tokens are promotion epochs.
pub(crate) const LEASE_NAME: &str = "spoke";
/// Promotion generations are `epoch << EPOCH_SHIFT` or above: the high bits
/// are the shared folder's fencing token, the low bits count grants on one
/// copy within that epoch.
pub(crate) const EPOCH_SHIFT: u32 = 32;
/// A network mount that hangs must not hang the apply. Below the 7.5 s one
/// execution lease renewal may take.
const FOLDER_TIMEOUT: Duration = Duration::from_secs(5);

/// The generation after `current` for a claim that executes work, in a store
/// whose highest writer generation is `writer`. It starts at the epoch the
/// store was promoted in, so copies promoted apart never issue the same one.
/// Stores that were never promoted count from 1.
pub fn next_execution_generation(current: Option<u64>, writer: u64) -> u64 {
    let epoch_start = writer >> EPOCH_SHIFT << EPOCH_SHIFT;
    current.unwrap_or(0).max(epoch_start).saturating_add(1)
}

/// Why this copy of the spoke store may not execute work.
#[derive(Debug, thiserror::Error)]
pub enum SpokeRefusal {
    #[error(
        "this spoke store was never promoted at its current path; run `tenkaictl spoke-standby promote` on it before it applies"
    )]
    NotPromoted,
    #[error(
        "this spoke was promoted at generation {promoted}, and the shared lease folder records a later promotion from generation {latest}; stop this spoke, or promote it again"
    )]
    Superseded { promoted: u64, latest: u64 },
    #[error(
        "the shared lease folder has no record of this spoke's promotion at generation {promoted}; restore the folder it was promoted with, or promote again"
    )]
    UnknownPromotion { promoted: u64 },
    #[error("the shared lease folder {dir} {problem}; applies stop until it can be read")]
    Folder { dir: String, problem: String },
}

/// One host's store and the shared lease folder it answers to.
#[derive(Debug, Clone)]
pub struct SpokeFence {
    lease_dir: PathBuf,
    /// Written beside the store by its promotion and never part of a backup,
    /// so a restored copy does not have it.
    promotion: PathBuf,
}

impl SpokeFence {
    pub fn new(lease_dir: impl Into<PathBuf>, store: &Path) -> Self {
        Self {
            lease_dir: lease_dir.into(),
            promotion: crate::spoke_standby::promotion_path(store),
        }
    }

    /// The fence of the store at `store`, when [`LEASE_DIR_ENV`] is set.
    pub fn from_env(store: &Path) -> Result<Option<Self>> {
        let Some(dir) = std::env::var_os(LEASE_DIR_ENV) else {
            return Ok(None);
        };
        // An empty value would silently drop the fence.
        anyhow::ensure!(!dir.is_empty(), "{LEASE_DIR_ENV} is set but empty");
        Ok(Some(Self::new(dir, store)))
    }

    /// Refuse unless `store` is the copy promoted last.
    pub(crate) async fn require_writer(&self, store: &dyn OperationalStore) -> Result<()> {
        let recorded = writer_generation(store)?;
        let promoted = crate::spoke_standby::written_promotion(&self.promotion)?
            .filter(|generation| *generation == recorded)
            .ok_or(SpokeRefusal::NotPromoted)?;
        let latest = self.last_epoch().await?;
        match (promoted >> EPOCH_SHIFT).cmp(&latest) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Less => Err(SpokeRefusal::Superseded {
                promoted,
                latest: latest << EPOCH_SHIFT,
            }
            .into()),
            std::cmp::Ordering::Greater => Err(SpokeRefusal::UnknownPromotion { promoted }.into()),
        }
    }

    async fn last_epoch(&self) -> Result<u64, SpokeRefusal> {
        let refusal = |problem: String| SpokeRefusal::Folder {
            dir: self.lease_dir.display().to_string(),
            problem,
        };
        let (send, receive) = tokio::sync::oneshot::channel();
        let dir = self.lease_dir.clone();
        // A plain thread: the runtime waits for its blocking tasks when it
        // shuts down, and a read of a dead mount may never return.
        std::thread::Builder::new()
            .name("spoke-lease-folder".into())
            .spawn(move || {
                let _ = send.send(read_last_epoch(&dir));
            })
            .map_err(|error| refusal(format!("could not be read: {error}")))?;
        match tokio::time::timeout(FOLDER_TIMEOUT, receive).await {
            Ok(Ok(read)) => read.map_err(|error| refusal(format!("could not be read: {error:#}"))),
            Ok(Err(_)) => Err(refusal("could not be read".into())),
            Err(_) => Err(refusal(format!(
                "did not answer within {} s",
                FOLDER_TIMEOUT.as_secs()
            ))),
        }
    }
}

fn read_last_epoch(dir: &Path) -> Result<u64> {
    use fencing_lease::LeaseStore as _;
    // The lease store creates what is missing, which would turn an unmounted
    // folder into an empty one.
    std::fs::metadata(dir.join(format!("{LEASE_NAME}.lease")))
        .context("no promotion is recorded in it, or it is not mounted")?;
    let name = fencing_lease::LeaseName::new(LEASE_NAME)?;
    Ok(fencing_lease::FileStore::new(dir)?.last_token(&name)?.get())
}

/// The highest writer lease generation of any environment in `store`. A
/// promotion names one environment and makes the whole store the writer.
fn writer_generation(store: &dyn OperationalStore) -> Result<u64> {
    let mut highest = 0;
    for environment in store.list_active_environment_ids()? {
        if let Some(lease) = store.current_lease(&environment)? {
            highest = highest.max(lease.generation);
        }
    }
    Ok(highest)
}

//! Operational events over signed webhooks (#724).
//!
//! Besides apply outcomes, webhook endpoints may subscribe to operational
//! events. Environment-scoped events go to that environment's webhooks and
//! subscribed product webhooks, once per URL: `plan.held`,
//! `plan.awaiting_approval`, `hold.automatic`, and `health.stale`.
//! `import.failed` stays on the environment webhooks. Product-scoped
//! `release.recalled` fans out to the product webhooks and subscribed
//! environment webhooks, recorded on the host outbox so it is not stored
//! under a product name as if it were an environment. Host-scoped events
//! go to the host webhook list in
//! `TENKAI_HOST_WEBHOOKS` (the same JSON shape as environment webhooks):
//! `backup.stale`, `clock.drift` and `trust.expiring` (#775). An
//! endpoint receives an operational event only when it lists it.
//!
//! Each event fires once per transition. Its outbox id is derived from the
//! endpoint, the event, its scope and a transition key (for example the plan
//! id and hold scope), and enqueueing an id that already exists is a no-op, so
//! producers that see the same state on every reconcile tick enqueue once.
//! Delivery uses its own outbox kind and envelope, signed and retried like
//! deploy webhooks; a version that does not know the kind never claims it.
//! Payloads carry identities and codes only, never free text such as a hold
//! reason or an error message.

use std::time::Duration;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::deploy_webhook::{OperationalEvent, WebhookEndpoint, WebhookSecrets};
use crate::provider_event::{ProviderEventStore, deliver_optional_event, provider_event_record};
use crate::providers::{
    DeliveryStatus, EvidenceBinding, PROVIDER_CONTRACT_VERSION, ProviderError, ProviderEvent,
};
use crate::storage::{OperationalStore, ProviderEventPosition, ProviderEventRecord};

pub const OPERATIONAL_WEBHOOK_KIND: &str = "operational_webhook";
pub const OPERATIONAL_EVENT_SCHEMA: &str = "tenkai.operational_event.v1";
pub(crate) const ENVELOPE_SCHEMA: &str = "tenkai.operational_event.envelope.v1";
pub const HOST_WEBHOOKS_ENV: &str = "TENKAI_HOST_WEBHOOKS";
/// Outbox scope of host events; not a valid environment name.
pub const HOST_SCOPE: &str = "_host";

/// The JSON posted to an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalPayload {
    pub schema: String,
    pub event: String,
    /// Empty for a host event.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub environment: String,
    /// What the event is about: a plan id, an import id, a backup or `clock`.
    pub resource: String,
    /// A short code, for example a hold scope or a clock state.
    pub code: String,
    /// Bound from the outbox on first delivery, so retries keep one payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    schema: String,
    url: String,
    secret_env: String,
    event: String,
    body: OperationalPayload,
    /// Configuration that caused this delivery, read back by delivery
    /// status. Never posted; only `body` is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sources: Vec<crate::deploy_webhook::DeliverySource>,
}

/// One transition to announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition<'a> {
    pub event: OperationalEvent,
    /// The environment, or [`HOST_SCOPE`].
    pub scope: &'a str,
    pub resource: &'a str,
    pub code: &'a str,
    /// Distinguishes this transition from a later one of the same resource.
    pub key: &'a str,
}

/// Outbox records announcing `transition` to every endpoint that lists it.
/// Invalid endpoints are skipped: announcing must never fail the caller.
pub fn records(
    endpoints: &[WebhookEndpoint],
    transition: &Transition<'_>,
    now: i64,
) -> Vec<ProviderEventRecord> {
    endpoints
        .iter()
        .filter(|endpoint| endpoint.validate().is_ok() && endpoint.notifies(transition.event))
        .filter_map(|endpoint| record(endpoint, transition, now).ok())
        .collect()
}

fn record(
    endpoint: &WebhookEndpoint,
    transition: &Transition<'_>,
    now: i64,
) -> Result<ProviderEventRecord, ProviderError> {
    let body = OperationalPayload {
        schema: OPERATIONAL_EVENT_SCHEMA.into(),
        event: transition.event.as_str().into(),
        environment: if transition.scope == HOST_SCOPE {
            String::new()
        } else {
            transition.scope.into()
        },
        resource: transition.resource.into(),
        code: transition.code.into(),
        observed_at: None,
    };
    let envelope = Envelope {
        schema: ENVELOPE_SCHEMA.into(),
        url: endpoint.url.clone(),
        secret_env: endpoint.secret_env.clone(),
        event: transition.event.as_str().into(),
        body,
        sources: endpoint.sources_for(|own| own.notifies(transition.event)),
    };
    let mut identity = Sha256::new();
    for value in [
        endpoint.url.as_str(),
        transition.event.as_str(),
        transition.scope,
        transition.resource,
        transition.key,
    ] {
        identity.update((value.len() as u64).to_le_bytes());
        identity.update(value.as_bytes());
    }
    let id = format!("tenkai:operational-event:v1:{:x}", identity.finalize());
    // The outbox binds every event to digests; an operational event binds to
    // its own identity, which is all it has.
    let binding = EvidenceBinding {
        contract_version: PROVIDER_CONTRACT_VERSION,
        release_digest: format!("sha256:{:x}", Sha256::digest(transition.event.as_str())),
        plan_digest: format!("sha256:{:x}", Sha256::digest(&id)),
        configuration_digest: format!("sha256:{:x}", Sha256::digest(endpoint.url.as_bytes())),
        environment_id: transition.scope.into(),
    };
    provider_event_record(
        OPERATIONAL_WEBHOOK_KIND,
        &ProviderEvent {
            id,
            binding,
            payload_json: serde_json::to_string(&envelope)?,
            collected_at_ms: None,
            source_sequence: None,
        },
        now,
    )
}

/// Enqueue `transition` for `endpoints`. Failures are logged, never returned:
/// a sink, or the outbox, must not block reconcile, apply or import.
/// Returns whether every record was enqueued, so a caller tracking
/// transitions can try again.
pub fn announce(
    store: &dyn OperationalStore,
    endpoints: &[WebhookEndpoint],
    transition: &Transition<'_>,
    now: i64,
) -> bool {
    let mut enqueued = true;
    let digests = crate::smtp_digest::records(crate::smtp_digest::installed(), transition, now);
    for record in records(endpoints, transition, now)
        .into_iter()
        .chain(digests)
    {
        if let Err(error) = store.enqueue_provider_event(&record) {
            eprintln!(
                "tenkai.operational_event outcome=enqueue_failed event={} detail={error}",
                transition.event.as_str()
            );
            enqueued = false;
        }
    }
    enqueued
}

/// Host webhooks from `TENKAI_HOST_WEBHOOKS` (a JSON list of endpoints).
pub fn host_endpoints_from_env() -> Result<Vec<WebhookEndpoint>> {
    match std::env::var(HOST_WEBHOOKS_ENV) {
        Ok(raw) if !raw.trim().is_empty() => crate::deploy_webhook::parse_endpoints_json(&raw)
            .with_context(|| format!("parsing {HOST_WEBHOOKS_ENV}")),
        _ => Ok(Vec::new()),
    }
}

/// When the hold behind a held plan's scope key (`environment:<env>` or
/// `channel:<product>/<channel>`) was set.
async fn hold_set_at(ctx: &mut crate::client::Ctx, scope: &str) -> Option<i64> {
    use crate::delivery_hold::HoldScope;
    let scope = if let Some(environment) = scope.strip_prefix("environment:") {
        HoldScope::environment(environment)
    } else {
        let (product, channel) = scope.strip_prefix("channel:")?.split_once('/')?;
        HoldScope::channel(product, channel)
    };
    if let Some(hold) = crate::delivery_hold::get(ctx, &scope).await.ok().flatten() {
        return Some(hold.held_at);
    }
    let HoldScope::Environment(environment) = &scope else {
        return None;
    };
    crate::delivery_hold::active_freeze(ctx, environment, crate::now_millis())
        .await
        .ok()
        .flatten()
        .map(|freeze| freeze.from_ms)
}

/// Announce every failed import in `staging` not yet announced, to its
/// environment's webhooks, and mark it once the outbox has it. Called after a
/// failed import and on a schedule, so a crash or a full outbox only delays it.
pub async fn announce_failed_imports(
    ctx: &mut crate::client::Ctx,
    store: &dyn OperationalStore,
    staging: &std::path::Path,
    now: i64,
) {
    let Ok(failures) = crate::offline_import::unannounced_failures(staging) else {
        return;
    };
    for job in failures {
        let Ok(endpoints) =
            crate::deploy_webhook::list_environment_webhooks(ctx, &job.environment).await
        else {
            continue;
        };
        // A moved-aside attempt carries `<id>@<started>`; announce it under
        // its job id, keyed by the attempt, as when it was current.
        let resource = job.id.split('@').next().unwrap_or(&job.id).to_string();
        let key = format!("{resource}|{}", job.started_at_ms);
        let announced = announce(
            store,
            &endpoints,
            &Transition {
                event: OperationalEvent::ImportFailed,
                scope: &job.environment,
                resource: &resource,
                code: "failed",
                key: &key,
            },
            now,
        );
        // Not marked (an import holds the lock, or an error): the next pass
        // announces again with the same key, which the outbox deduplicates.
        if announced && let Err(error) = crate::offline_import::mark_announced(staging, &job) {
            eprintln!("tenkai.operational_event outcome=mark_failed detail={error:#}");
        }
    }
}

/// Announce the held and approval-waiting plans of one reconcile tick, plus
/// stale instance health, to each environment's unioned owner webhooks.
pub async fn announce_tick(
    ctx: &mut crate::client::Ctx,
    store: &dyn OperationalStore,
    report: &crate::reconciler::TickReport,
    now: i64,
) {
    use crate::reconciler::EnvironmentStatus;
    for result in &report.environments {
        announce_stale_health(ctx, store, &result.environment, now).await;
        let (event, plan_id, code) = match &result.status {
            EnvironmentStatus::Held { plan_id, scope, .. } => {
                (OperationalEvent::PlanHeld, plan_id, scope.as_str())
            }
            EnvironmentStatus::AwaitingApproval { plan_id, .. } => {
                (OperationalEvent::PlanAwaitingApproval, plan_id, "approval")
            }
            _ => continue,
        };
        let Ok(endpoints) =
            crate::owner::environment_notification_endpoints(ctx, &result.environment).await
        else {
            continue;
        };
        // Nothing to tell when no webhook and no SMTP sink listens.
        if endpoints.is_empty() && crate::smtp_digest::installed().is_empty() {
            continue;
        }
        // A hold cleared and set again is a new occurrence: key it by when
        // the hold was set, so a repeated tick dedups and a new hold does not.
        let occurrence = match &result.status {
            EnvironmentStatus::Held { scope, .. } => hold_set_at(ctx, scope).await,
            _ => None,
        };
        let key = format!("{plan_id}|{code}|{}", occurrence.unwrap_or_default());
        announce(
            store,
            &endpoints,
            &Transition {
                event,
                scope: &result.environment,
                resource: plan_id,
                code,
                key: &key,
            },
            now,
        );
    }
}

async fn announce_stale_health(
    ctx: &mut crate::client::Ctx,
    store: &dyn OperationalStore,
    environment: &str,
    now: i64,
) {
    let Ok(env_obj) = crate::environment::environment(ctx, environment).await else {
        return;
    };
    let max_age_ms = crate::instance_health::max_age_ms(&env_obj);
    let Ok(observations) = crate::instance_health::reported(ctx, environment).await else {
        return;
    };
    let Ok(endpoints) = crate::owner::environment_notification_endpoints(ctx, environment).await
    else {
        return;
    };
    if endpoints.is_empty() && crate::smtp_digest::installed().is_empty() {
        return;
    }
    for (instance, observation) in observations {
        if now.saturating_sub(observation.observed_at_ms) <= max_age_ms {
            continue;
        }
        let key = format!("{instance}|{}", observation.observed_at_ms);
        announce(
            store,
            &endpoints,
            &Transition {
                event: OperationalEvent::HealthStale,
                scope: environment,
                resource: &instance,
                code: "stale",
                key: &key,
            },
            now,
        );
    }
}

/// Edge detection for host events: announces when backup age turns `stale`
/// or `missing`, and when the clock turns `warn` or `refuse`, once per turn.
/// A process that starts in a bad state announces it once. An announcement
/// the outbox did not fully take is retried with the same key, so endpoints
/// that already have it see no duplicate.
#[derive(Debug, Default)]
pub struct HostWatch {
    backup: Condition,
    clock: Condition,
    trust: Condition,
    /// Where announcements still waiting for the outbox are kept, so a
    /// restart retries them; `None` keeps them in memory only.
    state: Option<std::path::PathBuf>,
}

/// One host announcement the outbox has not taken yet, as persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingHostAlert {
    event: OperationalEvent,
    state: String,
    key: String,
}

#[derive(Debug, Default)]
struct Condition {
    /// The bad state last announced, or `None` while healthy.
    announced: Option<&'static str>,
    /// Announcements the outbox has not fully taken, with their keys. They
    /// are retried until it does, whatever the condition is by then.
    pending: Vec<(String, String)>,
}

impl Condition {
    fn observe(
        &mut self,
        store: &dyn OperationalStore,
        endpoints: &[WebhookEndpoint],
        event: OperationalEvent,
        resource: &str,
        // `None` when this condition is not monitored (pending alerts are
        // still retried); otherwise the state when bad, `None` when healthy.
        health: Option<Option<&'static str>>,
        now: i64,
    ) -> Vec<String> {
        let mut delivered = Vec::new();
        let announce_one = |state: &str, key: &str| {
            announce(
                store,
                endpoints,
                &Transition {
                    event,
                    scope: HOST_SCOPE,
                    resource,
                    code: state,
                    key,
                },
                now,
            )
        };
        self.pending.retain(|(state, key)| {
            let sent = announce_one(state, key);
            if sent {
                delivered.push(key.clone());
            }
            !sent
        });
        let Some(bad) = health else {
            return delivered;
        };
        let Some(state) = bad else {
            self.announced = None;
            return delivered;
        };
        if self.announced == Some(state) {
            return delivered;
        }
        self.announced = Some(state);
        let key = format!("{state}|{now}");
        if announce_one(state, &key) {
            delivered.push(key);
        } else {
            self.pending.push((state.to_string(), key));
        }
        delivered
    }
}

impl HostWatch {
    /// A watch that keeps announcements waiting for the outbox in `path`
    /// (JSON), and retries any left there by an earlier process.
    pub fn with_state_file(path: std::path::PathBuf) -> Self {
        let mut watch = Self {
            state: Some(path.clone()),
            ..Self::default()
        };
        let pending: Vec<PendingHostAlert> = std::fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        watch.adopt(pending);
        watch
    }

    /// Merge this watch's pending alerts into the state file under a lock,
    /// then adopt the merged list. A server sharing the file (an overlapping
    /// restart) keeps its alerts, and an alert leaves the file only once some
    /// process delivered it. Retrying another's alert is safe: the outbox
    /// takes each key once.
    fn save(&mut self, delivered: &[String]) {
        let Some(path) = self.state.clone() else {
            return;
        };
        let saved = (|| -> Result<Vec<PendingHostAlert>> {
            let lock = std::fs::File::create(path.with_extension("lock"))?;
            lock.lock()?;
            let mut pending: Vec<PendingHostAlert> = std::fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            for alert in self.alerts() {
                if !pending.contains(&alert) {
                    pending.push(alert);
                }
            }
            pending.retain(|alert| !delivered.contains(&alert.key));
            if pending.is_empty() {
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(error.into());
                    }
                    _ => {}
                }
            } else {
                crate::atomic_state::write_json_verified(
                    &path,
                    &pending,
                    |_: &Vec<PendingHostAlert>| Ok(()),
                )?;
            }
            Ok(pending)
        })();
        match saved {
            Ok(pending) => self.adopt(pending),
            Err(error) => {
                eprintln!("tenkai.operational_event outcome=state_unsaved detail={error:#}")
            }
        }
    }

    fn alerts(&self) -> Vec<PendingHostAlert> {
        [
            (OperationalEvent::BackupStale, &self.backup),
            (OperationalEvent::ClockDrift, &self.clock),
            (OperationalEvent::TrustExpiring, &self.trust),
        ]
        .into_iter()
        .flat_map(|(event, condition)| {
            condition
                .pending
                .iter()
                .map(move |(state, key)| PendingHostAlert {
                    event,
                    state: state.clone(),
                    key: key.clone(),
                })
        })
        .collect()
    }

    fn adopt(&mut self, pending: Vec<PendingHostAlert>) {
        self.backup.pending.clear();
        self.clock.pending.clear();
        self.trust.pending.clear();
        for alert in pending {
            let condition = match alert.event {
                OperationalEvent::ClockDrift => &mut self.clock,
                OperationalEvent::TrustExpiring => &mut self.trust,
                _ => &mut self.backup,
            };
            condition.pending.push((alert.state, alert.key));
        }
    }

    pub fn observe(
        &mut self,
        store: &dyn OperationalStore,
        endpoints: &[WebhookEndpoint],
        backup: Option<&crate::backup::BackupHealth>,
        clock: Option<&crate::clock_guard::ClockHealth>,
        trust: Option<crate::trust_posture::TrustStatus>,
        now: i64,
    ) {
        let backup = backup.map(|backup| {
            matches!(backup.state, "stale" | "missing" | "unreadable").then_some(backup.state)
        });
        let clock =
            clock.map(|clock| matches!(clock.state, "warn" | "refuse").then_some(clock.state));
        let mut delivered = self.backup.observe(
            store,
            endpoints,
            OperationalEvent::BackupStale,
            "backup",
            backup,
            now,
        );
        delivered.extend(self.clock.observe(
            store,
            endpoints,
            OperationalEvent::ClockDrift,
            "clock",
            clock,
            now,
        ));
        let trust = trust.map(|status| match status {
            crate::trust_posture::TrustStatus::Ok => None,
            crate::trust_posture::TrustStatus::Warning => Some("warning"),
            crate::trust_posture::TrustStatus::Critical => Some("critical"),
            crate::trust_posture::TrustStatus::Expired => Some("expired"),
        });
        delivered.extend(self.trust.observe(
            store,
            endpoints,
            OperationalEvent::TrustExpiring,
            "trust",
            trust,
            now,
        ));
        self.save(&delivered);
    }
}

/// Deliver claimed operational events, as [`crate::deploy_webhook::deliver_webhook_batch`]
/// does for apply outcomes.
pub async fn deliver_batch<S, K>(
    store: &S,
    secrets: &K,
    timeout: Duration,
    now: i64,
    limit: usize,
) -> Result<(usize, usize), ProviderError>
where
    S: ProviderEventStore + ?Sized,
    K: WebhookSecrets,
{
    let claim_token = format!("operational-worker:{}", uuid::Uuid::new_v4());
    let claim_until = now.saturating_add(
        i64::try_from(timeout.saturating_mul(limit.max(1) as u32).as_millis())
            .unwrap_or(i64::MAX)
            .saturating_add(30_000),
    );
    let records = store.claim_provider_events_for_kind(
        OPERATIONAL_WEBHOOK_KIND,
        now,
        limit,
        &claim_token,
        claim_until,
    )?;
    if records.is_empty() {
        return Ok((0, 0));
    }
    let client = crate::outbound_tls::client()
        .map_err(|error| ProviderError::Unavailable(format!("webhook client: {error:#}")))?
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("tenkai-webhook/1")
        .build()
        .map_err(|error| ProviderError::Unavailable(format!("webhook client: {error}")))?;
    let mut delivered = 0;
    let mut deferred = 0;
    for record in &records {
        let client = client.clone();
        match deliver_optional_event(store, record, timeout, now, |event, kind| async move {
            if kind != OPERATIONAL_WEBHOOK_KIND {
                return Err(ProviderError::InvalidEvidence(
                    "operational worker claimed a different provider destination".into(),
                ));
            }
            let envelope: Envelope = serde_json::from_str(&event.payload_json)?;
            if envelope.schema != ENVELOPE_SCHEMA {
                return Err(ProviderError::InvalidEvidence(
                    "operational event envelope schema is unsupported".into(),
                ));
            }
            let mut body = envelope.body;
            body.observed_at = event.collected_at_ms.filter(|timestamp| *timestamp > 0);
            crate::deploy_webhook::post_signed(
                &client,
                secrets,
                &envelope.url,
                &envelope.secret_env,
                &envelope.event,
                &event.id,
                serde_json::to_vec(&body)?,
            )
            .await
        })
        .await?
        {
            DeliveryStatus::Delivered => delivered += 1,
            DeliveryStatus::Deferred => deferred += 1,
        }
    }
    Ok((delivered, deferred))
}

/// One webhook delivery as `GET .../webhooks/deliveries` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WebhookDelivery {
    pub id: String,
    pub event: String,
    pub url: String,
    /// `pending`, `retrying`, `delivered`, or `dropped` (never delivered;
    /// `last_error` says why). The environment list also shows
    /// one synthetic `unconfigured` row (event `owner.unconfigured`) while
    /// the environment owner has no notification endpoint.
    pub state: String,
    pub attempts: u32,
    pub next_attempt_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub delivered_at: Option<i64>,
    /// The last failure, as the worker recorded it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    /// Configuration that caused this delivery: the environment, the
    /// product, or both when they share the URL. Omitted for host webhooks
    /// and for deliveries recorded before sources were kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<crate::deploy_webhook::DeliverySource>,
}

/// Apply-outcome, operational, and feedback deliveries for `scope` (an
/// environment, or [`HOST_SCOPE`]), at most `limit` of each kind: apply
/// outcomes, then operational events, then feedback observations, each
/// newest recorded first.
pub fn deliveries(
    store: &dyn OperationalStore,
    scope: &str,
    limit: usize,
) -> Result<Vec<WebhookDelivery>> {
    collect_deliveries(|kind| store.list_provider_events(kind, scope, limit))
}

/// Most-failed outstanding deliveries, plus how many attempts the ones cut
/// off by the bound may have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailingDeliveries {
    pub deliveries: Vec<WebhookDelivery>,
    /// Upper bound on failed attempts of any outstanding delivery not in
    /// `deliveries`: the last attempt count of each kind that hit the bound.
    /// Zero when nothing was cut off.
    pub hidden_max_attempts: u32,
}

/// Undelivered deliveries for `scope`, the most failed attempts first, at
/// most `limit` of each kind. Reachability reads these so recent traffic
/// cannot hide a delivery that keeps failing.
pub fn failing_deliveries(
    store: &dyn OperationalStore,
    scope: &str,
    limit: usize,
) -> Result<FailingDeliveries> {
    // The stores bound inspection at 128 rows per kind.
    let bound = limit.min(128);
    let mut hidden_max_attempts = 0;
    let deliveries = collect_deliveries(|kind| {
        let rows = store.list_failing_provider_events(kind, scope, limit)?;
        if rows.len() >= bound
            && let Some(last) = rows.last()
        {
            hidden_max_attempts = hidden_max_attempts.max(last.attempts);
        }
        Ok(rows)
    })?;
    Ok(FailingDeliveries {
        deliveries,
        hidden_max_attempts,
    })
}

fn collect_deliveries(
    mut list: impl FnMut(&str) -> crate::storage::Result<Vec<crate::storage::ProviderEventRecord>>,
) -> Result<Vec<WebhookDelivery>> {
    let mut deliveries = Vec::new();
    for kind in delivery_kinds() {
        deliveries.extend(list(&kind)?.into_iter().filter_map(project_delivery));
    }
    Ok(deliveries)
}

/// Outbox kinds a delivery list reads: apply outcomes, operational events,
/// feedback observations, then each installed SMTP digest sink.
fn delivery_kinds() -> Vec<String> {
    [
        crate::deploy_webhook::DEPLOY_WEBHOOK_KIND.to_string(),
        OPERATIONAL_WEBHOOK_KIND.to_string(),
        crate::feedback_webhook::FEEDBACK_WEBHOOK_KIND.to_string(),
    ]
    .into_iter()
    .chain(
        crate::smtp_digest::installed()
            .iter()
            .map(|sink| crate::smtp_digest::digest_kind(&sink.id)),
    )
    .collect()
}

/// The operator view of one outbox row, or `None` when its envelope does not
/// name a URL and event.
fn project_delivery(record: ProviderEventRecord) -> Option<WebhookDelivery> {
    #[derive(Deserialize)]
    struct Addressed {
        url: String,
        event: String,
        #[serde(default)]
        sources: Vec<crate::deploy_webhook::DeliverySource>,
    }
    let addressed = serde_json::from_str::<ProviderEvent>(&record.payload_json)
        .ok()
        .and_then(|event| serde_json::from_str::<Addressed>(&event.payload_json).ok())?;
    Some(WebhookDelivery {
        id: record.id,
        event: addressed.event,
        url: addressed.url,
        state: if record.delivered_at.is_some() {
            "delivered"
        } else if record.next_attempt_at == crate::provider_event::DROPPED_NEXT_ATTEMPT_AT {
            "dropped"
        } else if record.attempts > 0 {
            "retrying"
        } else {
            "pending"
        }
        .into(),
        attempts: record.attempts,
        next_attempt_at: record.next_attempt_at,
        delivered_at: record.delivered_at,
        last_error: record.last_error,
        sources: addressed.sources,
    })
}

/// One page of webhook deliveries, newest recorded first across every kind
/// and scope read. Follow `next_cursor` until it is omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WebhookDeliveryPage {
    pub items: Vec<WebhookDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub next_cursor: Option<String>,
}

/// Opaque delivery-list cursor: the outbox position of the last row read.
#[expect(
    clippy::expect_used,
    reason = "plain data with string keys always encodes as JSON"
)]
pub fn encode_delivery_cursor(position: &ProviderEventPosition) -> String {
    use base64::Engine as _;
    let json = serde_json::to_vec(position).expect("a position serializes");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

/// The position a cursor from [`encode_delivery_cursor`] names, or `None`
/// when it is malformed.
pub fn parse_delivery_cursor(cursor: &str) -> Option<ProviderEventPosition> {
    use base64::Engine as _;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor)
        .ok()?;
    serde_json::from_slice(&json).ok()
}

/// Rows a filtered page examines before it returns short with a cursor, so
/// a filter that matches little cannot turn one request into a full scan.
const FILTERED_SCAN_BOUND: usize = 1024;

/// Up to `limit` deliveries strictly after `after`, newest first, merged
/// across every delivery kind in each of `scopes`, keeping those `keep`
/// accepts. `next_cursor` is set while rows may remain. A page can hold
/// fewer than `limit` items when `keep` rejected the rows scanned.
pub fn delivery_page(
    store: &dyn OperationalStore,
    scopes: &[String],
    after: Option<ProviderEventPosition>,
    limit: usize,
    keep: impl Fn(&WebhookDelivery) -> bool,
) -> Result<WebhookDeliveryPage> {
    let kinds = delivery_kinds();
    // Each stream returns its newest `batch` rows, so the merged first
    // `batch` rows are the newest `batch` overall.
    let batch = limit + 1;
    let mut after = after;
    let mut items: Vec<(ProviderEventPosition, WebhookDelivery)> = Vec::new();
    let mut scanned = 0;
    loop {
        let mut merged = Vec::new();
        let mut any_full = false;
        for scope in scopes {
            for kind in &kinds {
                let rows = store.list_provider_events_after(kind, scope, after.as_ref(), batch)?;
                any_full |= rows.len() >= batch;
                merged.extend(rows);
            }
        }
        merged.sort_by(|left, right| right.0.cmp(&left.0));
        // Every stream came back short and the merge is consumed whole.
        let exhausted = !any_full && merged.len() <= batch;
        merged.truncate(batch);
        for (position, record) in merged {
            scanned += 1;
            after = Some(position.clone());
            if let Some(delivery) = project_delivery(record).filter(&keep) {
                items.push((position, delivery));
                if items.len() > limit {
                    items.truncate(limit);
                    let next_cursor = items.last().map(|(position, _)| position);
                    return Ok(WebhookDeliveryPage {
                        next_cursor: next_cursor.map(encode_delivery_cursor),
                        items: items.into_iter().map(|(_, delivery)| delivery).collect(),
                    });
                }
            }
        }
        if exhausted || scanned >= FILTERED_SCAN_BOUND {
            return Ok(WebhookDeliveryPage {
                next_cursor: (!exhausted)
                    .then(|| after.as_ref().map(encode_delivery_cursor))
                    .flatten(),
                items: items.into_iter().map(|(_, delivery)| delivery).collect(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryCatalogGraph;

    fn endpoint(operational: Vec<OperationalEvent>) -> WebhookEndpoint {
        WebhookEndpoint {
            sources: Vec::new(),
            url: "https://hooks.example/ops".into(),
            secret_env: "OPS_HOOK_SECRET".into(),
            events: Vec::new(),
            operational,
            feedback: Vec::new(),
        }
    }

    /// Newer traffic to another endpoint pushes a long-failing delivery out
    /// of the recent list, but not out of the failing list.
    #[test]
    fn a_long_failing_delivery_stays_visible_behind_newer_traffic() {
        let sqlite = MemoryCatalogGraph::open_in_memory().unwrap();
        let store: &dyn OperationalStore = &sqlite;
        let failing = WebhookEndpoint {
            url: "https://hooks.example/failing".into(),
            ..endpoint(vec![OperationalEvent::PlanHeld])
        };
        let healthy = endpoint(vec![OperationalEvent::PlanHeld]);
        let held = |key| Transition {
            event: OperationalEvent::PlanHeld,
            scope: HOST_SCOPE,
            resource: "plan-1",
            code: "environment",
            key,
        };
        announce(store, std::slice::from_ref(&failing), &held("old"), 1);
        for attempt in 0..3_i64 {
            let claimed = store
                .claim_provider_events_for_kind(
                    OPERATIONAL_WEBHOOK_KIND,
                    100 + attempt,
                    1,
                    "t",
                    1_000,
                )
                .unwrap();
            assert_eq!(claimed.len(), 1);
            store
                .record_provider_failure(
                    OPERATIONAL_WEBHOOK_KIND,
                    &claimed[0].id,
                    "t",
                    0,
                    "refused",
                )
                .unwrap();
        }
        for (tick, key) in [(2, "new-1"), (3, "new-2")] {
            announce(store, std::slice::from_ref(&healthy), &held(key), tick);
        }
        let recent = deliveries(store, HOST_SCOPE, 2).unwrap();
        assert!(recent.iter().all(|delivery| delivery.url == healthy.url));
        let failing_now = failing_deliveries(store, HOST_SCOPE, 2).unwrap();
        assert_eq!(failing_now.deliveries.len(), 1);
        assert_eq!(failing_now.deliveries[0].url, failing.url);
        assert_eq!(failing_now.deliveries[0].attempts, 3);
        assert_eq!(failing_now.hidden_max_attempts, 0);
        // A read that fills its bound reports what the rest may have reached.
        let bounded = failing_deliveries(store, HOST_SCOPE, 1).unwrap();
        assert_eq!(bounded.hidden_max_attempts, 3);
    }

    /// Following the cursor reads every delivery of every scope once, newest
    /// first, through equal timestamps, with and without a filter.
    #[test]
    fn delivery_pages_follow_the_cursor_without_repeats_or_gaps() {
        let sqlite = MemoryCatalogGraph::open_in_memory().unwrap();
        let store: &dyn OperationalStore = &sqlite;
        let wanted = endpoint(vec![OperationalEvent::PlanHeld]);
        let other = WebhookEndpoint {
            url: "https://hooks.example/other".into(),
            ..endpoint(vec![OperationalEvent::PlanHeld])
        };
        let scopes = ["stage".to_string(), HOST_SCOPE.to_string()];
        for (index, tick) in [1, 1, 1, 2, 2, 3, 3, 3, 4].into_iter().enumerate() {
            let key = format!("k{index}");
            let held = Transition {
                event: OperationalEvent::PlanHeld,
                scope: &scopes[index % 2],
                resource: "plan-1",
                code: "environment",
                key: &key,
            };
            announce(store, &[wanted.clone(), other.clone()], &held, tick);
        }
        let mut expected: Vec<_> = scopes
            .iter()
            .flat_map(|scope| {
                store
                    .list_provider_events_after(OPERATIONAL_WEBHOOK_KIND, scope, None, 128)
                    .unwrap()
            })
            .collect();
        expected.sort_by(|left, right| right.0.cmp(&left.0));
        assert_eq!(expected.len(), 18);

        let read_all = |keep: &dyn Fn(&WebhookDelivery) -> bool| {
            let mut ids = Vec::new();
            let mut after = None;
            loop {
                let page = delivery_page(store, &scopes, after, 4, keep).unwrap();
                assert!(page.items.len() <= 4);
                ids.extend(page.items.into_iter().map(|delivery| delivery.id));
                match page.next_cursor {
                    Some(cursor) => after = Some(parse_delivery_cursor(&cursor).unwrap()),
                    None => return ids,
                }
            }
        };
        let all: Vec<_> = expected
            .iter()
            .map(|(_, record)| record.id.clone())
            .collect();
        assert_eq!(read_all(&|_| true), all);
        let filtered: Vec<_> = expected
            .iter()
            .filter(|(_, record)| record.payload_json.contains(&wanted.url))
            .map(|(_, record)| record.id.clone())
            .collect();
        assert_eq!(filtered.len(), 9);
        assert_eq!(read_all(&|delivery| delivery.url == wanted.url), filtered);
        assert_eq!(parse_delivery_cursor("not a cursor"), None);
    }

    #[test]
    fn a_transition_is_enqueued_once_and_only_for_listing_endpoints() {
        let store = MemoryCatalogGraph::open_in_memory().unwrap();
        let held = Transition {
            event: OperationalEvent::PlanHeld,
            scope: HOST_SCOPE,
            resource: "plan-1",
            code: "environment",
            key: "plan-1|environment",
        };
        // An endpoint that lists no operational event receives none.
        assert!(records(&[endpoint(Vec::new())], &held, 1).is_empty());
        let listing = [endpoint(vec![OperationalEvent::PlanHeld])];
        // The same state seen on every tick enqueues one event.
        for tick in 1..=3 {
            announce(&store, &listing, &held, tick);
        }
        let queued = deliveries(&store, HOST_SCOPE, 10).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(
            (queued[0].event.as_str(), queued[0].state.as_str()),
            ("plan.held", "pending")
        );
        // A later transition of the same resource is a new event.
        announce(
            &store,
            &listing,
            &Transition {
                key: "plan-1|channel",
                code: "channel",
                ..held.clone()
            },
            4,
        );
        assert_eq!(deliveries(&store, HOST_SCOPE, 10).unwrap().len(), 2);
    }

    #[test]
    fn payloads_carry_identities_and_codes_only() {
        let record = &records(
            &[endpoint(vec![OperationalEvent::ImportFailed])],
            &Transition {
                event: OperationalEvent::ImportFailed,
                scope: "prod",
                resource: "imp-0123",
                code: "failed",
                key: "imp-0123|1",
            },
            1,
        )[0];
        let event: ProviderEvent = serde_json::from_str(&record.payload_json).unwrap();
        let envelope: Envelope = serde_json::from_str(&event.payload_json).unwrap();
        assert_eq!(
            serde_json::to_value(&envelope.body).unwrap(),
            serde_json::json!({
                "schema": OPERATIONAL_EVENT_SCHEMA,
                "event": "import.failed",
                "environment": "prod",
                "resource": "imp-0123",
                "code": "failed",
            })
        );
    }

    #[test]
    fn host_watch_announces_each_turn_once() {
        let store = MemoryCatalogGraph::open_in_memory().unwrap();
        let hosts = [endpoint(vec![
            OperationalEvent::BackupStale,
            OperationalEvent::ClockDrift,
        ])];
        let backup = |state| crate::backup::BackupHealth {
            state,
            age_seconds: None,
            max_age_seconds: 60,
        };
        let clock = |state| crate::clock_guard::ClockHealth {
            state,
            skew_ms: None,
            measured_at_ms: None,
            warn_ms: 1,
            refuse_ms: 2,
        };
        let mut watch = HostWatch::default();
        // Stale for three checks: one event. Clock fine.
        for now in 1..=3 {
            watch.observe(
                &store,
                &hosts,
                Some(&backup("stale")),
                Some(&clock("ok")),
                None,
                now,
            );
        }
        assert_eq!(deliveries(&store, HOST_SCOPE, 10).unwrap().len(), 1);
        // Recovers, then turns stale again: a second event. Clock warns, then refuses.
        watch.observe(
            &store,
            &hosts,
            Some(&backup("ok")),
            Some(&clock("warn")),
            None,
            4,
        );
        watch.observe(
            &store,
            &hosts,
            Some(&backup("stale")),
            Some(&clock("refuse")),
            None,
            5,
        );
        watch.observe(
            &store,
            &hosts,
            Some(&backup("stale")),
            Some(&clock("refuse")),
            None,
            6,
        );
        let events: Vec<String> = deliveries(&store, HOST_SCOPE, 10)
            .unwrap()
            .into_iter()
            .map(|delivery| delivery.event)
            .collect();
        assert_eq!(events.iter().filter(|e| *e == "backup.stale").count(), 2);
        assert_eq!(events.iter().filter(|e| *e == "clock.drift").count(), 2);
    }

    /// `trust.expiring` (#775): announced once per crossing into warning,
    /// critical or expired; healthy certificates announce nothing.
    #[test]
    fn trust_expiry_is_announced_once_per_crossing() {
        use crate::trust_posture::TrustStatus;
        let store = MemoryCatalogGraph::open_in_memory().unwrap();
        let hosts = vec![endpoint(vec![OperationalEvent::TrustExpiring])];
        let mut watch = HostWatch::default();
        for (now, status) in [
            (1, TrustStatus::Ok),
            (2, TrustStatus::Warning),
            (3, TrustStatus::Warning),
            (4, TrustStatus::Critical),
            (5, TrustStatus::Critical),
            (6, TrustStatus::Expired),
        ] {
            watch.observe(&store, &hosts, None, None, Some(status), now);
        }
        let events: Vec<String> = deliveries(&store, HOST_SCOPE, 10)
            .unwrap()
            .into_iter()
            .map(|delivery| delivery.event)
            .collect();
        assert_eq!(
            events,
            ["trust.expiring", "trust.expiring", "trust.expiring"]
        );
    }

    #[test]
    fn host_alert_state_is_shared_by_overlapping_servers() {
        let path = std::env::temp_dir().join(format!(
            "tenkai-host-alerts-{}-{}.json",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mut first = HostWatch::with_state_file(path.clone());
        first
            .backup
            .pending
            .push(("stale".into(), "stale|1".into()));
        first.save(&[]);
        // A second server with nothing pending keeps, and adopts, the alert.
        let mut second = HostWatch::with_state_file(path.clone());
        second.backup.pending.clear();
        second.save(&[]);
        assert_eq!(second.backup.pending.len(), 1);
        assert!(path.exists());
        // Once either delivers it, it leaves the file.
        second.save(&["stale|1".into()]);
        assert!(!path.exists());
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[tokio::test]
    async fn failed_imports_are_announced_once_and_marked() {
        let dir = std::env::temp_dir().join(format!(
            "tenkai-op-import-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let staging = dir.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let mut ctx = crate::client::Ctx::embedded(dir.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        crate::plan::env_add(&mut ctx, "site-c", "site")
            .await
            .unwrap();
        crate::deploy_webhook::set_environment_webhook(
            &mut ctx,
            "site-c",
            endpoint(vec![OperationalEvent::ImportFailed]),
        )
        .await
        .unwrap();
        // A refused import, as the import job records it.
        let request = crate::offline_import::ImportRequest {
            version: 1,
            operation: "import".into(),
            bundle: "../escape.json".into(),
            upgrade: "fleet-1".into(),
            environment: "site-c".into(),
            dry_run: false,
        };
        let roots = crate::release_signing::TrustRoots {
            version: crate::release_signing::TRUST_ROOT_VERSION,
            signers: Vec::new(),
        };
        let job = crate::offline_import::run(&mut ctx, &staging, &request, &roots, "operator")
            .await
            .unwrap();
        assert_eq!(job.state, crate::offline_import::ImportState::Failed);

        // A retry before the failure was announced keeps it, moved aside.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let retried = crate::offline_import::run(&mut ctx, &staging, &request, &roots, "operator")
            .await
            .unwrap();
        assert_ne!(retried.started_at_ms, job.started_at_ms);

        let store = MemoryCatalogGraph::open_in_memory().unwrap();
        for now in [1, 2] {
            announce_failed_imports(&mut ctx, &store, &staging, now).await;
        }
        let queued = deliveries(&store, "site-c", 10).unwrap();
        // Both attempts, each once.
        assert_eq!(queued.len(), 2);
        assert!(
            crate::offline_import::unannounced_failures(&staging)
                .unwrap()
                .is_empty()
        );
        assert_eq!(queued[0].event, "import.failed");
        // The job file keeps the format earlier versions read.
        let raw = std::fs::read_to_string(staging.join("imports").join(format!("{}.json", job.id)))
            .unwrap();
        assert!(!raw.contains("announced"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_down_sink_defers_and_records_its_failure() {
        let store = MemoryCatalogGraph::open_in_memory().unwrap();
        // A closed port: the delivery fails and stays queued for retry.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", closed.local_addr().unwrap());
        drop(closed);
        let sink = WebhookEndpoint {
            sources: Vec::new(),
            url,
            secret_env: "OPS_HOOK_SECRET".into(),
            events: Vec::new(),
            operational: vec![OperationalEvent::ClockDrift],
            feedback: Vec::new(),
        };
        announce(
            &store,
            &[sink],
            &Transition {
                event: OperationalEvent::ClockDrift,
                scope: HOST_SCOPE,
                resource: "clock",
                code: "refuse",
                key: "refuse|1",
            },
            crate::now_millis(),
        );
        struct Secret;
        impl WebhookSecrets for Secret {
            fn get(&self, _: &str) -> Option<String> {
                Some("secret".into())
            }
        }
        let (delivered, deferred) = deliver_batch(
            &store,
            &Secret,
            Duration::from_secs(2),
            crate::now_millis(),
            10,
        )
        .await
        .unwrap();
        assert_eq!((delivered, deferred), (0, 1));
        let status = &deliveries(&store, HOST_SCOPE, 10).unwrap()[0];
        assert_eq!((status.state.as_str(), status.attempts), ("retrying", 1));
        assert!(!status.last_error.is_empty());
    }
}

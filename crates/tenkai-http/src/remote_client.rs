use tenkai::reconciler::TickReport;

use super::runtime::encode_path_segment;

/// Why a remote call failed. Callers downcast the `anyhow::Error` to tell a
/// refused request from one whose outcome is unknown.
#[derive(Debug)]
pub enum RemoteFailure {
    /// The request never reached the server, so nothing ran.
    NotSent(String),
    /// The request was sent but no complete response arrived; the server may
    /// or may not have acted.
    ResponseLost(String),
    /// The server answered with a non-success status.
    Rejected { status: u16, detail: String },
}

impl RemoteFailure {
    /// The server has no such route, as opposed to no such record: every
    /// route answers a refusal with a body, the router's own 404 has none.
    pub fn route_missing(&self) -> bool {
        matches!(self, Self::Rejected { status: 404, detail } if detail.is_empty())
    }
}

impl std::fmt::Display for RemoteFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(detail) => write!(formatter, "remote server is unreachable: {detail}"),
            Self::ResponseLost(detail) => write!(
                formatter,
                "remote response was lost and the outcome is unknown: {detail}"
            ),
            Self::Rejected { status, detail } => {
                write!(formatter, "remote server returned {status}: {detail}")
            }
        }
    }
}

impl std::error::Error for RemoteFailure {}

#[derive(Clone)]
pub struct RemoteClient {
    pub(super) base_url: String,
    pub(super) token: String,
    pub(super) http: reqwest::Client,
}

impl RemoteClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> anyhow::Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        anyhow::ensure!(!base_url.is_empty(), "server URL must not be empty");
        let parsed = url::Url::parse(&base_url)?;
        let secure = parsed.scheme() == "https";
        let loopback_http = parsed.scheme() == "http"
            && parsed.host().is_some_and(|host| match host {
                url::Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(address) => address.is_loopback(),
                url::Host::Ipv6(address) => address.is_loopback(),
            });
        anyhow::ensure!(
            secure || loopback_http,
            "remote management tokens require HTTPS or an HTTP loopback URL"
        );
        let token = token.into();
        anyhow::ensure!(!token.is_empty(), "management token must not be empty");
        Ok(Self {
            base_url,
            token,
            http: tenkai::outbound_tls::client()?.build()?,
        })
    }

    /// Unix-socket client: Host is loopback, no bearer token (ADR 0047).
    #[cfg(unix)]
    pub fn unix_socket(path: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        anyhow::ensure!(
            path.exists(),
            "unix socket {} does not exist",
            path.display()
        );
        Ok(Self {
            base_url: "http://127.0.0.1".into(),
            token: String::new(),
            http: tenkai::outbound_tls::client()?.unix_socket(path).build()?,
        })
    }

    pub async fn auth_session(&self) -> anyhow::Result<tenkai::host_identity::AuthSession> {
        self.request_json(reqwest::Method::GET, "/v1/auth/me").await
    }

    pub async fn reconcile(&self) -> anyhow::Result<TickReport> {
        self.request_json(reqwest::Method::POST, "/v1/reconcile")
            .await
    }

    pub async fn list_environments(
        &self,
    ) -> anyhow::Result<Vec<tenkai::plan::EnvironmentListEntry>> {
        self.request_json(reqwest::Method::GET, "/v1/environments")
            .await
    }

    pub async fn list_environments_matching(
        &self,
        selector: &str,
    ) -> anyhow::Result<Vec<tenkai::plan::EnvironmentListEntry>> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("selector", selector)
            .finish();
        self.request_json(reqwest::Method::GET, &format!("/v1/environments?{query}"))
            .await
    }

    pub async fn list_environment_labels(
        &self,
        environment: &str,
    ) -> anyhow::Result<std::collections::BTreeMap<String, tenkai::labels::LabelView>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/labels",
                encode_path_segment(environment)
            ),
        )
        .await
    }

    /// Recorded label changes on `environment`, oldest first.
    pub async fn environment_label_history(
        &self,
        environment: &str,
    ) -> anyhow::Result<Vec<tenkai::labels::LabelChange>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/labels/history",
                encode_path_segment(environment)
            ),
        )
        .await
    }

    /// The evidence recorded when the release was published.
    pub async fn inspect_release(
        &self,
        product: &str,
        version: &str,
    ) -> anyhow::Result<tenkai::catalog::ReleaseVerificationView> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/releases/{}/{}/verification",
                encode_path_segment(product),
                encode_path_segment(version)
            ),
        )
        .await
    }

    pub async fn list_release_labels(
        &self,
        product: &str,
        version: &str,
    ) -> anyhow::Result<std::collections::BTreeMap<String, tenkai::labels::LabelView>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/releases/{}/{}/labels",
                encode_path_segment(product),
                encode_path_segment(version)
            ),
        )
        .await
    }

    /// Recorded label changes on the release, oldest first.
    pub async fn release_label_history(
        &self,
        product: &str,
        version: &str,
    ) -> anyhow::Result<Vec<tenkai::labels::LabelChange>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/releases/{}/{}/labels/history",
                encode_path_segment(product),
                encode_path_segment(version)
            ),
        )
        .await
    }

    pub async fn inspect_environment(
        &self,
        environment: &str,
    ) -> anyhow::Result<tenkai::plan::EnvironmentInspectReport> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/environments/{}", encode_path_segment(environment)),
        )
        .await
    }

    pub async fn environment_status(
        &self,
        environment: &str,
    ) -> anyhow::Result<Vec<tenkai::plan::StatusRow>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/status",
                encode_path_segment(environment)
            ),
        )
        .await
    }

    pub async fn explain_instance(
        &self,
        environment: &str,
        instance: &str,
    ) -> anyhow::Result<tenkai::instance_explain::InstanceExplainReport> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/instances/{}/explain",
                encode_path_segment(environment),
                encode_path_segment(instance)
            ),
        )
        .await
    }

    pub async fn environment_dependencies(
        &self,
        environment: &str,
    ) -> anyhow::Result<tenkai::environment_dependencies::EnvironmentDependencies> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/dependencies",
                encode_path_segment(environment)
            ),
        )
        .await
    }

    pub async fn environment_history(
        &self,
        environment: &str,
        query: &tenkai::deployment_history::DeploymentHistoryQuery,
    ) -> anyhow::Result<tenkai::deployment_history::DeploymentHistoryPage> {
        let mut pairs = url::form_urlencoded::Serializer::new(String::new());
        if let Some(limit) = query.limit {
            pairs.append_pair("limit", &limit.to_string());
        }
        if let Some(cursor) = query.cursor.as_deref() {
            pairs.append_pair("cursor", cursor);
        }
        if let Some(product) = query.product.as_deref() {
            pairs.append_pair("product", product);
        }
        let encoded = pairs.finish();
        let path = if encoded.is_empty() {
            format!(
                "/v1/environments/{}/history",
                encode_path_segment(environment)
            )
        } else {
            format!(
                "/v1/environments/{}/history?{encoded}",
                encode_path_segment(environment)
            )
        };
        self.request_json(reqwest::Method::GET, &path).await
    }

    pub async fn delivery_report(
        &self,
        environment: &str,
        query: &tenkai::delivery_report::DeliveryReportQuery,
    ) -> anyhow::Result<tenkai::delivery_report::DeliveryReport> {
        let mut pairs = url::form_urlencoded::Serializer::new(String::new());
        if let Some(since_ms) = query.since_ms {
            pairs.append_pair("since_ms", &since_ms.to_string());
        }
        if let Some(until_ms) = query.until_ms {
            pairs.append_pair("until_ms", &until_ms.to_string());
        }
        let encoded = pairs.finish();
        let path = if encoded.is_empty() {
            format!(
                "/v1/environments/{}/delivery-report",
                encode_path_segment(environment)
            )
        } else {
            format!(
                "/v1/environments/{}/delivery-report?{encoded}",
                encode_path_segment(environment)
            )
        };
        self.request_json(reqwest::Method::GET, &path).await
    }

    pub async fn environment_approval_policy(
        &self,
        environment: &str,
    ) -> anyhow::Result<tenkai::approval_policy::EffectiveApprovalPolicy> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/approval-policy",
                encode_path_segment(environment)
            ),
        )
        .await
    }

    pub async fn software_compatibility_report(
        &self,
        environment: &str,
        release: &str,
    ) -> anyhow::Result<Option<tenkai::software_compatibility::CompatibilityReport>> {
        Ok(self
            .software_compatibility_outcome(environment, release)
            .await?
            .map(Into::into))
    }

    pub async fn software_compatibility_outcome(
        &self,
        environment: &str,
        release: &str,
    ) -> anyhow::Result<Option<tenkai::software_compatibility::CompatibilityOutcome>> {
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/environments/{}/compatibility/{}",
                encode_path_segment(environment),
                encode_path_segment(release)
            ),
        )
        .await
    }

    pub async fn record_software_compatibility_evidence(
        &self,
        environment: &str,
        evidence: &tenkai::software_compatibility::CompatibilityEvidence,
    ) -> anyhow::Result<()> {
        self.request_json_body(
            reqwest::Method::POST,
            &format!(
                "/v1/environments/{}/compatibility/evidence",
                encode_path_segment(environment)
            ),
            Some(evidence),
        )
        .await
    }

    pub async fn install_model_evaluation_trust(
        &self,
        roots: &tenkai::release_signing::TrustRoots,
    ) -> anyhow::Result<()> {
        self.request_json_body(
            reqwest::Method::POST,
            "/v1/model-evaluation/trust",
            Some(roots),
        )
        .await
    }

    pub async fn record_model_evaluation_evidence(
        &self,
        evidence: &tenkai::model_release_evidence::ModelEvaluationEvidence,
    ) -> anyhow::Result<()> {
        self.request_json_body(
            reqwest::Method::POST,
            "/v1/model-evaluation/evidence",
            Some(evidence),
        )
        .await
    }

    pub async fn fleet_status(&self) -> anyhow::Result<tenkai::plan::FleetStatusReport> {
        self.request_json(reqwest::Method::GET, "/v1/fleet/status")
            .await
    }

    pub async fn query_exposures(
        &self,
        component: &str,
        range: &str,
        min_criticality: Option<tenkai::criticality::CriticalityLevel>,
    ) -> anyhow::Result<tenkai::exposure::ExposureQueryResult> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("component", component);
        query.append_pair("range", range);
        if let Some(min) = min_criticality {
            query.append_pair("min_criticality", min.as_str());
        }
        let query = query.finish();
        self.request_json(reqwest::Method::GET, &format!("/v1/exposures?{query}"))
            .await
    }

    pub async fn inspect_product_criticality(
        &self,
        product: &str,
    ) -> anyhow::Result<tenkai::criticality::EffectiveCriticality> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/products/{}/criticality", encode_path_segment(product)),
        )
        .await
    }

    pub async fn set_product_criticality(
        &self,
        product: &str,
        request: &tenkai::criticality::SetCriticalityRequest,
    ) -> anyhow::Result<tenkai::criticality::EffectiveCriticality> {
        self.request_json_body(
            reqwest::Method::PUT,
            &format!("/v1/products/{}/criticality", encode_path_segment(product)),
            Some(request),
        )
        .await
    }

    pub async fn clear_product_criticality(
        &self,
        product: &str,
    ) -> anyhow::Result<tenkai::criticality::EffectiveCriticality> {
        self.request_json(
            reqwest::Method::DELETE,
            &format!("/v1/products/{}/criticality", encode_path_segment(product)),
        )
        .await
    }

    /// One page of the deliveries a product endpoint is a source of.
    pub async fn product_webhook_deliveries(
        &self,
        product: &str,
        query: &tenkai::page::PageQuery,
    ) -> anyhow::Result<tenkai::operational_events::WebhookDeliveryPage> {
        let mut pairs = url::form_urlencoded::Serializer::new(String::new());
        if let Some(limit) = query.limit {
            pairs.append_pair("limit", &limit.to_string());
        }
        if let Some(cursor) = query.cursor.as_deref() {
            pairs.append_pair("cursor", cursor);
        }
        let encoded = pairs.finish();
        self.request_json(
            reqwest::Method::GET,
            &format!(
                "/v1/products/{}/webhooks/deliveries?{encoded}",
                encode_path_segment(product)
            ),
        )
        .await
    }

    /// Designated canary environments with who set each, when, and by
    /// which selector.
    pub async fn canary_designations(
        &self,
    ) -> anyhow::Result<Vec<tenkai::canary::CanaryDesignation>> {
        self.request_json(reqwest::Method::GET, "/v1/canaries")
            .await
    }

    /// Designate or undesignate canary environments by name or selector.
    pub async fn designate_canaries(
        &self,
        request: &tenkai::canary::CanaryDesignationRequest,
    ) -> anyhow::Result<tenkai::canary::CanaryDesignationResult> {
        self.request_json_body(reqwest::Method::POST, "/v1/canaries", Some(request))
            .await
    }

    pub async fn inspect_product_owner(
        &self,
        product: &str,
    ) -> anyhow::Result<Option<tenkai::owner::OwnerView>> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/products/{}/owner", encode_path_segment(product)),
        )
        .await
    }

    pub async fn set_product_owner(
        &self,
        product: &str,
        request: &tenkai::owner::SetOwnerRequest,
    ) -> anyhow::Result<tenkai::owner::OwnerView> {
        self.request_json_body(
            reqwest::Method::PUT,
            &format!("/v1/products/{}/owner", encode_path_segment(product)),
            Some(request),
        )
        .await
    }

    pub async fn clear_product_owner(
        &self,
        product: &str,
    ) -> anyhow::Result<Option<tenkai::owner::OwnerView>> {
        self.request_json(
            reqwest::Method::DELETE,
            &format!("/v1/products/{}/owner", encode_path_segment(product)),
        )
        .await
    }

    pub async fn list_product_webhooks(
        &self,
        product: &str,
    ) -> anyhow::Result<Vec<tenkai::deploy_webhook::WebhookEndpoint>> {
        self.request_json(
            reqwest::Method::GET,
            &format!("/v1/products/{}/webhooks", encode_path_segment(product)),
        )
        .await
    }

    pub async fn set_product_webhook(
        &self,
        product: &str,
        endpoint: &tenkai::deploy_webhook::WebhookEndpoint,
    ) -> anyhow::Result<String> {
        self.request_json_body(
            reqwest::Method::PUT,
            &format!("/v1/products/{}/webhooks", encode_path_segment(product)),
            Some(endpoint),
        )
        .await
    }

    pub async fn clear_product_webhooks(
        &self,
        product: &str,
        url: Option<&str>,
    ) -> anyhow::Result<String> {
        let path = match url {
            Some(url) => {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("url", url)
                    .finish();
                format!(
                    "/v1/products/{}/webhooks?{query}",
                    encode_path_segment(product)
                )
            }
            None => format!("/v1/products/{}/webhooks", encode_path_segment(product)),
        };
        self.request_json(reqwest::Method::DELETE, &path).await
    }

    pub async fn import_derived_criticality(
        &self,
        envelope: Vec<u8>,
    ) -> anyhow::Result<tenkai::criticality::DerivedImportResult> {
        let envelope = serde_json::value::RawValue::from_string(String::from_utf8(envelope)?)?;
        self.request_json_body(
            reqwest::Method::POST,
            "/v1/criticality/derived",
            Some(&envelope),
        )
        .await
    }

    pub async fn list_exposure_waivers(
        &self,
        include_expired: bool,
    ) -> anyhow::Result<tenkai::exposure::ExposureWaiverList> {
        let path = if include_expired {
            "/v1/exposures/waivers?include_expired=true"
        } else {
            "/v1/exposures/waivers"
        };
        self.request_json(reqwest::Method::GET, path).await
    }

    pub async fn inspect_advisory_feed(
        &self,
    ) -> anyhow::Result<tenkai::exposure::AdvisoryFeedStatus> {
        self.request_json(reqwest::Method::GET, "/v1/advisory-feed")
            .await
    }

    pub(super) async fn request_json<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> anyhow::Result<T> {
        self.request_json_body::<(), T>(method, path, None).await
    }

    pub(super) async fn request_json_body<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> anyhow::Result<T> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base_url));
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        if let Some(operation_id) = tenkai::telemetry::current_operation_id() {
            request = request.header("x-request-id", operation_id);
        }
        if let Some(trace) = tenkai::telemetry::current_trace() {
            request = request.header("traceparent", trace.traceparent());
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|error| {
            if error.is_connect() || error.is_builder() {
                RemoteFailure::NotSent(error.to_string())
            } else {
                RemoteFailure::ResponseLost(error.to_string())
            }
        })?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(RemoteFailure::Rejected {
                status: status.as_u16(),
                detail,
            }
            .into());
        }
        // A success status with an unreadable body still means the server acted.
        Ok(response
            .json()
            .await
            .map_err(|error| RemoteFailure::ResponseLost(error.to_string()))?)
    }
}

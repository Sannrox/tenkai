use super::lifecycle_support::lifecycle_router;
use super::*;

/// Reading a plan that was never stored is a missing resource (404), like
/// every other single-object read, not an invalid request (#1595).
#[tokio::test]
async fn an_unknown_plan_is_not_found() {
    let root = std::env::temp_dir().join(format!(
        "tenkai-unknown-plan-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (app, _config, _store) = lifecycle_router(&root).await;
    for plan_id in ["nope", "tenkai:plan:prod:1:deadbeef"] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/v1/plans/{}", encode_path_segment(plan_id)))
                    .header("authorization", "Bearer management-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{plan_id}");
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"], format!("plan {plan_id} not found"));
    }
    let _ = std::fs::remove_dir_all(root);
}

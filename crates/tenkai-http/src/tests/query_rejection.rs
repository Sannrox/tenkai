use super::lifecycle_support::catalog_router;
use super::*;

/// A query string that fails to deserialize answers 400 in the JSON error
/// envelope every other error uses, not the framework's plain text (#1597).
#[tokio::test]
async fn malformed_query_strings_use_the_json_error_envelope() {
    let root = std::env::temp_dir().join(format!(
        "tenkai-query-rejection-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (app, _) = catalog_router(&root).await;
    for path in [
        "/v1/environments/prod/history?limit=-1",
        "/v1/releases?limit=abc",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header("authorization", "Bearer management-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.headers()["content-type"],
            "application/json",
            "{path}"
        );
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("limit"), "{path}: {error}");
    }
    let _ = std::fs::remove_dir_all(root);
}

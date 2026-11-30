use super::lifecycle_support::lifecycle_router;
use super::*;

/// A path identifier that fails syntax validation is the caller's error
/// (400 with the validation message), never a server fault (#1594).
#[tokio::test]
async fn malformed_path_identifiers_are_bad_requests() {
    let root = std::env::temp_dir().join(format!(
        "tenkai-invalid-identifier-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (app, _config, _store) = lifecycle_router(&root).await;
    for (path, label) in [
        ("/v1/environments/-bad", "environment"),
        ("/v1/environments/%E2%9C%93", "environment"),
        ("/v1/environments/a%2Fb", "environment"),
        ("/v1/products/%E2%9C%93/owner", "product"),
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
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let error = body["error"].as_str().unwrap();
        assert!(
            error.contains(&format!("{label} must start with an ASCII letter")),
            "{path}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

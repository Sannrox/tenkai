use super::lifecycle_support::{catalog_router, signed_catalog_fixture};
use super::*;

async fn get(app: &Router, path: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::get(path)
                .header("authorization", "Bearer management-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// An unknown environment, release, or product is a missing resource (404),
/// not an empty answer or an outage; a known one still reads (#1596). A release
/// spec that is neither `product@version` nor a release id is a bad request
/// (#1604).
#[tokio::test]
async fn unknown_compatibility_and_product_reads_are_not_found() {
    let root = std::env::temp_dir().join(format!(
        "tenkai-unknown-resources-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (app, _) = catalog_router(&root).await;
    let request = signed_catalog_fixture(&root, "1.0.0");
    let published = app
        .clone()
        .oneshot(
            Request::post("/v1/releases")
                .header("authorization", "Bearer management-secret")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(published.status(), StatusCode::OK);

    for (path, status) in [
        (
            "/v1/environments/prod/compatibility/nope@9.9.9",
            StatusCode::NOT_FOUND,
        ),
        (
            "/v1/environments/nope/compatibility/api@1.0.0",
            StatusCode::NOT_FOUND,
        ),
        (
            "/v1/environments/prod/compatibility/api",
            StatusCode::BAD_REQUEST,
        ),
        ("/v1/products/nope/owner", StatusCode::NOT_FOUND),
        ("/v1/products/nope/recall-ranges", StatusCode::NOT_FOUND),
        (
            "/v1/environments/prod/compatibility/api@1.0.0",
            StatusCode::OK,
        ),
        ("/v1/products/api/owner", StatusCode::OK),
        ("/v1/products/api/recall-ranges", StatusCode::OK),
    ] {
        assert_eq!(get(&app, path).await, status, "{path}");
    }
    let _ = std::fs::remove_dir_all(root);
}

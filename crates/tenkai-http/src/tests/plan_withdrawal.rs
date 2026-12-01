use super::debug_sessions::audited;
use super::lifecycle_support::{lifecycle_router, signed_catalog_fixture, signed_plan_requests};
use super::support::current_generation;
use super::*;

fn awaiting_approval(fleet: &tenkai::plan::FleetStatusReport) -> bool {
    fleet
        .environments
        .iter()
        .any(|row| row.name == "stage" && row.awaiting_approval)
}

/// #1606: a withdrawn plan leaves pending approval, approve and apply refuse
/// it, repeating the withdrawal audits nothing more, and a plan an
/// environment runtime already holds is not withdrawn.
#[tokio::test]
async fn a_withdrawn_plan_is_never_approved_or_applied() {
    let root = std::env::temp_dir().join(format!(
        "tenkai-plan-withdrawal-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (app, _, store) = lifecycle_router(&root).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, served).await.unwrap();
    });
    let client = RemoteClient::new(format!("http://{addr}"), "management-secret").unwrap();
    client
        .publish_release(&signed_catalog_fixture(&root, "1.0.0"))
        .await
        .unwrap();
    client.promote_release("api@1.0.0", "stable").await.unwrap();
    let generation = current_generation(&client, "stage").await;
    client
        .subscribe_environment("stage", "api=stable", generation, None)
        .await
        .unwrap();
    let plan = client.plan_environment("stage", generation).await.unwrap();
    let plan_id = plan.resource.clone().unwrap();
    let digest = plan.digest.unwrap();
    assert!(awaiting_approval(&client.fleet_status().await.unwrap()));

    let first = client
        .withdraw_plan(&plan_id, "stage", "created by mistake")
        .await
        .unwrap();
    let again = client
        .withdraw_plan(&plan_id, "stage", "created by mistake")
        .await
        .unwrap();
    assert_eq!(first.message, again.message);
    assert_eq!(audited(&store, "plan.withdraw.completed"), 1);
    let withdrawn = client.inspect_plan(&plan_id).await.unwrap();
    assert_eq!(withdrawn.state, "failed");
    assert!(
        withdrawn.status_detail.starts_with("withdrawn by ")
            && withdrawn.status_detail.ends_with(": created by mistake"),
        "{}",
        withdrawn.status_detail
    );
    assert!(!awaiting_approval(&client.fleet_status().await.unwrap()));
    // The withdrawal held the environment lease, so the generation moved.
    let generation = current_generation(&client, "stage").await;
    let (approve, apply) =
        signed_plan_requests(&root, "withdraw-stage", "stage", &digest, generation);
    for refused in [
        client.approve_plan(&plan_id, &approve).await.unwrap_err(),
        client.apply_plan(&plan_id, &apply).await.unwrap_err(),
    ] {
        let text = format!("{refused:#}");
        assert!(
            text.contains("409") && text.contains("was withdrawn by"),
            "{text}"
        );
    }

    let held = client.plan_environment("stage", generation).await.unwrap();
    let held_id = held.resource.clone().unwrap();
    let (approve_held, _) = signed_plan_requests(
        &root,
        "withdraw-held",
        "stage",
        &held.digest.unwrap(),
        generation,
    );
    client.approve_plan(&held_id, &approve_held).await.unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::get("/v1/runtime/environments/stage/work")
                .header("authorization", "Bearer runtime-secret")
                .header("x-tenkai-runtime-instance", "runtime-test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let work = serde_json::from_slice::<RuntimeWork>(&bytes).unwrap();
    assert_eq!(work.plan.map(|plan| plan.id), Some(held_id.clone()));
    let refused = client
        .withdraw_plan(&held_id, "stage", "too late")
        .await
        .unwrap_err();
    let text = format!("{refused:#}");
    assert!(
        text.contains("409") && text.contains("an environment runtime holds it"),
        "{text}"
    );
    assert_eq!(
        client.inspect_plan(&held_id).await.unwrap().state,
        "computed"
    );
    let _ = std::fs::remove_dir_all(root);
}

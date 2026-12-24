use super::super::*;
use proptest::prelude::*;
use tenkai::storage::lease_fencing_contract::{LeaseOp, check_lease_fencing};

/// #1657: the Postgres catalog answers generated lease histories as the model
/// does. Requires feature `postgres` and `TENKAI_POSTGRES_URL`.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_lease_fencing_refuses_every_older_lease() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let tenant = tenants.tenant("fencing");
    let histories = prop::collection::vec(prop::sample::select(LeaseOp::choices()), 1..24);
    proptest!(ProptestConfig::with_cases(64), |(history in histories)| {
        check_lease_fencing(&store, Some(tenant.as_str()), &history)
            .map_err(TestCaseError::fail)?;
    });
}

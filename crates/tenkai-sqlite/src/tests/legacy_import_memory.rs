//! Opening a large pre-0.3 graph store must not load it into memory (#498).
//!
//! The legacy import used to read every `embedded_*` row into memory before
//! `tenkai-server` bound its listener, so a multi-GiB store exhausted memory
//! and the server never became ready. The measurement runs alone in a child
//! process, so its peak RSS (`VmHWM`) isolates the cost of the import.

const MEASURE: &str = "TENKAI_TEST_MEASURE_LEGACY_IMPORT";

#[test]
fn opening_a_large_legacy_graph_store_keeps_memory_flat() {
    if std::env::var_os(MEASURE).is_some() {
        return measure();
    }
    let (_, module) = module_path!().split_once("::").unwrap();
    let name = format!("{module}::opening_a_large_legacy_graph_store_keeps_memory_flat");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name.as_str(), "--exact", "--nocapture"])
        .env(MEASURE, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn measure() {
    use crate::{SqliteStore, legacy::EmbeddedStore};
    use tenkai::ontology::{KIND_ENVIRONMENT, NS, env_id};

    const OBJECTS: usize = 640;
    const PAYLOAD: usize = 256 * 1024;
    const BUDGET_MIB: u64 = 96;

    fn peak_rss_mib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.split_whitespace().next()?.parse::<u64>().ok())
            .expect("VmHWM")
            / 1024
    }

    let path = std::env::temp_dir().join(format!("tenkai-498-legacy-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let graph = EmbeddedStore::open(&path, "tenkai".into()).unwrap();
        for index in 0..OBJECTS {
            let name = format!("env-{index}");
            graph
                .put(tenkai::pb::record::Object {
                    id: env_id(&name),
                    kind: KIND_ENVIRONMENT.into(),
                    namespace: NS.into(),
                    properties: [("facts.inventory".into(), "x".repeat(PAYLOAD))]
                        .into_iter()
                        .collect(),
                    name,
                    created: 1,
                    updated: 1,
                    ..Default::default()
                })
                .unwrap();
        }
    }
    let legacy_mib = std::fs::metadata(&path).unwrap().len() / (1024 * 1024);

    let before = peak_rss_mib();
    let store = SqliteStore::open(&path).unwrap();
    let growth = peak_rss_mib().saturating_sub(before);
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }

    assert!(
        legacy_mib > 3 * BUDGET_MIB,
        "fixture too small to tell streaming from loading: {legacy_mib} MiB"
    );
    assert!(
        growth < BUDGET_MIB,
        "opening a {legacy_mib} MiB legacy store raised peak RSS by {growth} MiB (budget {BUDGET_MIB} MiB)"
    );
}

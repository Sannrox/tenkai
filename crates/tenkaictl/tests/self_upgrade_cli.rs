//! The self-upgrade readiness probe follows the outbound trust settings (#1661).

use std::path::Path;
use std::process::Output;
use std::sync::Arc;

#[allow(dead_code)]
mod common;

use tenkai::server_self_upgrade::{BINARIES, Home};

/// A server home switched from one fake version to another, not yet confirmed.
fn switched_home(root: &Path) -> Home {
    use std::os::unix::fs::PermissionsExt as _;
    let database = root.join("tenkai.db");
    tenkai_sqlite::SqliteStore::open(&database).unwrap();
    let home = Home::new(root.join("home")).with_copy_store(tenkai_sqlite::copy_store_file);
    let schema = tenkai::storage::SCHEMA_VERSION;
    for (at, version) in ["old", "new"].into_iter().enumerate() {
        let staged = root.join(version);
        std::fs::create_dir_all(&staged).unwrap();
        for name in BINARIES {
            let path = staged.join(name);
            let script = format!(
                "#!/bin/sh\n# {version}\necho '{{\"stored\":{schema},\"supported\":{schema}}}'\n"
            );
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let id = home.stage(&staged).unwrap();
        home.switch(&id, &database, at as i64 + 1).unwrap();
        if version == "old" {
            home.confirm().unwrap();
        }
    }
    home
}

/// An HTTPS server that is always ready. Returns its URL and its CA's PEM.
async fn ready_server() -> (String, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/readyz", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = [0_u8; 1024];
            let _ = tls.read(&mut request).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
            let _ = tls.shutdown().await;
        }
    });
    (url, ca_pem)
}

async fn confirm(root: &Path, url: &str, bundle: &Path) -> Output {
    let mut command = std::process::Command::new(common::workspace_bin("tenkaictl"));
    command
        .args(["self-upgrade", "confirm", "--ready-timeout-secs", "0"])
        .args(["--ready-url", url, "--home"])
        .arg(root.join("home"))
        .env("TENKAI_CA_BUNDLE", bundle)
        .env("TENKAI_TLS_SYSTEM_ROOTS", "false");
    tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap()
}

/// A broken bundle is refused before the switch is touched, and a readable one
/// is what the probe trusts. A probe that ignored the settings would roll a
/// healthy server back in both cases.
#[tokio::test(flavor = "multi_thread")]
async fn readiness_probe_follows_the_outbound_trust_settings() {
    let root = std::env::temp_dir().join(format!(
        "tenkaictl-self-upgrade-trust-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let home = switched_home(&root);
    let switched = home.current().unwrap();
    let (url, ca_pem) = ready_server().await;
    let bundle = root.join("ca.pem");

    let refused = confirm(&root, &url, &bundle).await;
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(error.contains("TENKAI_CA_BUNDLE"), "{error}");
    assert_eq!(home.current().unwrap(), switched);

    std::fs::write(&bundle, ca_pem).unwrap();
    let confirmed = confirm(&root, &url, &bundle).await;
    let error = String::from_utf8_lossy(&confirmed.stderr);
    assert!(confirmed.status.success(), "{error}");
    assert!(home.record().unwrap().unwrap().confirmed);
    assert_eq!(home.current().unwrap(), switched);
    let _ = std::fs::remove_dir_all(root);
}

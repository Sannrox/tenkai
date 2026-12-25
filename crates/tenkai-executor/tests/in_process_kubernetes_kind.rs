//! Live kind-cluster evidence for in-process server-side apply (#376).
//!
//! Ignored by default so `make test` stays cluster-free. CI copies the kind
//! kubeconfig to an environment-scoped file and sets `TENKAI_CLUSTER_CONFIG`.
//! The executor never reads `KUBECONFIG`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use tenkai::software_executor::{SoftwareApplyRequest, SoftwareExecutor, SoftwareObserveStatus};
use tenkai_executor::{FIELD_MANAGER, InProcessKubernetesExecutor, LiveKubeApi};

fn cluster_config() -> PathBuf {
    let raw = std::env::var("TENKAI_CLUSTER_CONFIG")
        .expect("TENKAI_CLUSTER_CONFIG must be an environment-scoped kubeconfig file");
    let path = PathBuf::from(raw);
    assert!(
        path.is_file(),
        "TENKAI_CLUSTER_CONFIG {} is not a file",
        path.display()
    );
    path
}

fn write_workdir(root: &Path, name: &str, image: &str, replicas: u32) {
    let manifests = root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    std::fs::write(
        manifests.join("deploy.yaml"),
        format!(
            r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
spec:
  replicas: {replicas}
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
    spec:
      containers:
        - name: pause
          image: {image}
          imagePullPolicy: IfNotPresent
"#
        ),
    )
    .unwrap();
}

fn request(root: &Path, kubeconfig: &Path, env: &str, version: &str) -> SoftwareApplyRequest {
    SoftwareApplyRequest {
        product: "edge-app".into(),
        instance: String::new(),
        version: version.into(),
        environment: env.into(),
        workdir: root.to_path_buf(),
        release_id: format!("tenkai:release:edge-app@{version}"),
        overlays: Default::default(),
        config_digest: String::new(),
        artifact_pulls: Vec::new(),
        cluster_config_path: Some(kubeconfig.to_path_buf()),
        secret_dir_path: None,
        apply_attempt: String::new(),
        dependency_document: String::new(),
        opened_secrets: Vec::new(),
        remove_owned_secrets: false,
        identity: None,
        cluster_namespace: String::new(),
    }
}

fn kubectl(kubeconfig: &Path, args: &[&str]) -> std::process::Output {
    Command::new("kubectl")
        .arg("--kubeconfig")
        .arg(kubeconfig)
        .args(args)
        .output()
        .expect("start kubectl")
}

/// `.spec.replicas` of the live Deployment `name` in `namespace`.
fn live_replicas(kubeconfig: &Path, namespace: &str, name: &str) -> String {
    let output = kubectl(
        kubeconfig,
        &[
            "get",
            "deployment",
            name,
            "-n",
            namespace,
            "-o",
            "jsonpath={.spec.replicas}",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn unique_env(suffix: &str) -> String {
    format!(
        "tk376{suffix}{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    )
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn apply_a_to_b_to_rollback_observes_rollout_conditions() {
    let kubeconfig = cluster_config();
    let env = unique_env("ab");
    let root_a = std::env::temp_dir().join(format!("{env}-a"));
    let root_b = std::env::temp_dir().join(format!("{env}-b"));
    let _ = std::fs::remove_dir_all(&root_a);
    let _ = std::fs::remove_dir_all(&root_b);
    write_workdir(&root_a, "edge", "registry.k8s.io/pause:3.10", 1);
    write_workdir(&root_b, "edge", "registry.k8s.io/pause:3.10", 2);
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(90));
    executor
        .apply(&request(&root_a, &kubeconfig, &env, "1.0.0"))
        .expect("apply A");
    assert_eq!(
        executor
            .observe(&request(&root_a, &kubeconfig, &env, "1.0.0"))
            .unwrap(),
        SoftwareObserveStatus::Present
    );
    executor
        .apply(&request(&root_b, &kubeconfig, &env, "2.0.0"))
        .expect("apply B");
    assert_eq!(live_replicas(&kubeconfig, &env, "edge"), "2", "B is live");
    executor
        .apply(&request(&root_a, &kubeconfig, &env, "1.0.0"))
        .expect("rollback to A");
    assert_eq!(
        executor
            .observe(&request(&root_a, &kubeconfig, &env, "1.0.0"))
            .unwrap(),
        SoftwareObserveStatus::Present
    );
    assert_eq!(
        live_replicas(&kubeconfig, &env, "edge"),
        "1",
        "the rollback restored A"
    );
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root_a);
    let _ = std::fs::remove_dir_all(root_b);
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn pod_disruption_budget_applies_and_is_removed_with_the_product() {
    let kubeconfig = cluster_config();
    let env = unique_env("pdb");
    let root = std::env::temp_dir().join(format!("{env}-pdb"));
    let _ = std::fs::remove_dir_all(&root);
    write_workdir(&root, "edge", "registry.k8s.io/pause:3.10", 2);
    std::fs::write(
        root.join("manifests/pdb.yaml"),
        "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: edge\nspec:\n  minAvailable: 1\n  selector:\n    matchLabels:\n      app: edge\n",
    )
    .unwrap();
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(90));
    let request = request(&root, &kubeconfig, &env, "1.0.0");
    executor
        .apply(&request)
        .expect("apply with a PodDisruptionBudget");
    let pdb = ["get", "poddisruptionbudget", "edge", "-n", &env];
    assert!(kubectl(&kubeconfig, &pdb).status.success());

    executor.remove(&request).expect("remove");

    // NotFound, not any kubectl failure (an unreachable API also exits non-zero).
    let after = kubectl(&kubeconfig, &pdb);
    let stderr = String::from_utf8_lossy(&after.stderr);
    assert!(
        !after.status.success() && stderr.contains("NotFound"),
        "PodDisruptionBudget survived removal: {stderr}"
    );
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root);
}

/// Busybox from the Kubernetes test image registry, for containers that
/// need a shell.
const BUSYBOX: &str = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1";

/// One Deployment whose container runs `script` under `sh -c`, with an
/// optional readiness file probe.
fn write_script_workdir(root: &Path, name: &str, script: &str, readiness: bool) {
    let manifests = root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    let probe = if readiness {
        "          readinessProbe:\n            exec:\n              command: [\"cat\", \"/tmp/ready\"]\n            periodSeconds: 2\n"
    } else {
        ""
    };
    std::fs::write(
        manifests.join("deploy.yaml"),
        format!(
            r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: app
          image: {BUSYBOX}
          imagePullPolicy: IfNotPresent
          command: ["sh", "-c", {script:?}]
{probe}"#
        ),
    )
    .unwrap();
}

/// Apply that must fail before `timeout`; returns the error text.
fn apply_fails_before_timeout(root: &Path, env: &str, timeout: Duration) -> String {
    let kubeconfig = cluster_config();
    let executor = InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(timeout);
    let started = std::time::Instant::now();
    let err = executor
        .apply(&request(root, &kubeconfig, env, "1.0.0"))
        .unwrap_err();
    let err = format!("{err:#}");
    eprintln!("{err}");
    assert!(
        started.elapsed() < timeout,
        "a terminal stall must fail before the {timeout:?} timeout: {err}"
    );
    assert!(err.contains("cannot become Available"), "{err}");
    let _ = kubectl(&kubeconfig, &["delete", "namespace", env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root);
    err
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn failing_rollout_names_the_image_pull_failure() {
    let env = unique_env("fail");
    let root = std::env::temp_dir().join(format!("{env}-fail"));
    let _ = std::fs::remove_dir_all(&root);
    write_workdir(&root, "edge", "tenkai.invalid/missing:fail", 1);
    let err = apply_fails_before_timeout(&root, &env, Duration::from_secs(180));
    assert!(
        err.contains("ImagePullBackOff") || err.contains("ErrImagePull"),
        "{err}"
    );
    assert!(
        err.contains("rollout incomplete") || err.contains("cannot become Available"),
        "{err}"
    );
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn a_crash_loop_fails_the_step_naming_the_exit_code() {
    let env = unique_env("crash");
    let root = std::env::temp_dir().join(format!("{env}-crash"));
    let _ = std::fs::remove_dir_all(&root);
    write_script_workdir(
        &root,
        "edge",
        "echo upstream not found > /dev/termination-log; exit 3",
        // The readiness probe never passes, so a container that exits right
        // after starting never counts as available between restarts.
        true,
    );
    let err = apply_fails_before_timeout(&root, &env, Duration::from_secs(240));
    assert!(err.contains("CrashLoopBackOff after"), "{err}");
    assert!(
        err.contains("last exit code 3 (Error): upstream not found"),
        "{err}"
    );
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn a_rollout_that_replaces_a_crash_loop_succeeds() {
    let kubeconfig = cluster_config();
    let env = unique_env("heal");
    let broken = std::env::temp_dir().join(format!("{env}-broken"));
    let fixed = std::env::temp_dir().join(format!("{env}-fixed"));
    let _ = std::fs::remove_dir_all(&broken);
    let _ = std::fs::remove_dir_all(&fixed);
    write_script_workdir(&broken, "edge", "exit 3", true);
    write_script_workdir(&fixed, "edge", "touch /tmp/ready; exec sleep 3600", true);
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(240));
    let err = executor
        .apply(&request(&broken, &kubeconfig, &env, "1.0.0"))
        .unwrap_err();
    assert!(format!("{err:#}").contains("CrashLoopBackOff"), "{err:#}");
    // The crash-looping pods of 1.0.0 are still there while 2.0.0 rolls out.
    executor
        .apply(&request(&fixed, &kubeconfig, &env, "2.0.0"))
        .expect("the pods being replaced must not fail the new rollout");
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(broken);
    let _ = std::fs::remove_dir_all(fixed);
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn an_admission_refusal_fails_the_step_naming_the_policy() {
    let kubeconfig = cluster_config();
    let env = unique_env("psa");
    let root = std::env::temp_dir().join(format!("{env}-psa"));
    let _ = std::fs::remove_dir_all(&root);
    write_workdir(&root, "edge", "registry.k8s.io/pause:3.10", 1);
    let created = kubectl(&kubeconfig, &["create", "namespace", &env]);
    assert!(created.status.success(), "{created:?}");
    let labeled = kubectl(
        &kubeconfig,
        &[
            "label",
            "namespace",
            &env,
            "pod-security.kubernetes.io/enforce=restricted",
        ],
    );
    assert!(labeled.status.success(), "{labeled:?}");
    let started = std::time::Instant::now();
    let err = apply_fails_before_timeout(&root, &env, Duration::from_secs(120));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "an admission refusal must fail within seconds, took {:?}",
        started.elapsed()
    );
    assert!(err.contains("ReplicaFailure=True FailedCreate"), "{err}");
    assert!(err.contains("violates PodSecurity"), "{err}");
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn a_slow_healthy_rollout_still_succeeds() {
    let kubeconfig = cluster_config();
    let env = unique_env("slow");
    let root = std::env::temp_dir().join(format!("{env}-slow"));
    let _ = std::fs::remove_dir_all(&root);
    write_script_workdir(
        &root,
        "edge",
        "sleep 20; touch /tmp/ready; exec sleep 3600",
        true,
    );
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(180));
    let started = std::time::Instant::now();
    executor
        .apply(&request(&root, &kubeconfig, &env, "1.0.0"))
        .expect("a slow but healthy rollout completes");
    assert!(
        started.elapsed() >= Duration::from_secs(20),
        "the wait must cover the slow readiness, took {:?}",
        started.elapsed()
    );
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn foreign_field_manager_conflicts_without_force() {
    let kubeconfig = cluster_config();
    let env = unique_env("fm");
    let root = std::env::temp_dir().join(format!("{env}-fm"));
    let _ = std::fs::remove_dir_all(&root);
    write_workdir(&root, "edge", "registry.k8s.io/pause:3.10", 2);
    let created = kubectl(&kubeconfig, &["create", "namespace", &env]);
    assert!(created.status.success(), "{created:?}");
    let helm = std::env::temp_dir().join(format!("{env}-helm.yaml"));
    std::fs::write(
        &helm,
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: edge
spec:
  replicas: 1
  selector:
    matchLabels:
      app: edge
  template:
    metadata:
      labels:
        app: edge
    spec:
      containers:
        - name: pause
          image: registry.k8s.io/pause:3.10
          imagePullPolicy: IfNotPresent
"#,
    )
    .unwrap();
    let applied = kubectl(
        &kubeconfig,
        &[
            "apply",
            "--server-side",
            "--field-manager=helm",
            "--namespace",
            &env,
            "-f",
            helm.to_str().unwrap(),
        ],
    );
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(20));
    let err = executor
        .apply(&request(&root, &kubeconfig, &env, "1.0.0"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("server-side apply conflict"), "{err}");
    assert!(err.contains("helm"), "the foreign manager is named: {err}");
    assert!(
        err.contains(&format!("{FIELD_MANAGER} refused to overwrite")),
        "{err}"
    );
    assert!(!err.to_ascii_lowercase().contains("force=true"), "{err}");
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root);
}

fn api_group_present(kubeconfig: &Path, group: &str) -> bool {
    let output = kubectl(
        kubeconfig,
        &["api-resources", "--api-group", group, "-o", "name"],
    );
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .any(|name| !name.is_empty())
}

/// OpenShift restricted SCC is the same admission class as Pod Security on
/// kind. Skip when the cluster has no `security.openshift.io` (plain kind).
#[test]
#[ignore = "requires a cluster, TENKAI_CLUSTER_CONFIG, and security.openshift.io"]
fn restricted_openshift_security_refuses_an_unconfigured_workload_and_names_the_cause() {
    let kubeconfig = cluster_config();
    if !api_group_present(&kubeconfig, "security.openshift.io") {
        eprintln!("skip: security.openshift.io is not served");
        return;
    }
    let env = unique_env("scc");
    let root = std::env::temp_dir().join(format!("{env}-scc"));
    let _ = std::fs::remove_dir_all(&root);
    write_workdir(&root, "edge", "registry.k8s.io/pause:3.10", 1);
    let started = std::time::Instant::now();
    let err = apply_fails_before_timeout(&root, &env, Duration::from_secs(120));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "an SCC refusal must fail within seconds, took {:?}",
        started.elapsed()
    );
    let lower = err.to_ascii_lowercase();
    assert!(
        lower.contains("is forbidden")
            || lower.contains("denied the request")
            || lower.contains("scc")
            || lower.contains("securitycontextconstraints"),
        "{err}"
    );
}

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn cluster_namespace_create_applies_labels_and_quota() {
    let kubeconfig = cluster_config();
    let name = format!("tk1096{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let executor =
        InProcessKubernetesExecutor::new(LiveKubeApi).with_timeout(Duration::from_secs(20));
    let spec = tenkai::cluster_namespace::ClusterNamespaceSpec {
        labels: std::collections::BTreeMap::from([("team".into(), "pay".into())]),
        quota: std::collections::BTreeMap::from([("pods".into(), "10".into())]),
        ..tenkai::cluster_namespace::ClusterNamespaceSpec::default()
    };
    executor
        .apply_cluster_namespace(&tenkai::cluster_namespace::ClusterNamespaceApplyRequest {
            environment: name.clone(),
            cluster_config_path: Some(kubeconfig.clone()),
            name: name.clone(),
            action: tenkai::cluster_namespace::ClusterNamespaceAction::Create,
            spec: spec.clone(),
        })
        .unwrap();
    let labels = kubectl(
        &kubeconfig,
        &[
            "get",
            "namespace",
            &name,
            "-o",
            "jsonpath={.metadata.labels.team}",
        ],
    );
    assert!(
        labels.status.success(),
        "{}",
        String::from_utf8_lossy(&labels.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&labels.stdout), "pay");
    let quota = kubectl(
        &kubeconfig,
        &[
            "get",
            "resourcequota",
            "tenkai",
            "-n",
            &name,
            "-o",
            "jsonpath={.spec.hard.pods}",
        ],
    );
    assert!(
        quota.status.success(),
        "{}",
        String::from_utf8_lossy(&quota.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&quota.stdout), "10");
    executor
        .apply_cluster_namespace(&tenkai::cluster_namespace::ClusterNamespaceApplyRequest {
            environment: name.clone(),
            cluster_config_path: Some(kubeconfig.clone()),
            name: name.clone(),
            action: tenkai::cluster_namespace::ClusterNamespaceAction::Delete,
            spec,
        })
        .unwrap();
    let gone = kubectl(&kubeconfig, &["get", "namespace", &name]);
    assert!(
        !gone.status.success(),
        "namespace {name} must be gone after delete"
    );
}

/// Every field here is one the API server completes on its own (#1632).
const SERVER_DEFAULTED: &str = r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: web
data: {}
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector:
    app: web
  ports:
    - port: 80
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: web
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: web
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: web
subjects:
  - kind: ServiceAccount
    name: web
  - kind: Group
    name: web
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
spec:
  podSelector: {}
  ingress: []
  egress:
    - ports:
        - port: 53
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
spec:
  defaultBackend:
    service:
      name: web
      port:
        number: 80
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: web
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: web
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: pause
          image: registry.k8s.io/pause:3.10
          args: []
          env:
            - name: EMPTY
              value: ""
            - name: POD
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            - name: CPUS
              valueFrom:
                resourceFieldRef:
                  resource: limits.cpu
          volumeMounts:
            - name: scratch
              mountPath: /scratch
      volumes:
        - name: scratch
        - name: data
          persistentVolumeClaim:
            claimName: web
        - name: tls
          secret:
            secretName: web-tls
            optional: true
            items:
              - key: tls.crt
                path: tls.crt
        - name: tenkai-dependencies
          configMap:
            name: tenkai-dependencies-${TENKAI_INSTANCE}
            optional: true
        - name: token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
"#;

#[test]
#[ignore = "requires a kind cluster and TENKAI_CLUSTER_CONFIG"]
fn fields_the_api_server_completes_are_not_target_changes() {
    let kubeconfig = cluster_config();
    let env = unique_env("def");
    let root = std::env::temp_dir().join(&env);
    let manifests = root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    std::fs::write(manifests.join("all.yaml"), SERVER_DEFAULTED).unwrap();
    let request = request(&root, &kubeconfig, &env, "1.0.0");
    let rendered = root.join("rendered.yaml");
    std::fs::write(
        &rendered,
        SERVER_DEFAULTED.replace("${TENKAI_INSTANCE}", request.instance_name()),
    )
    .unwrap();
    let rendered = rendered.to_str().unwrap();
    for args in [
        ["create", "namespace", env.as_str()].as_slice(),
        &[
            "apply",
            "--server-side",
            "--field-manager",
            FIELD_MANAGER,
            "-n",
            &env,
            "-f",
            rendered,
        ],
    ] {
        let output = kubectl(&kubeconfig, args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let executor = InProcessKubernetesExecutor::new(LiveKubeApi);

    let changes = executor.render_target_changes(&request);
    let drift = executor.observe_spec_drift(&request);
    let removed = kubectl(
        &kubeconfig,
        &[
            "patch",
            "deployment",
            "web",
            "-n",
            &env,
            "--type=json",
            "-p",
            r#"[{"op":"remove","path":"/spec/template/spec/volumes/4"}]"#,
        ],
    );
    let after_removal = executor.render_target_changes(&request);
    let _ = kubectl(&kubeconfig, &["delete", "namespace", &env, "--wait=false"]);
    let _ = std::fs::remove_dir_all(root);

    let changed = changes
        .unwrap()
        .into_iter()
        .filter(|change| !change.fields.is_empty())
        .collect::<Vec<_>>();
    assert!(changed.is_empty(), "{changed:#?}");
    assert_eq!(drift.unwrap().status, "current");
    assert!(removed.status.success(), "{removed:?}");
    let changed = after_removal
        .unwrap()
        .into_iter()
        .flat_map(|change| change.fields)
        .map(|field| field.field)
        .collect::<Vec<_>>();
    assert_eq!(changed, ["volumes"]);
}

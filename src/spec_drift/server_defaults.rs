//! Fields the Kubernetes API server completes when a manifest leaves them out
//! (#1632). Without them, an object applied from its own release differs from
//! that release.
//!
//! Only the desired side is completed, only where it is silent, and only for
//! fields the comparison reads. The live object is compared as observed, so
//! anything else it gained or lost still counts as a change.

use std::borrow::Cow;

use serde_json::{Value, json};

const RBAC_GROUP: &str = "rbac.authorization.k8s.io";

/// `desired` as the API server would store it, given the `live` object.
pub(super) fn complete<'a>(kind: &str, desired: &'a Value, live: &Value) -> Cow<'a, Value> {
    let mut object = desired.clone();
    match kind {
        "Deployment" | "StatefulSet" | "ReplicaSet" => {
            if let Some(spec) = object.get_mut("spec") {
                default(spec, "replicas", json!(1));
            }
            complete_pod(&mut object, "/spec/template/spec");
        }
        "DaemonSet" | "Job" => complete_pod(&mut object, "/spec/template/spec"),
        "CronJob" => complete_pod(&mut object, "/spec/jobTemplate/spec/template/spec"),
        "ConfigMap" => drop_empty(&mut object, "data"),
        "Service" => {
            for port in items(&mut object, "/spec/ports") {
                let target = port.get("port").cloned().unwrap_or(Value::Null);
                default(port, "targetPort", target);
            }
        }
        "RoleBinding" => {
            if let Some(role) = object.get_mut("roleRef") {
                default(role, "apiGroup", json!(RBAC_GROUP));
            }
            for subject in items(&mut object, "/subjects") {
                match subject.get("kind").and_then(Value::as_str) {
                    Some("User" | "Group") => default(subject, "apiGroup", json!(RBAC_GROUP)),
                    _ => drop_empty(subject, "apiGroup"),
                }
            }
        }
        "NetworkPolicy" => complete_network_policy(&mut object),
        "PersistentVolumeClaim" => {
            if let Some(spec) = object.get_mut("spec") {
                default(spec, "volumeMode", json!("Filesystem"));
                // The cluster picks both when the claim does not.
                take_live(spec, live, "storageClassName");
                take_live(spec, live, "volumeName");
            }
        }
        "Namespace" => {
            default(&mut object, "spec", json!({}));
            if let Some(spec) = object.get_mut("spec") {
                default(spec, "finalizers", json!(["kubernetes"]));
            }
        }
        _ => return Cow::Borrowed(desired),
    }
    Cow::Owned(object)
}

fn complete_pod(object: &mut Value, pod: &str) {
    for key in ["containers", "initContainers"] {
        for container in items(object, &format!("{pod}/{key}")) {
            drop_empty(container, "command");
            drop_empty(container, "args");
            for env in items(container, "/env") {
                drop_empty(env, "value");
                if let Some(field) = env.pointer_mut("/valueFrom/fieldRef") {
                    default(field, "apiVersion", json!("v1"));
                }
                if let Some(resource) = env.pointer_mut("/valueFrom/resourceFieldRef") {
                    default(resource, "divisor", json!("0"));
                }
            }
        }
    }
    for volume in items(object, &format!("{pod}/volumes")) {
        let sourceless = volume.as_object().is_some_and(|volume| {
            volume
                .iter()
                .all(|(key, source)| key == "name" || source.is_null())
        });
        if sourceless {
            default(volume, "emptyDir", json!({}));
        }
    }
}

fn complete_network_policy(object: &mut Value) {
    let Some(spec) = object.get_mut("spec") else {
        return;
    };
    drop_empty(spec, "ingress");
    drop_empty(spec, "egress");
    drop_empty(spec, "policyTypes");
    let types = if spec.get("egress").is_some() {
        json!(["Ingress", "Egress"])
    } else {
        json!(["Ingress"])
    };
    default(spec, "policyTypes", types);
    for rules in ["/ingress", "/egress"] {
        for rule in items(spec, rules) {
            for port in items(rule, "/ports") {
                default(port, "protocol", json!("TCP"));
            }
        }
    }
}

fn items<'a>(value: &'a mut Value, pointer: &str) -> impl Iterator<Item = &'a mut Value> {
    value
        .pointer_mut(pointer)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

/// Set `key` when the manifest leaves it out or writes it as null.
fn default(object: &mut Value, key: &str, value: Value) {
    if let Some(object) = object.as_object_mut()
        && object.get(key).is_none_or(Value::is_null)
    {
        object.insert(key.into(), value);
    }
}

/// Use the live value of a spec field the manifest leaves to the cluster.
fn take_live(spec: &mut Value, live: &Value, key: &str) {
    if let Some(value) = live.get("spec").and_then(|spec| spec.get(key)) {
        default(spec, key, value.clone());
    }
}

/// The API server does not store an empty optional field.
fn drop_empty(object: &mut Value, key: &str) {
    if let Some(object) = object.as_object_mut()
        && object.get(key).is_some_and(|value| match value {
            Value::Null => true,
            Value::String(text) => text.is_empty(),
            Value::Array(items) => items.is_empty(),
            Value::Object(fields) => fields.is_empty(),
            _ => false,
        })
    {
        object.remove(key);
    }
}

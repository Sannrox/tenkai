//! Runtime agent enrollments and credentials (#630). Redemption is one
//! conditional update, so of two servers redeeming one token, one wins.

use super::*;
use super::{Inner, pg};

/// The runner attestation upsert, in the caller's transaction (#675).
fn upsert_attestation(
    tx: &mut postgres::Transaction<'_>,
    record: &RuntimeAttestationRecord,
) -> Result<()> {
    tx.execute(
        "INSERT INTO runtime_attestations(runner_id,environment_id,evidence_digest,
             key_fingerprint,checked_at,bound_at,refusal_reason,refused_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(runner_id) DO UPDATE SET
             environment_id=excluded.environment_id,
             evidence_digest=COALESCE(excluded.evidence_digest, runtime_attestations.evidence_digest),
             key_fingerprint=CASE WHEN excluded.evidence_digest IS NULL
                 THEN runtime_attestations.key_fingerprint ELSE excluded.key_fingerprint END,
             checked_at=CASE WHEN excluded.evidence_digest IS NULL
                 THEN runtime_attestations.checked_at ELSE excluded.checked_at END,
             bound_at=CASE WHEN excluded.evidence_digest IS NULL
                 THEN runtime_attestations.bound_at ELSE excluded.bound_at END,
             refusal_reason=excluded.refusal_reason, refused_at=excluded.refused_at",
        &[
            &record.runner_id,
            &record.environment_id,
            &record.evidence_digest,
            &record.key_fingerprint,
            &record.checked_at,
            &record.bound_at,
            &record.refusal_reason,
            &record.refused_at,
        ],
    )
    .map_err(pg)?;
    Ok(())
}

fn upsert_sealing_key(
    tx: &mut postgres::Transaction<'_>,
    record: &RuntimeSealingKeyRecord,
) -> Result<()> {
    tx.execute(
        "INSERT INTO runtime_sealing_keys(runner_id,environment_id,public_key,fingerprint,recorded_at)
         VALUES($1,$2,$3,$4,$5)
         ON CONFLICT(runner_id) DO UPDATE SET
             environment_id=excluded.environment_id,
             public_key=excluded.public_key,
             fingerprint=excluded.fingerprint,
             recorded_at=excluded.recorded_at",
        &[
            &record.runner_id,
            &record.environment_id,
            &record.public_key,
            &record.fingerprint,
            &record.recorded_at,
        ],
    )
    .map_err(pg)?;
    Ok(())
}

fn refused(detail: &str) -> StoreError {
    StoreError::InvalidData {
        kind: "runtime enrollment",
        detail: detail.into(),
    }
}

impl Inner {
    pub(crate) fn create_runtime_enrollment(
        &self,
        schema: &str,
        enrollment: &RuntimeEnrollmentRecord,
    ) -> Result<()> {
        let enrollment = enrollment.clone();
        self.with_writer_schema(schema, move |tx| {
            let inserted = tx
                .execute(
                    "INSERT INTO runtime_enrollments(token_digest,environment_id,expires_at,created_by)
                     VALUES($1,$2,$3,$4) ON CONFLICT(token_digest) DO NOTHING",
                    &[
                        &enrollment.token_digest,
                        &enrollment.environment_id,
                        &enrollment.expires_at,
                        &enrollment.created_by,
                    ],
                )
                .map_err(pg)?;
            if inserted == 0 {
                return Err(StoreError::AlreadyExists {
                    kind: "runtime enrollment",
                    id: enrollment.token_digest.clone(),
                });
            }
            Ok(())
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "same arguments as the store method that calls it"
    )]
    pub(crate) fn redeem_runtime_enrollment(
        &self,
        schema: &str,
        environment: &str,
        token_digest: &str,
        credential_digest: &str,
        now: i64,
        attestation: Option<&RuntimeAttestationRecord>,
        sealing: Option<&RuntimeSealingKeyRecord>,
    ) -> Result<RuntimeCredentialRecord> {
        let environment_id = environment.to_owned();
        let token_digest = token_digest.to_owned();
        let credential_digest = credential_digest.to_owned();
        let attestation = attestation.cloned();
        let sealing = sealing.cloned();
        self.with_writer_schema(schema, move |tx| {
            let spent = tx
                .execute(
                    "UPDATE runtime_enrollments SET redeemed_at=$3
                     WHERE token_digest=$1 AND environment_id=$2
                       AND redeemed_at IS NULL AND expires_at>$3",
                    &[&token_digest, &environment_id, &now],
                )
                .map_err(pg)?;
            if spent == 0 {
                return Err(refused("unknown, spent or expired"));
            }
            tx.execute(
                "INSERT INTO runtime_credentials(credential_digest,environment_id,enrollment_digest,created_at)
                 VALUES($1,$2,$3,$4)",
                &[&credential_digest, &environment_id, &token_digest, &now],
            )
            .map_err(pg)?;
            if let Some(attestation) = &attestation {
                upsert_attestation(tx, attestation)?;
            }
            if let Some(sealing) = &sealing {
                upsert_sealing_key(tx, sealing)?;
            }
            Ok(RuntimeCredentialRecord {
                credential_digest,
                environment_id,
                enrollment_digest: token_digest,
                created_at: now,
                revoked_at: None,
            })
        })
    }

    pub(crate) fn lapsed_runtime_completion(
        &self,
        schema: &str,
        environment: &str,
        plan_id: &str,
        now: i64,
    ) -> Result<Option<String>> {
        let environment = environment.to_owned();
        let plan_id = plan_id.to_owned();
        self.with_schema(schema, move |tx| {
            Ok(tx
                .query_opt(
                    "SELECT completion_json FROM runtime_claims
                     WHERE plan_id=$1 AND environment_id=$2
                       AND completion_json IS NOT NULL AND expires_at<=$3",
                    &[&plan_id, &environment, &now],
                )
                .map_err(pg)?
                .map(|row| row.get(0)))
        })
    }

    pub(crate) fn runtime_credential(
        &self,
        schema: &str,
        credential_digest: &str,
    ) -> Result<Option<RuntimeCredentialRecord>> {
        let credential_digest = credential_digest.to_owned();
        self.with_schema(schema, move |tx| {
            let row = tx
                .query_opt(
                    "SELECT credential_digest,environment_id,enrollment_digest,created_at,revoked_at
                     FROM runtime_credentials WHERE credential_digest=$1",
                    &[&credential_digest],
                )
                .map_err(pg)?;
            Ok(row.map(|row| RuntimeCredentialRecord {
                credential_digest: row.get(0),
                environment_id: row.get(1),
                enrollment_digest: row.get(2),
                created_at: row.get(3),
                revoked_at: row.get(4),
            }))
        })
    }

    pub(crate) fn revoke_runtime_credential(
        &self,
        schema: &str,
        credential_digest: &str,
        now: i64,
        revocation: &RuntimeRevocation,
    ) -> Result<()> {
        let credential_digest = credential_digest.to_owned();
        let revocation = revocation.clone();
        self.with_writer_schema(schema, move |tx| {
            let known = tx
                .execute(
                    "UPDATE runtime_credentials SET revoked_at=COALESCE(revoked_at, $2)
                     WHERE credential_digest=$1",
                    &[&credential_digest, &now],
                )
                .map_err(pg)?;
            if known == 0 {
                return Err(StoreError::NotFound {
                    kind: "runtime credential",
                    id: credential_digest.clone(),
                });
            }
            tx.execute(
                "INSERT INTO runtime_credential_revocations(credential_digest,reason,revoked_by)
                 VALUES($1,$2,$3) ON CONFLICT(credential_digest) DO NOTHING",
                &[
                    &credential_digest,
                    &revocation.reason,
                    &revocation.revoked_by,
                ],
            )
            .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn runtime_runners(&self, schema: &str) -> Result<Vec<RuntimeRunnerRecord>> {
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT c.credential_digest,c.environment_id,c.enrollment_digest,c.created_at,
                            c.revoked_at,COALESCE(e.created_by,''),r.reason,r.revoked_by
                     FROM runtime_credentials c
                     LEFT JOIN runtime_enrollments e ON e.token_digest=c.enrollment_digest
                     LEFT JOIN runtime_credential_revocations r
                         ON r.credential_digest=c.credential_digest
                     ORDER BY c.environment_id, c.created_at, c.credential_digest",
                    &[],
                )
                .map_err(pg)?;
            Ok(rows
                .into_iter()
                .map(|row| {
                    let reason: Option<String> = row.get(6);
                    let revoked_by: Option<String> = row.get(7);
                    RuntimeRunnerRecord {
                        credential: RuntimeCredentialRecord {
                            credential_digest: row.get(0),
                            environment_id: row.get(1),
                            enrollment_digest: row.get(2),
                            created_at: row.get(3),
                            revoked_at: row.get(4),
                        },
                        created_by: row.get(5),
                        revocation: reason
                            .zip(revoked_by)
                            .map(|(reason, revoked_by)| RuntimeRevocation { reason, revoked_by }),
                    }
                })
                .collect())
        })
    }

    pub(crate) fn record_runtime_activity(
        &self,
        schema: &str,
        activity: &RuntimeActivityRecord,
    ) -> Result<()> {
        let activity = activity.clone();
        self.with_writer_schema(schema, move |tx| {
            // GREATEST ignores NULL, so an unset timestamp keeps the recorded one.
            tx.execute(
                "INSERT INTO runtime_activity(runner_id,instance_id,environment_id,owner,
                     runtime_version,last_work_at,last_heartbeat_at,last_inventory_at,executors,engines)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                 ON CONFLICT(runner_id,instance_id) DO UPDATE SET
                     environment_id=excluded.environment_id, owner=excluded.owner,
                     runtime_version=COALESCE(excluded.runtime_version, runtime_activity.runtime_version),
                     executors=COALESCE(excluded.executors, runtime_activity.executors),
                     engines=COALESCE(excluded.engines, runtime_activity.engines),
                     last_work_at=GREATEST(excluded.last_work_at, runtime_activity.last_work_at),
                     last_heartbeat_at=GREATEST(excluded.last_heartbeat_at, runtime_activity.last_heartbeat_at),
                     last_inventory_at=GREATEST(excluded.last_inventory_at, runtime_activity.last_inventory_at)",
                &[
                    &activity.runner_id,
                    &activity.instance_id,
                    &activity.environment_id,
                    &activity.owner,
                    &activity.runtime_version,
                    &activity.last_work_at,
                    &activity.last_heartbeat_at,
                    &activity.last_inventory_at,
                    &activity.executors,
                    &activity.engines,
                ],
            )
            .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn runtime_activity(&self, schema: &str) -> Result<Vec<RuntimeActivityRecord>> {
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT runner_id,instance_id,environment_id,owner,runtime_version,
                            last_work_at,last_heartbeat_at,last_inventory_at,executors,engines
                     FROM runtime_activity ORDER BY runner_id, instance_id",
                    &[],
                )
                .map_err(pg)?;
            Ok(rows
                .into_iter()
                .map(|row| RuntimeActivityRecord {
                    runner_id: row.get(0),
                    instance_id: row.get(1),
                    environment_id: row.get(2),
                    owner: row.get(3),
                    runtime_version: row.get(4),
                    last_work_at: row.get(5),
                    last_heartbeat_at: row.get(6),
                    last_inventory_at: row.get(7),
                    executors: row.get(8),
                    engines: row.get(9),
                })
                .collect())
        })
    }

    /// See [`RuntimeAttestationRecord`]: a binding replaces the bound fields
    /// and clears the refusal; a refusal keeps the binding (#675).
    /// See [`RuntimeAttestationRecord`]: a binding replaces the bound fields
    /// and clears the refusal; a refusal keeps the binding (#675).
    pub(crate) fn record_runtime_attestation(
        &self,
        schema: &str,
        record: &RuntimeAttestationRecord,
    ) -> Result<()> {
        let record = record.clone();
        self.with_writer_schema(schema, move |tx| upsert_attestation(tx, &record))
    }

    pub(crate) fn runtime_enrollment_usable(
        &self,
        schema: &str,
        environment: &str,
        token_digest: &str,
        now: i64,
    ) -> Result<bool> {
        let environment = environment.to_owned();
        let token_digest = token_digest.to_owned();
        self.with_schema(schema, move |tx| {
            Ok(tx
                .query_opt(
                    "SELECT 1 FROM runtime_enrollments
                     WHERE token_digest=$1 AND environment_id=$2
                       AND redeemed_at IS NULL AND expires_at>$3",
                    &[&token_digest, &environment, &now],
                )
                .map_err(pg)?
                .is_some())
        })
    }

    pub(crate) fn runtime_attestations(
        &self,
        schema: &str,
    ) -> Result<Vec<RuntimeAttestationRecord>> {
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT runner_id,environment_id,evidence_digest,key_fingerprint,checked_at,
                            bound_at,refusal_reason,refused_at
                     FROM runtime_attestations ORDER BY runner_id",
                    &[],
                )
                .map_err(pg)?;
            Ok(rows
                .into_iter()
                .map(|row| RuntimeAttestationRecord {
                    runner_id: row.get(0),
                    environment_id: row.get(1),
                    evidence_digest: row.get(2),
                    key_fingerprint: row.get(3),
                    checked_at: row.get(4),
                    bound_at: row.get(5),
                    refusal_reason: row.get(6),
                    refused_at: row.get(7),
                })
                .collect())
        })
    }

    pub(crate) fn record_runtime_sealing_key(
        &self,
        schema: &str,
        record: &RuntimeSealingKeyRecord,
    ) -> Result<()> {
        let record = record.clone();
        self.with_writer_schema(schema, move |tx| {
            upsert_sealing_key(tx, &record)?;
            Ok(())
        })
    }

    pub(crate) fn runtime_sealing_keys(
        &self,
        schema: &str,
        environment: &str,
    ) -> Result<Vec<RuntimeSealingKeyRecord>> {
        let environment = environment.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT s.runner_id,s.environment_id,s.public_key,s.fingerprint,s.recorded_at
                     FROM runtime_sealing_keys s
                     INNER JOIN runtime_credentials c ON c.credential_digest=s.runner_id
                     WHERE s.environment_id=$1 AND c.revoked_at IS NULL
                     ORDER BY s.runner_id",
                    &[&environment],
                )
                .map_err(pg)?;
            Ok(rows
                .into_iter()
                .map(|row| RuntimeSealingKeyRecord {
                    runner_id: row.get(0),
                    environment_id: row.get(1),
                    public_key: row.get(2),
                    fingerprint: row.get(3),
                    recorded_at: row.get(4),
                })
                .collect())
        })
    }

    pub(crate) fn runtime_sealing_key(
        &self,
        schema: &str,
        runner_id: &str,
    ) -> Result<Option<RuntimeSealingKeyRecord>> {
        let runner_id = runner_id.to_owned();
        self.with_schema(schema, move |tx| {
            Ok(tx
                .query_opt(
                    "SELECT runner_id,environment_id,public_key,fingerprint,recorded_at
                     FROM runtime_sealing_keys WHERE runner_id=$1",
                    &[&runner_id],
                )
                .map_err(pg)?
                .map(|row| RuntimeSealingKeyRecord {
                    runner_id: row.get(0),
                    environment_id: row.get(1),
                    public_key: row.get(2),
                    fingerprint: row.get(3),
                    recorded_at: row.get(4),
                }))
        })
    }

    pub(crate) fn live_runtime_claim_owners(&self, schema: &str, now: i64) -> Result<Vec<String>> {
        self.with_schema(schema, move |tx| {
            Ok(tx
                .query(
                    "SELECT DISTINCT owner FROM runtime_claims WHERE expires_at>$1 ORDER BY owner",
                    &[&now],
                )
                .map_err(pg)?
                .into_iter()
                .map(|row| row.get(0))
                .collect())
        })
    }
}

//! Fixed SQL for full typed row writes and SQL-side replay comparison.
use super::{
    ProjectionStoreError as Error,
    codec::{Material, integer},
};
use rmail_legacy::identity_projection::PreparedIdentityProjection;
use sqlx::{Postgres, QueryBuilder, Row, Transaction};

pub(super) async fn rows(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedIdentityProjection<'_>,
    material: &Material,
    generation: i64,
    import: i64,
    batch: usize,
    compare: bool,
) -> Result<(), Error> {
    domains(tx, prepared, material, generation, import, batch, compare).await?;
    users(tx, prepared, material, generation, import, batch, compare).await
}

#[allow(clippy::too_many_arguments)]
async fn domains(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedIdentityProjection<'_>,
    material: &Material,
    generation: i64,
    import: i64,
    batch: usize,
    compare: bool,
) -> Result<(), Error> {
    let table_ordinal = integer(material.domain_table)?;
    let table = &material.capture.tables()[material.domain_table];
    if compare {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rmail.identity_domains WHERE generation_id=$1",
        )
        .bind(generation)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Database)?;
        if count != integer(prepared.domains().len())? {
            return Err(Error::ReplayConflict);
        }
    }
    for (batch_index, records) in table.rows().chunks(batch).enumerate() {
        let base = batch_index.checked_mul(batch).ok_or(Error::LimitExceeded)?;
        let prefix = if compare {
            "WITH expected(generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,name,created_legacy,updated_legacy,domain_bin,forward,force_route,disabled,domain_bin_address,forward_domain,force_route_host,outbound_ip,outbound_ehlo,reference_id) AS ("
        } else {
            "INSERT INTO rmail.identity_domains (generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,name,created_legacy,updated_legacy,domain_bin,forward,force_route,disabled,domain_bin_address,forward_domain,force_route_host,outbound_ip,outbound_ehlo,reference_id) "
        };
        let mut query = QueryBuilder::<Postgres>::new(prefix);
        query.push_values(records.iter().enumerate(), |mut values, (index, record)| {
            let row = &prepared.domains()[record.source_row_index()];
            // Capture preparation checked the global row count fits bigint.
            values
                .push_bind(generation)
                .push_bind(import)
                .push_bind(table_ordinal)
                .push_bind((base + index) as i64)
                .push_bind(1i64)
                .push_bind(row.name)
                .push_bind(row.created_legacy)
                .push_bind(row.updated_legacy)
                .push_bind(row.domain_bin)
                .push_bind(row.forward)
                .push_bind(row.force_route)
                .push_bind(row.disabled)
                .push_bind(row.domain_bin_address)
                .push_bind(row.forward_domain)
                .push_bind(row.force_route_host)
                .push_bind(row.outbound_ip)
                .push_bind(row.outbound_ehlo)
                .push_bind(row.reference_id);
        });
        if compare {
            query.push(") SELECT count(*) FROM rmail.identity_domains AS stored JOIN expected ON stored.generation_id=expected.generation_id AND stored.name=expected.name");
            query.push(" AND stored.import_id IS NOT DISTINCT FROM expected.import_id AND stored.source_table_ordinal IS NOT DISTINCT FROM expected.source_table_ordinal AND stored.source_row_ordinal IS NOT DISTINCT FROM expected.source_row_ordinal AND stored.revision IS NOT DISTINCT FROM expected.revision AND stored.created_legacy IS NOT DISTINCT FROM expected.created_legacy AND stored.updated_legacy IS NOT DISTINCT FROM expected.updated_legacy AND stored.domain_bin IS NOT DISTINCT FROM expected.domain_bin AND stored.forward IS NOT DISTINCT FROM expected.forward AND stored.force_route IS NOT DISTINCT FROM expected.force_route AND stored.disabled IS NOT DISTINCT FROM expected.disabled AND stored.domain_bin_address IS NOT DISTINCT FROM expected.domain_bin_address AND stored.forward_domain IS NOT DISTINCT FROM expected.forward_domain AND stored.force_route_host IS NOT DISTINCT FROM expected.force_route_host AND stored.outbound_ip IS NOT DISTINCT FROM expected.outbound_ip AND stored.outbound_ehlo IS NOT DISTINCT FROM expected.outbound_ehlo AND stored.reference_id IS NOT DISTINCT FROM expected.reference_id");
            let matched = query
                .build()
                .persistent(false)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Database)?
                .try_get::<i64, _>(0)
                .map_err(|_| Error::Database)?;
            if matched != integer(records.len())? {
                return Err(Error::ReplayConflict);
            }
        } else {
            query
                .build()
                .persistent(false)
                .execute(&mut **tx)
                .await
                .map_err(|_| Error::Database)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn users(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedIdentityProjection<'_>,
    material: &Material,
    generation: i64,
    import: i64,
    batch: usize,
    compare: bool,
) -> Result<(), Error> {
    let table_ordinal = integer(material.user_table)?;
    let table = &material.capture.tables()[material.user_table];
    if compare {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM rmail.identity_users WHERE generation_id=$1")
                .bind(generation)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Database)?;
        if count != integer(prepared.users().len())? {
            return Err(Error::ReplayConflict);
        }
    }
    for (batch_index, records) in table.rows().chunks(batch).enumerate() {
        let base = batch_index.checked_mul(batch).ok_or(Error::LimitExceeded)?;
        let prefix = if compare {
            "WITH expected(generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,address,username,password,home,domain_name,uid,gid,name,reference_id,disabled,domain_admin,super_admin,strict_from_disabled,redirect_only,discard,internal_only,copy_to_sent,created_legacy,updated_legacy,redirect_to_legacy,quota_legacy) AS ("
        } else {
            "INSERT INTO rmail.identity_users (generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,address,username,password,home,domain_name,uid,gid,name,reference_id,disabled,domain_admin,super_admin,strict_from_disabled,redirect_only,discard,internal_only,copy_to_sent,created_legacy,updated_legacy,redirect_to_legacy,quota_legacy) "
        };
        let mut query = QueryBuilder::<Postgres>::new(prefix);
        query.push_values(records.iter().enumerate(), |mut values, (index, record)| {
            let row = &prepared.users()[record.source_row_index()];
            // Capture preparation checked the global row count fits bigint.
            values
                .push_bind(generation)
                .push_bind(import)
                .push_bind(table_ordinal)
                .push_bind((base + index) as i64)
                .push_bind(1i64)
                .push_bind(row.address)
                .push_bind(row.username)
                .push_bind(row.password)
                .push_bind(row.home)
                .push_bind(row.domain_name)
                .push_bind(row.uid)
                .push_bind(row.gid)
                .push_bind(row.name)
                .push_bind(row.reference_id)
                .push_bind(row.disabled)
                .push_bind(row.domain_admin)
                .push_bind(row.super_admin)
                .push_bind(row.strict_from_disabled)
                .push_bind(row.redirect_only)
                .push_bind(row.discard)
                .push_bind(row.internal_only)
                .push_bind(row.copy_to_sent)
                .push_bind(row.created_legacy)
                .push_bind(row.updated_legacy)
                .push_bind(row.redirect_to_legacy)
                .push_bind(row.quota_legacy);
        });
        if compare {
            query.push(") SELECT count(*) FROM rmail.identity_users AS stored JOIN expected ON stored.generation_id=expected.generation_id AND stored.address=expected.address");
            query.push(" AND stored.import_id IS NOT DISTINCT FROM expected.import_id AND stored.source_table_ordinal IS NOT DISTINCT FROM expected.source_table_ordinal AND stored.source_row_ordinal IS NOT DISTINCT FROM expected.source_row_ordinal AND stored.revision IS NOT DISTINCT FROM expected.revision AND stored.username IS NOT DISTINCT FROM expected.username AND stored.password IS NOT DISTINCT FROM expected.password AND stored.home IS NOT DISTINCT FROM expected.home AND stored.domain_name IS NOT DISTINCT FROM expected.domain_name AND stored.uid IS NOT DISTINCT FROM expected.uid AND stored.gid IS NOT DISTINCT FROM expected.gid AND stored.name IS NOT DISTINCT FROM expected.name AND stored.reference_id IS NOT DISTINCT FROM expected.reference_id AND stored.disabled IS NOT DISTINCT FROM expected.disabled AND stored.domain_admin IS NOT DISTINCT FROM expected.domain_admin AND stored.super_admin IS NOT DISTINCT FROM expected.super_admin AND stored.strict_from_disabled IS NOT DISTINCT FROM expected.strict_from_disabled AND stored.redirect_only IS NOT DISTINCT FROM expected.redirect_only AND stored.discard IS NOT DISTINCT FROM expected.discard AND stored.internal_only IS NOT DISTINCT FROM expected.internal_only AND stored.copy_to_sent IS NOT DISTINCT FROM expected.copy_to_sent AND stored.created_legacy IS NOT DISTINCT FROM expected.created_legacy AND stored.updated_legacy IS NOT DISTINCT FROM expected.updated_legacy AND stored.redirect_to_legacy IS NOT DISTINCT FROM expected.redirect_to_legacy AND stored.quota_legacy IS NOT DISTINCT FROM expected.quota_legacy");
            let matched = query
                .build()
                .persistent(false)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Database)?
                .try_get::<i64, _>(0)
                .map_err(|_| Error::Database)?;
            if matched != integer(records.len())? {
                return Err(Error::ReplayConflict);
            }
        } else {
            query
                .build()
                .persistent(false)
                .execute(&mut **tx)
                .await
                .map_err(|_| Error::Database)?;
        }
    }
    Ok(())
}

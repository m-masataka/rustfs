// Copyright 2024 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Admin API for a bucket's external mount table:
//! `PUT|GET|DELETE /rustfs/admin/v3/external-mount/{bucket}`.
//!
//! `PUT` replaces the whole table after validating it, checking that no local
//! object lies below any mount point, and probing every source;
//! `?dry-run=true` stops before saving. `GET` returns the table with secrets
//! redacted. `DELETE` clears the table and answers 204. Source credentials
//! never appear in a response or a log line.

use crate::admin::handlers::on_demand_migration::{
    ERR_CODE_NO_SUCH_CONFIGURATION, ProbeSummary, authorize_for_bucket, bucket_from_params, client_build_error, custom_error,
    format_updated_at, is_dry_run, local_endpoints, probe_error, reload_peers, source_client_spec,
};
use crate::admin::handlers::owned_admin_json_response;
use crate::admin::operation::{AdminRequest, AdminResponse, Operation};
use crate::admin::router::{AdminOperation, S3Router};
use crate::admin::runtime_sources::{AppContext, app_context_from_envelope, current_deployment_id, object_store_from_envelope};
use crate::admin::storage_api::bucket::metadata::BUCKET_EXTERNAL_MOUNTS_CONFIG;
use crate::admin::storage_api::bucket::metadata_sys;
use crate::admin::storage_api::contract::list::ListOperations as _;
use crate::admin::storage_api::s3::{S3ErrorCode, S3Result, error as admin_s3_error};
use crate::admin::utils::read_compatible_admin_body;
use crate::error::ApiError;
use crate::external_mount::{ExternalMount, ExternalMountsConfig, MountValidationContext};
use crate::on_demand_migration::SourceClient;
use crate::server::ADMIN_PREFIX;
use hyper::{Method, StatusCode};
use matchit::Params;
use rustfs_config::MAX_ADMIN_REQUEST_BODY_SIZE;
use rustfs_policy::policy::action::AdminAction;
use rustfs_s3_types::Body;
use serde::Serialize;
use std::sync::Arc;
use tracing::{info, warn};

const LOG_COMPONENT_ADMIN: &str = "admin";
const LOG_SUBSYSTEM_EXTERNAL_MOUNT: &str = "bucket_external_mount";
const EVENT_ADMIN_EXTERNAL_MOUNT_CONFIG: &str = "admin_bucket_external_mount_config";

const ROUTE_PATH: &str = "/v3/external-mount/{bucket}";

pub struct SetBucketExternalMountHandler {}
pub struct GetBucketExternalMountHandler {}
pub struct DeleteBucketExternalMountHandler {}

pub fn register_external_mount_route(r: &mut S3Router<AdminOperation>) -> std::io::Result<()> {
    let path = format!("{ADMIN_PREFIX}{ROUTE_PATH}");
    r.insert(Method::PUT, &path, AdminOperation(&SetBucketExternalMountHandler {}))?;
    r.insert(Method::GET, &path, AdminOperation(&GetBucketExternalMountHandler {}))?;
    r.insert(Method::DELETE, &path, AdminOperation(&DeleteBucketExternalMountHandler {}))?;
    Ok(())
}

/// What one mount's source answered during `PUT` validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct MountProbe {
    mount_point: String,
    probe: ProbeSummary,
}

#[derive(Debug, Serialize)]
struct SetBucketExternalMountResponse {
    bucket: String,
    dry_run: bool,
    config: ExternalMountsConfig,
    updated_at: Option<String>,
    probes: Vec<MountProbe>,
}

#[derive(Debug, Serialize)]
struct GetBucketExternalMountResponse {
    bucket: String,
    config: ExternalMountsConfig,
    updated_at: String,
}

fn parse_config(body: &[u8]) -> S3Result<ExternalMountsConfig> {
    if body.is_empty() {
        return Err(admin_s3_error(
            S3ErrorCode::InvalidRequest,
            "request body is required: an external mount table JSON",
        ));
    }
    ExternalMountsConfig::from_json(body).map_err(|err| admin_s3_error(S3ErrorCode::InvalidArgument, format!("{err}")))
}

fn validate_config(bucket: &str, config: &ExternalMountsConfig) -> S3Result<()> {
    let deployment_id = current_deployment_id().unwrap_or_default();
    let local_endpoints = local_endpoints();
    config
        .validate(MountValidationContext {
            local_bucket: bucket,
            local_deployment_id: &deployment_id,
            local_endpoints: &local_endpoints,
        })
        .map_err(|err| admin_s3_error(S3ErrorCode::InvalidArgument, format!("{err}")))
}

/// Refuses a bucket whose other configuration contradicts a mount: an
/// on-demand migration would store objects a mount hides, and a table
/// bucket's warehouse layout is owned by its catalog.
async fn check_bucket_compatibility(bucket: &str) -> S3Result<()> {
    let metadata = metadata_sys::get(bucket)
        .await
        .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to read bucket metadata: {err}")))?;
    if metadata.on_demand_migration_config().is_some() {
        return Err(admin_s3_error(
            S3ErrorCode::InvalidRequest,
            format!("bucket {bucket} has an on-demand migration source; external mounts cannot be configured alongside it"),
        ));
    }
    if metadata.table_bucket_enabled() {
        return Err(admin_s3_error(
            S3ErrorCode::InvalidRequest,
            format!("bucket {bucket} is a table bucket; external mounts are not supported there"),
        ));
    }
    Ok(())
}

/// A mount answers every key below its mount point from the source, so a
/// local object, version or delete marker there would be unreachable and,
/// because the mount refuses writes, impossible to delete. Writes are refused
/// only once the table is applied, so a write racing this check can still
/// land; it stays hidden until the mount is removed.
async fn require_empty_mount_points(req: &AdminRequest, bucket: &str, config: &ExternalMountsConfig) -> S3Result<()> {
    let Some(store) = object_store_from_envelope(req.envelope()) else {
        return Err(admin_s3_error(S3ErrorCode::InternalError, "object store is not initialized"));
    };
    for mount in &config.mounts {
        let page = Arc::clone(&store)
            .list_object_versions(bucket, &mount.mount_point, None, None, None, 1)
            .await
            .map_err(ApiError::from)?;
        if !page.objects.is_empty() || !page.prefixes.is_empty() {
            return Err(admin_s3_error(
                S3ErrorCode::InvalidRequest,
                format!(
                    "mount point {:?} of bucket {bucket} holds local objects; remove them before mounting",
                    mount.mount_point
                ),
            ));
        }
    }
    Ok(())
}

async fn probe_mount(bucket: &str, mount: &ExternalMount) -> S3Result<MountProbe> {
    let client = SourceClient::new(&source_client_spec(&mount.source_config()))
        .await
        .map_err(client_build_error)?;
    match client.probe().await {
        Ok(probe) => Ok(MountProbe {
            mount_point: mount.mount_point.clone(),
            probe: ProbeSummary::from(probe),
        }),
        Err(err) => {
            warn!(
                event = EVENT_ADMIN_EXTERNAL_MOUNT_CONFIG,
                component = LOG_COMPONENT_ADMIN,
                subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
                result = "probe_failed",
                bucket = %bucket,
                mount_point = %mount.mount_point,
                probe_error_class = err.class_label(),
                "external mount source probe failed"
            );
            Err(probe_error(&err))
        }
    }
}

/// Ask every peer to reload the bucket metadata so the table takes effect
/// cluster-wide before the periodic refresh. A peer that does not answer is
/// a warning: the refresh loop converges it.
fn notify_peers_reload(context: Option<Arc<AppContext>>, bucket: String, operation: &'static str) {
    tokio::spawn(async move {
        if let Err(error) = reload_peers(context.as_deref(), &bucket).await {
            warn!(
                event = EVENT_ADMIN_EXTERNAL_MOUNT_CONFIG,
                component = LOG_COMPONENT_ADMIN,
                subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
                result = "peer_reload_failed",
                bucket = %bucket,
                operation,
                error = %error,
                "failed to notify peers after an external mount change"
            );
        }
    });
}

#[async_trait::async_trait]
impl Operation for SetBucketExternalMountHandler {
    #[tracing::instrument(skip_all)]
    async fn call(&self, mut req: AdminRequest, params: Params<'_, '_>) -> S3Result<AdminResponse> {
        let bucket = bucket_from_params(&params)?;
        let cred = authorize_for_bucket(&req, AdminAction::SetBucketExternalMountAction, &bucket).await?;
        let dry_run = is_dry_run(&req);
        let path = req.uri().path().to_string();
        let context = app_context_from_envelope(req.envelope());

        // Taken before the (possibly slow) probes: a bucket recreated
        // meanwhile must not receive this table.
        let expected_incarnation_id = metadata_sys::capture_bucket_metadata_incarnation(&bucket)
            .await
            .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to capture bucket incarnation: {err}")))?;

        let body = read_compatible_admin_body(req.take_body(), MAX_ADMIN_REQUEST_BODY_SIZE, &path, &cred.secret_key).await?;
        let config = parse_config(&body)?;
        validate_config(&bucket, &config)?;
        check_bucket_compatibility(&bucket).await?;
        require_empty_mount_points(&req, &bucket, &config).await?;
        let probes = futures::future::try_join_all(config.mounts.iter().map(|mount| probe_mount(&bucket, mount))).await?;

        let updated_at = if dry_run {
            None
        } else {
            let json = config
                .to_json()
                .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to encode mount table: {err}")))?;
            let updated_at =
                metadata_sys::update_if_incarnation(&bucket, BUCKET_EXTERNAL_MOUNTS_CONFIG, json, expected_incarnation_id)
                    .await
                    .map_err(|err| {
                        admin_s3_error(S3ErrorCode::InternalError, format!("failed to save external mount table: {err}"))
                    })?;
            info!(
                event = EVENT_ADMIN_EXTERNAL_MOUNT_CONFIG,
                component = LOG_COMPONENT_ADMIN,
                subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
                result = "set",
                bucket = %bucket,
                mount_count = config.mounts.len(),
                "external mount table set"
            );
            notify_peers_reload(context, bucket.clone(), "set");
            Some(format_updated_at(updated_at)?)
        };

        let response = SetBucketExternalMountResponse {
            bucket,
            dry_run,
            config: config.redacted(),
            updated_at,
            probes,
        };
        owned_admin_json_response(&path, &cred.secret_key, StatusCode::OK, &response)
    }
}

#[async_trait::async_trait]
impl Operation for GetBucketExternalMountHandler {
    #[tracing::instrument(skip_all)]
    async fn call(&self, req: AdminRequest, params: Params<'_, '_>) -> S3Result<AdminResponse> {
        let bucket = bucket_from_params(&params)?;
        let cred = authorize_for_bucket(&req, AdminAction::GetBucketExternalMountAction, &bucket).await?;
        let metadata = metadata_sys::get(&bucket)
            .await
            .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to read bucket metadata: {err}")))?;
        let Some((bytes, updated_at)) = metadata.external_mounts_config() else {
            return Err(custom_error(
                ERR_CODE_NO_SUCH_CONFIGURATION,
                StatusCode::NOT_FOUND,
                format!("external mounts are not configured for bucket {bucket}"),
            ));
        };
        let config = ExternalMountsConfig::from_json(bytes).map_err(|err| {
            admin_s3_error(S3ErrorCode::InternalError, format!("stored external mount table is unreadable: {err}"))
        })?;
        let response = GetBucketExternalMountResponse {
            bucket,
            config: config.redacted(),
            updated_at: format_updated_at(updated_at)?,
        };
        owned_admin_json_response(req.uri().path(), &cred.secret_key, StatusCode::OK, &response)
    }
}

#[async_trait::async_trait]
impl Operation for DeleteBucketExternalMountHandler {
    #[tracing::instrument(skip_all)]
    async fn call(&self, req: AdminRequest, params: Params<'_, '_>) -> S3Result<AdminResponse> {
        let bucket = bucket_from_params(&params)?;
        authorize_for_bucket(&req, AdminAction::SetBucketExternalMountAction, &bucket).await?;
        let expected_incarnation_id = metadata_sys::capture_bucket_metadata_incarnation(&bucket)
            .await
            .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to capture bucket incarnation: {err}")))?;
        // Idempotent: clearing an absent table still answers 204.
        metadata_sys::delete_if_incarnation(&bucket, BUCKET_EXTERNAL_MOUNTS_CONFIG, expected_incarnation_id)
            .await
            .map_err(|err| admin_s3_error(S3ErrorCode::InternalError, format!("failed to clear external mount table: {err}")))?;
        info!(
            event = EVENT_ADMIN_EXTERNAL_MOUNT_CONFIG,
            component = LOG_COMPONENT_ADMIN,
            subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
            result = "cleared",
            bucket = %bucket,
            "external mount table cleared"
        );
        notify_peers_reload(app_context_from_envelope(req.envelope()), bucket, "clear");
        Ok(AdminResponse::new(StatusCode::NO_CONTENT, Body::empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_config_rejects_empty_and_malformed_bodies() {
        assert_eq!(parse_config(b"").unwrap_err().code(), &S3ErrorCode::InvalidRequest);
        assert_eq!(parse_config(b"{").unwrap_err().code(), &S3ErrorCode::InvalidArgument);
        let err = parse_config(br#"{"mounts":[],"bogus":1}"#).unwrap_err();
        assert_eq!(err.code(), &S3ErrorCode::InvalidArgument);
        assert!(
            err.message().unwrap_or_default().contains("bogus"),
            "message must name the offending field"
        );
    }

    #[test]
    fn validation_errors_are_invalid_argument_and_never_echo_secrets() {
        let config = parse_config(
            br#"{"mounts":[{"mount_point":"ext","source":{"provider":"minio","endpoint":"https://legacy.example.com","region":"us-east-1","bucket":"archive","credentials":{"access_key":"AK","secret_key":"topSecret"}}}]}"#,
        )
        .expect("parses");
        let err = validate_config("data", &config).expect_err("mount point without a trailing slash");
        assert_eq!(err.code(), &S3ErrorCode::InvalidArgument);
        assert!(!err.message().unwrap_or_default().contains("topSecret"));
    }
}

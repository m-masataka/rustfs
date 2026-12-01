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

//! Per-node runtime of the external mount tables.
//!
//! The bucket-config publish hook installs a bucket's table synchronously, so
//! the write refusal and the read routing follow a published table at once.
//! Each mount builds its source client (an on-demand migration
//! [`BucketOdmState`] without write-back) lazily, on the first request that
//! needs it; a republished table with unchanged bytes keeps the built clients
//! and their breaker state.

use super::config::{ExternalMount, ExternalMountsConfig};
use super::storage_api::BUCKET_EXTERNAL_MOUNTS_CONFIG;
use crate::on_demand_migration::BucketOdmState;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use tracing::{info, warn};

const EVENT_EXTERNAL_MOUNT_TABLE_APPLIED: &str = "external_mount_table_applied";
const LOG_COMPONENT_ECSTORE: &str = "ecstore";
const LOG_SUBSYSTEM_EXTERNAL_MOUNT: &str = "external_mount";

static GLOBAL_EXTERNAL_MOUNT_SYS: LazyLock<ExternalMountSys> = LazyLock::new(ExternalMountSys::new);

/// Every bucket's applied mount table on this node.
#[derive(Default)]
pub struct ExternalMountSys {
    buckets: RwLock<HashMap<String, Arc<BucketMounts>>>,
}

/// One bucket's applied mount table.
pub struct BucketMounts {
    bucket: String,
    incarnation_id: uuid::Uuid,
    stored: Vec<u8>,
    mounts: Vec<Arc<MountState>>,
}

/// One applied mount and its lazily built source state.
pub struct MountState {
    bucket: String,
    incarnation_id: uuid::Uuid,
    mount: ExternalMount,
    source: OnceCell<Arc<BucketOdmState>>,
}

impl ExternalMountSys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get() -> &'static Self {
        &GLOBAL_EXTERNAL_MOUNT_SYS
    }

    /// Bucket-metadata publish hook entry: applies the mount table and ignores
    /// every other config file.
    pub fn on_config_published(&self, bucket: &str, config_file: &str, stored: Option<(&[u8], OffsetDateTime, uuid::Uuid)>) {
        if config_file == BUCKET_EXTERNAL_MOUNTS_CONFIG {
            self.publish(bucket, stored.map(|(bytes, _, incarnation)| (bytes, incarnation)));
        }
    }

    /// Installs, replaces or removes a bucket's table. Corrupt bytes withdraw
    /// the table: a node that cannot read the table must not serve a mount
    /// it no longer knows the shape of. Validation happened before the bytes
    /// were persisted; this side only decodes.
    pub fn publish(&self, bucket: &str, stored: Option<(&[u8], uuid::Uuid)>) {
        let Some((bytes, incarnation_id)) = stored.filter(|(_, incarnation_id)| !incarnation_id.is_nil()) else {
            if self.buckets.write().remove(bucket).is_some() {
                log_applied(bucket, "removed", 0);
            }
            return;
        };
        if self
            .buckets
            .read()
            .get(bucket)
            .is_some_and(|table| table.incarnation_id == incarnation_id && table.stored == bytes)
        {
            return;
        }
        let config = match ExternalMountsConfig::from_json(bytes) {
            Ok(config) => config,
            Err(err) => {
                warn!(
                    event = EVENT_EXTERNAL_MOUNT_TABLE_APPLIED,
                    component = LOG_COMPONENT_ECSTORE,
                    subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
                    result = "invalid",
                    bucket = %bucket,
                    error = %err,
                    "Failed to parse external mount table"
                );
                self.buckets.write().remove(bucket);
                return;
            }
        };
        let table = Arc::new(BucketMounts::new(bucket, incarnation_id, bytes.to_vec(), config));
        let mount_count = table.mounts.len();
        self.buckets.write().insert(bucket.to_string(), table);
        log_applied(bucket, "installed", mount_count);
    }

    /// The bucket's applied table, if any.
    pub fn table(&self, bucket: &str) -> Option<Arc<BucketMounts>> {
        self.buckets.read().get(bucket).cloned()
    }

    /// The mount answering `key` in `bucket`, if any.
    pub fn mount_for_key(&self, bucket: &str, key: &str) -> Option<Arc<MountState>> {
        let table = self.table(bucket)?;
        table.mount_for_key(key).cloned()
    }
}

fn log_applied(bucket: &str, result: &'static str, mount_count: usize) {
    info!(
        event = EVENT_EXTERNAL_MOUNT_TABLE_APPLIED,
        component = LOG_COMPONENT_ECSTORE,
        subsystem = LOG_SUBSYSTEM_EXTERNAL_MOUNT,
        result,
        bucket = %bucket,
        mount_count,
        "External mount table applied"
    );
}

impl BucketMounts {
    fn new(bucket: &str, incarnation_id: uuid::Uuid, stored: Vec<u8>, config: ExternalMountsConfig) -> Self {
        let mounts = config
            .mounts
            .into_iter()
            .map(|mount| {
                Arc::new(MountState {
                    bucket: bucket.to_string(),
                    incarnation_id,
                    mount,
                    source: OnceCell::new(),
                })
            })
            .collect();
        Self {
            bucket: bucket.to_string(),
            incarnation_id,
            stored,
            mounts,
        }
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// The bucket incarnation the table was published for. A request against
    /// a recreated bucket of the same name must not reach this table's sources.
    pub fn incarnation_id(&self) -> uuid::Uuid {
        self.incarnation_id
    }

    pub fn mounts(&self) -> &[Arc<MountState>] {
        &self.mounts
    }

    /// The mount answering `key`, if any. Mount points never nest.
    pub fn mount_for_key(&self, key: &str) -> Option<&Arc<MountState>> {
        self.mounts.iter().find(|mount| key.starts_with(mount.mount_point()))
    }
}

/// Names the mount only: the source block carries credentials.
impl std::fmt::Debug for MountState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountState")
            .field("bucket", &self.bucket)
            .field("mount_point", &self.mount.mount_point)
            .field("provider", &self.mount.source.provider)
            .finish_non_exhaustive()
    }
}

impl MountState {
    pub fn mount_point(&self) -> &str {
        &self.mount.mount_point
    }

    pub fn incarnation_id(&self) -> uuid::Uuid {
        self.incarnation_id
    }

    /// The key below the mount point, as the source client addresses it.
    pub fn relative_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        self.mount.relative_key(key)
    }

    /// The bucket key of a key the source client returned.
    pub fn bucket_key(&self, relative_key: &str) -> String {
        format!("{}{relative_key}", self.mount.mount_point)
    }

    /// The mount's source state, built on first use. A client that cannot be
    /// built is kept as the state's error, like an on-demand migration source,
    /// so every request reports it instead of retrying the build.
    pub async fn source(&self) -> Arc<BucketOdmState> {
        let build = || async {
            let config = self.mount.source_config();
            BucketOdmState::build_read_only(&self.bucket, &config, self.incarnation_id).await
        };
        Arc::clone(self.source.get_or_init(build).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_json(mount_points: &[&str]) -> Vec<u8> {
        let mounts = mount_points
            .iter()
            .map(|mount_point| {
                format!(
                    r#"{{"mount_point":{mount_point:?},"source":{{"provider":"minio","endpoint":"https://legacy.example.invalid:9000","region":"us-east-1","bucket":"archive","credentials":{{"access_key":"AK","secret_key":"SK"}}}}}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"mounts":[{mounts}]}}"#).into_bytes()
    }

    #[test]
    fn publish_installs_replaces_and_removes_the_table() {
        let sys = ExternalMountSys::new();
        let incarnation = uuid::Uuid::new_v4();
        sys.publish("data", Some((&table_json(&["a/", "b/"]), incarnation)));
        let table = sys.table("data").expect("installed");
        assert_eq!(table.incarnation_id(), incarnation);
        assert_eq!(sys.mount_for_key("data", "a/x").map(|m| m.mount_point().to_string()), Some("a/".into()));
        assert!(sys.mount_for_key("data", "c/x").is_none());
        assert!(sys.mount_for_key("other", "a/x").is_none());

        // Unchanged bytes keep the applied mounts (and their built clients).
        sys.publish("data", Some((&table_json(&["a/", "b/"]), incarnation)));
        assert!(Arc::ptr_eq(&table, &sys.table("data").expect("still installed")));

        sys.publish("data", Some((&table_json(&["c/"]), incarnation)));
        assert!(sys.mount_for_key("data", "a/x").is_none(), "a replaced table drops old mounts");
        assert!(sys.mount_for_key("data", "c/x").is_some());

        sys.publish("data", None);
        assert!(sys.table("data").is_none());
    }

    #[test]
    fn corrupt_bytes_and_nil_incarnations_withdraw_the_table() {
        let sys = ExternalMountSys::new();
        sys.publish("data", Some((&table_json(&["a/"]), uuid::Uuid::new_v4())));
        sys.publish("data", Some((b"not-json", uuid::Uuid::new_v4())));
        assert!(sys.table("data").is_none(), "an unreadable table is not served");

        sys.publish("data", Some((&table_json(&["a/"]), uuid::Uuid::nil())));
        assert!(sys.table("data").is_none(), "a table without a bucket identity is not served");
    }

    #[test]
    fn only_the_mount_table_file_is_applied() {
        let sys = ExternalMountSys::new();
        let bytes = table_json(&["a/"]);
        let stored = Some((bytes.as_slice(), OffsetDateTime::UNIX_EPOCH, uuid::Uuid::new_v4()));
        sys.on_config_published("data", "on-demand-migration.json", stored);
        assert!(sys.table("data").is_none());
        sys.on_config_published("data", BUCKET_EXTERNAL_MOUNTS_CONFIG, stored);
        assert!(sys.table("data").is_some());
    }

    #[tokio::test]
    async fn mounts_map_keys_and_build_a_read_only_source_once() {
        let sys = ExternalMountSys::new();
        sys.publish("data", Some((&table_json(&["ext/"]), uuid::Uuid::new_v4())));
        let mount = sys.mount_for_key("data", "ext/2024/a.csv").expect("mounted");
        assert_eq!(mount.relative_key("ext/2024/a.csv"), Some("2024/a.csv"));
        assert_eq!(mount.bucket_key("2024/a.csv"), "ext/2024/a.csv");
        let source = mount.source().await;
        assert!(source.write_back().is_none(), "a mount never stores locally");
        assert!(source.client().is_ok(), "the source client is built");
        assert!(Arc::ptr_eq(&source, &mount.source().await), "the state is built once");
    }
}

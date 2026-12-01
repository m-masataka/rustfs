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

//! The bucket's external mount table: wire model (JSON stored under
//! `external-mounts.json` in the bucket metadata), pure validation and
//! credential redaction.
//!
//! The persisted blob is not encrypted; it shares the trust boundary of
//! `on-demand-migration.json` and `bucket-targets.json`.

use crate::on_demand_migration::{
    FilterConfig, OnDemandMigrationConfig, OnDemandMigrationConfigError, PolicyConfig, SourceConfig, SourceCredentials,
    SourceTimeout, ValidationContext,
};
use serde::{Deserialize, Serialize};

/// The only wire version this build reads and writes.
pub const EXTERNAL_MOUNTS_CONFIG_VERSION: u32 = 1;
/// Mounts one bucket may carry. Every recursive listing above several mount
/// points costs one source listing per mount, so the table stays small.
pub const MAX_EXTERNAL_MOUNTS_PER_BUCKET: usize = 64;
/// S3 caps a key at 1024 bytes; a mount point is a key prefix.
const MAX_MOUNT_POINT_BYTES: usize = 1024;
const MAX_NEGATIVE_CACHE_TTL_SECS: u64 = 3600;

/// A bucket's external mount table.
///
/// Unknown fields are rejected so a table written by a newer build never
/// silently loses semantics on an older one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalMountsConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    pub mounts: Vec<ExternalMount>,
}

/// One read-only mount: every key under `mount_point` is answered by the
/// source bucket, with `mount_point` replaced by `source_prefix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalMount {
    /// `""` mounts the whole bucket; otherwise a directory-style key prefix
    /// ending in `/`, such as `datasets/archive/`.
    pub mount_point: String,
    pub source: SourceConfig,
    /// Prepended to the key below the mount point to form the source key.
    #[serde(default)]
    pub source_prefix: Option<String>,
    /// How long a source 404 is remembered. `0` (the default) consults the
    /// source on every request, so an object created directly on the source
    /// is visible at once.
    #[serde(default)]
    pub negative_cache_ttl_secs: u64,
    #[serde(default)]
    pub source_timeout: SourceTimeout,
}

fn default_version() -> u32 {
    EXTERNAL_MOUNTS_CONFIG_VERSION
}

/// Local facts the validator needs to reject a mount of this bucket into itself.
#[derive(Debug, Clone, Copy)]
pub struct MountValidationContext<'a> {
    pub local_bucket: &'a str,
    pub local_deployment_id: &'a str,
    pub local_endpoints: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExternalMountsConfigError {
    #[error("external mount config version {0} is not supported; expected {EXTERNAL_MOUNTS_CONFIG_VERSION}")]
    UnsupportedVersion(u32),
    #[error("external mount config is not valid JSON: {0}")]
    Malformed(String),
    #[error("external mount table must hold at least one mount; delete the table to remove every mount")]
    NoMounts,
    #[error("external mount table holds {0} mounts; at most {MAX_EXTERNAL_MOUNTS_PER_BUCKET} are allowed")]
    TooManyMounts(usize),
    #[error("mount point {mount_point:?} is invalid: {reason}")]
    InvalidMountPoint { mount_point: String, reason: &'static str },
    #[error("mount point \"\" mounts the whole bucket and cannot be combined with other mounts")]
    WholeBucketNotAlone,
    #[error("mount points {outer:?} and {inner:?} overlap; mounts cannot be nested or repeated")]
    Overlapping { outer: String, inner: String },
    #[error("mount {mount_point:?}: source_prefix must be null or a non-empty string")]
    EmptySourcePrefix { mount_point: String },
    #[error("mount {mount_point:?}: negative_cache_ttl_secs = {value} is outside 0..={MAX_NEGATIVE_CACHE_TTL_SECS}")]
    NegativeCacheTtlOutOfRange { mount_point: String, value: u64 },
    #[error("mount {mount_point:?}: anonymous S3 sources are not supported; set source.credentials")]
    AnonymousSource { mount_point: String },
    #[error("mount {mount_point:?}: {source}")]
    Source {
        mount_point: String,
        #[source]
        source: OnDemandMigrationConfigError,
    },
}

impl ExternalMountsConfig {
    /// Parse the persisted JSON blob. Unknown fields are an error, not a silent drop.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ExternalMountsConfigError> {
        serde_json::from_slice(bytes).map_err(|err| ExternalMountsConfigError::Malformed(err.to_string()))
    }

    pub fn to_json(&self) -> Result<Vec<u8>, ExternalMountsConfigError> {
        serde_json::to_vec(self).map_err(|err| ExternalMountsConfigError::Malformed(err.to_string()))
    }

    /// A copy safe to return to admin clients or log.
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        for mount in &mut copy.mounts {
            mount.source.credentials = mount.source.credentials.as_ref().map(SourceCredentials::redacted);
            mount.source.azure = mount.source.azure.as_ref().map(|azure| azure.redacted());
            mount.source.gcs = mount.source.gcs.as_ref().map(|gcs| gcs.redacted());
        }
        copy
    }

    /// Validates the table shape, every mount point, and every source.
    /// Reachability and SSRF checks belong to the source client builder.
    ///
    /// # Errors
    ///
    /// The first rule the table breaks, naming the offending mount point.
    pub fn validate(&self, ctx: MountValidationContext<'_>) -> Result<(), ExternalMountsConfigError> {
        if self.version != EXTERNAL_MOUNTS_CONFIG_VERSION {
            return Err(ExternalMountsConfigError::UnsupportedVersion(self.version));
        }
        if self.mounts.is_empty() {
            return Err(ExternalMountsConfigError::NoMounts);
        }
        if self.mounts.len() > MAX_EXTERNAL_MOUNTS_PER_BUCKET {
            return Err(ExternalMountsConfigError::TooManyMounts(self.mounts.len()));
        }
        for mount in &self.mounts {
            validate_mount_point(&mount.mount_point)?;
        }
        if self.mounts.len() > 1 && self.mounts.iter().any(|mount| mount.mount_point.is_empty()) {
            return Err(ExternalMountsConfigError::WholeBucketNotAlone);
        }
        for (index, outer) in self.mounts.iter().enumerate() {
            for inner in self.mounts.iter().skip(index + 1) {
                let (shorter, longer) = if outer.mount_point.len() <= inner.mount_point.len() {
                    (outer, inner)
                } else {
                    (inner, outer)
                };
                if longer.mount_point.starts_with(&shorter.mount_point) {
                    return Err(ExternalMountsConfigError::Overlapping {
                        outer: shorter.mount_point.clone(),
                        inner: longer.mount_point.clone(),
                    });
                }
            }
        }
        for mount in &self.mounts {
            mount.validate(ctx)?;
        }
        Ok(())
    }

    /// The mount answering `key`, if any. Mount points never nest, so at
    /// most one matches.
    pub fn mount_for_key(&self, key: &str) -> Option<&ExternalMount> {
        self.mounts.iter().find(|mount| key.starts_with(&mount.mount_point))
    }
}

impl ExternalMount {
    fn validate(&self, ctx: MountValidationContext<'_>) -> Result<(), ExternalMountsConfigError> {
        let mount_point = || self.mount_point.clone();
        if self.source_prefix.as_deref().is_some_and(str::is_empty) {
            return Err(ExternalMountsConfigError::EmptySourcePrefix {
                mount_point: mount_point(),
            });
        }
        if self.negative_cache_ttl_secs > MAX_NEGATIVE_CACHE_TTL_SECS {
            return Err(ExternalMountsConfigError::NegativeCacheTtlOutOfRange {
                mount_point: mount_point(),
                value: self.negative_cache_ttl_secs,
            });
        }
        if self.source.credentials.is_none() && !self.source.provider.is_native() {
            return Err(ExternalMountsConfigError::AnonymousSource {
                mount_point: mount_point(),
            });
        }
        // The source block, the timeouts and the self-reference rule are the
        // on-demand migration ones. A mount never writes, so a replication
        // target of this bucket is a legitimate read-only source.
        self.source_config()
            .validate(ValidationContext {
                local_bucket: ctx.local_bucket,
                local_deployment_id: ctx.local_deployment_id,
                local_endpoints: ctx.local_endpoints,
                replication_target_endpoints: &[],
            })
            .map_err(|source| ExternalMountsConfigError::Source {
                mount_point: mount_point(),
                source,
            })
    }

    /// The source connection expressed as an on-demand migration config, so
    /// the mount reuses that module's client, breaker and negative cache. The
    /// client sees keys relative to the mount point.
    pub fn source_config(&self) -> OnDemandMigrationConfig {
        OnDemandMigrationConfig {
            version: crate::on_demand_migration::ON_DEMAND_MIGRATION_CONFIG_VERSION,
            enabled: true,
            source: self.source.clone(),
            filter: FilterConfig {
                prefix: None,
                source_prefix: self.source_prefix.clone(),
            },
            policy: PolicyConfig {
                negative_cache_ttl_secs: self.negative_cache_ttl_secs,
                source_timeout: self.source_timeout.clone(),
                ..PolicyConfig::default()
            },
        }
    }

    /// The key below the mount point, as the source client addresses it.
    pub fn relative_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        key.strip_prefix(self.mount_point.as_str())
    }
}

fn validate_mount_point(mount_point: &str) -> Result<(), ExternalMountsConfigError> {
    let invalid = |reason| ExternalMountsConfigError::InvalidMountPoint {
        mount_point: mount_point.to_string(),
        reason,
    };
    if mount_point.is_empty() {
        return Ok(());
    }
    if mount_point.len() > MAX_MOUNT_POINT_BYTES {
        return Err(invalid("longer than 1024 bytes"));
    }
    if !mount_point.ends_with('/') {
        return Err(invalid("must end with \"/\""));
    }
    if mount_point.starts_with('/') {
        return Err(invalid("must not start with \"/\""));
    }
    if mount_point.chars().any(char::is_control) {
        return Err(invalid("must not contain control characters"));
    }
    let segments = &mount_point[..mount_point.len() - 1];
    if segments
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(invalid("segments must be non-empty and neither \".\" nor \"..\""));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r#"{"provider":"minio","endpoint":"https://legacy.example.com:9000","region":"us-east-1","bucket":"archive","credentials":{"access_key":"AK","secret_key":"SK"}}"#;

    fn ctx() -> MountValidationContext<'static> {
        MountValidationContext {
            local_bucket: "data",
            local_deployment_id: "",
            local_endpoints: &[],
        }
    }

    fn table(mount_points: &[&str]) -> ExternalMountsConfig {
        let mounts = mount_points
            .iter()
            .map(|mount_point| format!(r#"{{"mount_point":{mount_point:?},"source":{SOURCE}}}"#))
            .collect::<Vec<_>>()
            .join(",");
        ExternalMountsConfig::from_json(format!(r#"{{"mounts":[{mounts}]}}"#).as_bytes()).expect("table parses")
    }

    #[test]
    fn minimal_table_takes_defaults_and_round_trips() {
        let cfg = table(&["ext/"]);
        assert_eq!(cfg.version, EXTERNAL_MOUNTS_CONFIG_VERSION);
        let mount = &cfg.mounts[0];
        assert_eq!(mount.source_prefix, None);
        assert_eq!(
            mount.negative_cache_ttl_secs, 0,
            "a mount consults the source on every request by default"
        );
        assert_eq!(mount.source_timeout, SourceTimeout::default());
        cfg.validate(ctx()).expect("minimal table validates");
        let back = ExternalMountsConfig::from_json(&cfg.to_json().expect("encode")).expect("decode");
        assert_eq!(back, cfg);
    }

    #[test]
    fn unknown_fields_and_versions_are_rejected() {
        assert!(matches!(
            ExternalMountsConfig::from_json(br#"{"mounts":[],"bogus":1}"#),
            Err(ExternalMountsConfigError::Malformed(_))
        ));
        let mut cfg = table(&["ext/"]);
        cfg.version = 2;
        assert_eq!(cfg.validate(ctx()), Err(ExternalMountsConfigError::UnsupportedVersion(2)));
    }

    #[test]
    fn mount_points_must_be_directory_prefixes() {
        for (mount_point, accepted) in [
            ("", true),
            ("ext/", true),
            ("datasets/2024/", true),
            ("ext", false),
            ("/ext/", false),
            ("a//b/", false),
            ("a/./", false),
            ("a/../", false),
            ("a\nb/", false),
        ] {
            let result = table(&[mount_point]).validate(ctx());
            assert_eq!(result.is_ok(), accepted, "{mount_point:?}: {result:?}");
        }
        let long = format!("{}/", "a".repeat(MAX_MOUNT_POINT_BYTES));
        assert!(matches!(
            table(&[long.as_str()]).validate(ctx()),
            Err(ExternalMountsConfigError::InvalidMountPoint { .. })
        ));
    }

    #[test]
    fn mounts_never_nest_repeat_or_share_the_whole_bucket() {
        table(&["a/", "b/", "ab/"]).validate(ctx()).expect("siblings validate");
        assert_eq!(
            table(&["a/b/", "a/"]).validate(ctx()),
            Err(ExternalMountsConfigError::Overlapping {
                outer: "a/".into(),
                inner: "a/b/".into()
            })
        );
        assert!(matches!(
            table(&["a/", "a/"]).validate(ctx()),
            Err(ExternalMountsConfigError::Overlapping { .. })
        ));
        assert_eq!(table(&["", "a/"]).validate(ctx()), Err(ExternalMountsConfigError::WholeBucketNotAlone));
        assert_eq!(table(&[]).validate(ctx()), Err(ExternalMountsConfigError::NoMounts));
        let many: Vec<String> = (0..=MAX_EXTERNAL_MOUNTS_PER_BUCKET).map(|i| format!("m{i}/")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            table(&many).validate(ctx()),
            Err(ExternalMountsConfigError::TooManyMounts(MAX_EXTERNAL_MOUNTS_PER_BUCKET + 1))
        );
    }

    #[test]
    fn per_mount_rules_name_the_mount() {
        let mut cfg = table(&["ext/"]);
        cfg.mounts[0].source_prefix = Some(String::new());
        assert!(matches!(cfg.validate(ctx()), Err(ExternalMountsConfigError::EmptySourcePrefix { .. })));

        let mut cfg = table(&["ext/"]);
        cfg.mounts[0].negative_cache_ttl_secs = MAX_NEGATIVE_CACHE_TTL_SECS + 1;
        assert!(matches!(
            cfg.validate(ctx()),
            Err(ExternalMountsConfigError::NegativeCacheTtlOutOfRange { .. })
        ));

        let mut cfg = table(&["ext/"]);
        cfg.mounts[0].source.credentials = None;
        assert_eq!(
            cfg.validate(ctx()),
            Err(ExternalMountsConfigError::AnonymousSource {
                mount_point: "ext/".into()
            })
        );

        let mut cfg = table(&["ext/"]);
        cfg.mounts[0].source.region = String::new();
        assert_eq!(
            cfg.validate(ctx()),
            Err(ExternalMountsConfigError::Source {
                mount_point: "ext/".into(),
                source: OnDemandMigrationConfigError::EmptyRegion,
            })
        );
    }

    #[test]
    fn a_bucket_cannot_mount_itself() {
        let mut cfg = table(&["ext/"]);
        cfg.mounts[0].source.bucket = "data".into();
        let endpoints = ["legacy.example.com:9000".to_string()];
        let err = cfg
            .validate(MountValidationContext {
                local_endpoints: &endpoints,
                ..ctx()
            })
            .expect_err("self mount");
        assert!(matches!(
            err,
            ExternalMountsConfigError::Source {
                source: OnDemandMigrationConfigError::SelfReference,
                ..
            }
        ));
    }

    #[test]
    fn keys_resolve_to_their_mount_relative_to_the_mount_point() {
        let cfg = table(&["a/", "b/c/"]);
        assert_eq!(cfg.mount_for_key("a/x").map(|m| m.mount_point.as_str()), Some("a/"));
        assert_eq!(cfg.mount_for_key("b/c/d/e").and_then(|m| m.relative_key("b/c/d/e")), Some("d/e"));
        assert_eq!(cfg.mount_for_key("b/x"), None, "a parent of a mount point is not mounted");
        assert_eq!(cfg.mount_for_key("ab"), None);
        let whole = table(&[""]);
        assert_eq!(whole.mount_for_key("anything").and_then(|m| m.relative_key("anything")), Some("anything"));
    }

    #[test]
    fn redaction_hides_every_mount_secret() {
        let cfg = table(&["a/", "b/"]).redacted();
        for mount in &cfg.mounts {
            let credentials = mount.source.credentials.as_ref().expect("credentials kept");
            assert_eq!(credentials.access_key, "AK");
            assert_ne!(credentials.secret_key, "SK");
        }
    }
}

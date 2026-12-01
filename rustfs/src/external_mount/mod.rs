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

//! External mounts: read-only views of existing S3-compatible buckets inside
//! a RustFS bucket's namespace, in the manner of a filesystem mount table.
//!
//! A bucket carries a table of mounts (`external-mounts.json` in its
//! metadata). Each mount binds a mount point — a directory-style key prefix,
//! or `""` for the whole bucket — to a source bucket and optional source
//! prefix. Below a mount point the source is the only answer: GET, HEAD and
//! listings go to the source on every request, nothing is stored locally, and
//! object writes are refused. Outside every mount point the bucket is an
//! ordinary RustFS bucket.
//!
//! The source connection (client, circuit breaker, negative cache, anti-loop
//! marker) is the on-demand migration one, built without a write-back.

pub mod config;
mod storage_api;
pub mod sys;

pub use config::{
    EXTERNAL_MOUNTS_CONFIG_VERSION, ExternalMount, ExternalMountsConfig, ExternalMountsConfigError,
    MAX_EXTERNAL_MOUNTS_PER_BUCKET, MountValidationContext,
};
pub use sys::{BucketMounts, ExternalMountSys, MountState};

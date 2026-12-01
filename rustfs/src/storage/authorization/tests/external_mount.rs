// Copyright 2026 RustFS Team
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

//! Below an external mount point every object mutation is refused, for the owner too; outside
//! every mount point, and for reads and bucket-level actions, the ordinary decision applies.

use crate::external_mount::ExternalMountSys;
use crate::storage::authorization::authorize_request;
use crate::storage::authorization::tests::fixture::{request, server_context};
use crate::storage::req_info::ReqInfo;
use crate::storage::storage_api::runtime_sources_consumer::ServerContextSlot;
use http::Method;
use rustfs_credentials::Credentials;
use rustfs_policy::policy::action::{Action, S3Action};
use rustfs_s3_types::S3ErrorCode;
use serial_test::serial;
use std::sync::Arc;

const MOUNT_TABLE: &str = r#"{"mounts":[{"mount_point":"ext/","source":{"provider":"minio","endpoint":"https://source.example.invalid:9000","region":"us-east-1","bucket":"legacy","credentials":{"access_key":"AK","secret_key":"SK"}}}]}"#;

const MUTATIONS: [S3Action; 16] = [
    S3Action::PutObjectAction,
    S3Action::PutObjectAclAction,
    S3Action::PutObjectTaggingAction,
    S3Action::PutObjectVersionTaggingAction,
    S3Action::DeleteObjectTaggingAction,
    S3Action::DeleteObjectVersionTaggingAction,
    S3Action::PutObjectRetentionAction,
    S3Action::PutObjectLegalHoldAction,
    S3Action::DeleteObjectAction,
    S3Action::DeleteObjectVersionAction,
    S3Action::ForceDeleteObjectAction,
    S3Action::RestoreObjectAction,
    S3Action::ReplicateObjectAction,
    S3Action::ReplicateDeleteAction,
    S3Action::ReplicateTagsAction,
    S3Action::PutObjectFanOutAction,
];

/// The authorization error code of an owner request, if any. The fixture's IAM is not ready, so
/// a request the mount gate lets through fails later with a different code.
async fn owner_denial(server_ctx: &Arc<ServerContextSlot>, bucket: &str, key: &str, action: S3Action) -> Option<S3ErrorCode> {
    let mut req = request(Method::PUT)
        .server_context(server_ctx)
        .extension(ReqInfo {
            cred: Some(Credentials {
                access_key: "owner-key".to_owned(),
                ..Default::default()
            }),
            is_owner: true,
            bucket: Some(bucket.to_owned()),
            object: Some(key.to_owned()),
            ..Default::default()
        })
        .build();
    authorize_request(&mut req, Action::S3Action(action))
        .await
        .err()
        .map(|err| err.code().clone())
}

#[tokio::test]
#[serial]
async fn a_mount_refuses_object_mutations_below_its_mount_point() {
    let store = crate::app::gating_test_env::shared_gating_ecstore().await;
    let server_ctx = server_context(Arc::clone(&store));
    let sys = ExternalMountSys::get();
    let bucket = format!("mount-auth-{}", uuid::Uuid::new_v4());
    sys.publish(&bucket, Some((MOUNT_TABLE.as_bytes(), uuid::Uuid::new_v4())));

    for action in MUTATIONS {
        assert_eq!(
            owner_denial(&server_ctx, &bucket, "ext/2024/a.csv", action).await,
            Some(S3ErrorCode::AccessDenied),
            "the mount refuses {action:?} for the owner"
        );
        for outside in ["reports/q1.pdf", "ext", "extra/a"] {
            assert_ne!(
                owner_denial(&server_ctx, &bucket, outside, action).await,
                Some(S3ErrorCode::AccessDenied),
                "{action:?} on {outside} is outside every mount point"
            );
        }
    }
    for action in [
        S3Action::GetObjectAction,
        S3Action::AbortMultipartUploadAction,
        S3Action::GetObjectTaggingAction,
    ] {
        assert_ne!(
            owner_denial(&server_ctx, &bucket, "ext/2024/a.csv", action).await,
            Some(S3ErrorCode::AccessDenied),
            "the mount leaves {action:?} to the ordinary decision"
        );
    }

    sys.publish(&bucket, None);
    assert_ne!(
        owner_denial(&server_ctx, &bucket, "ext/2024/a.csv", S3Action::PutObjectAction).await,
        Some(S3ErrorCode::AccessDenied),
        "removing the table makes the prefix writable again"
    );
}

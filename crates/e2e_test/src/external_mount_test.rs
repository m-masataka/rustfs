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

//! External mounts against the programmable fake S3 source: a mount point
//! answers GET, HEAD and listings from the source on every request, refuses
//! writes, and leaves the rest of the bucket an ordinary local bucket.
//! Source-side expectations are asserted on the fake source's journal.

use crate::common::signed_request;
use crate::fake_s3_target::{BucketMode, FAKE_ACCESS_KEY, FAKE_SECRET_KEY, Operation};
use crate::on_demand_migration::common::{AdminResponse, BoxError, FAKE_SOURCE_REGION, OdmTestEnv, SeedObject};
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::primitives::ByteStream;
use bytes::Bytes;
use serde_json::json;
use std::time::{Duration, Instant};

type TestResult = Result<(), BoxError>;

const MOUNT_ROUTE: &str = "/rustfs/admin/v3/external-mount";
const SOURCE_BUCKET: &str = "mount-source";
const APPLY_TIMEOUT: Duration = Duration::from_secs(30);

fn mount(env: &OdmTestEnv, mount_point: &str) -> serde_json::Value {
    json!({
        "mount_point": mount_point,
        "source": {
            "provider": "s3",
            "endpoint": env.source.endpoint(),
            "region": FAKE_SOURCE_REGION,
            "bucket": SOURCE_BUCKET,
            "path_style": "path",
            "credentials": { "access_key": FAKE_ACCESS_KEY, "secret_key": FAKE_SECRET_KEY }
        }
    })
}

async fn admin(
    env: &OdmTestEnv,
    method: http::Method,
    bucket: &str,
    body: Option<serde_json::Value>,
) -> Result<AdminResponse, BoxError> {
    let url = format!("{}{MOUNT_ROUTE}/{bucket}", env.rustfs.url);
    let body = body.map(|body| serde_json::to_vec(&body)).transpose()?;
    let content_type = body.is_some().then_some("application/json");
    let response = signed_request(method, &url, &env.rustfs.access_key, &env.rustfs.secret_key, body, content_type).await?;
    Ok(AdminResponse {
        status: response.status().as_u16(),
        body: response.text().await?,
    })
}

async fn get_body(env: &OdmTestEnv, bucket: &str, key: &str) -> Result<Bytes, BoxError> {
    let output = env.client.get_object().bucket(bucket).key(key).send().await?;
    Ok(output.body.collect().await?.into_bytes())
}

/// Polls until `key` reads back as `expected`: the admin node applies the
/// table synchronously, but the test does not rely on it.
async fn wait_for_body(env: &OdmTestEnv, bucket: &str, key: &str, expected: &[u8]) -> TestResult {
    let deadline = Instant::now() + APPLY_TIMEOUT;
    loop {
        if get_body(env, bucket, key).await.ok().as_deref() == Some(expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{bucket}/{key} did not read back from the mount in time").into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn list_all_v2(
    env: &OdmTestEnv,
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
    max_keys: i32,
) -> Result<Vec<String>, BoxError> {
    let mut entries = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..100 {
        let output = env
            .client
            .list_objects_v2()
            .bucket(bucket)
            .prefix(prefix)
            .set_delimiter(delimiter.map(str::to_string))
            .max_keys(max_keys)
            .set_continuation_token(token.clone())
            .send()
            .await?;
        let mut page: Vec<String> = output
            .contents()
            .iter()
            .filter_map(|object| object.key().map(str::to_string))
            .chain(
                output
                    .common_prefixes()
                    .iter()
                    .filter_map(|prefix| prefix.prefix().map(str::to_string)),
            )
            .collect();
        page.sort();
        entries.extend(page);
        if !output.is_truncated().unwrap_or(false) {
            return Ok(entries);
        }
        token = output.next_continuation_token().map(str::to_string);
    }
    Err("listing did not terminate".into())
}

fn source_list_calls(env: &OdmTestEnv) -> usize {
    env.source
        .requests()
        .into_iter()
        .filter(|record| record.operation == Operation::ListObjectsV2)
        .count()
}

/// Source bucket with three objects, a local bucket `data` with one local
/// object, and the source mounted at `ext/`.
async fn mounted_env() -> Result<OdmTestEnv, BoxError> {
    let env = OdmTestEnv::start().await?;
    env.source.create_bucket_with_mode(SOURCE_BUCKET, BucketMode::Unversioned);
    env.seed_source(
        SOURCE_BUCKET,
        &[
            SeedObject::new("2024/a.csv", Bytes::from_static(b"alpha-v1")),
            SeedObject::new("2024/b.csv", Bytes::from_static(b"bravo")),
            SeedObject::new("top.txt", Bytes::from_static(b"top")),
        ],
    );
    env.rustfs.create_test_bucket("data").await?;
    env.client
        .put_object()
        .bucket("data")
        .key("reports/q1.pdf")
        .body(ByteStream::from_static(b"local"))
        .send()
        .await?;
    let response = admin(&env, http::Method::PUT, "data", Some(json!({ "mounts": [mount(&env, "ext/")] }))).await?;
    assert_eq!(response.status, 200, "set mount table: {}", response.body);
    assert!(!response.body.contains(FAKE_SECRET_KEY), "the response redacts the source secret");
    wait_for_body(&env, "data", "ext/top.txt", b"top").await?;
    Ok(env)
}

#[tokio::test]
async fn mounted_prefix_reads_from_the_source_and_reflects_source_changes() -> TestResult {
    let env = mounted_env().await?;

    assert_eq!(get_body(&env, "data", "ext/2024/a.csv").await?, Bytes::from_static(b"alpha-v1"));
    let ranged = env
        .client
        .get_object()
        .bucket("data")
        .key("ext/2024/a.csv")
        .range("bytes=1-3")
        .send()
        .await?;
    assert_eq!(ranged.content_range(), Some("bytes 1-3/8"));
    assert_eq!(ranged.body.collect().await?.into_bytes(), Bytes::from_static(b"lph"));

    // A change made directly on the source is visible on the next read.
    env.seed_source(SOURCE_BUCKET, &[SeedObject::new("2024/a.csv", Bytes::from_static(b"alpha-v2-longer"))]);
    assert_eq!(get_body(&env, "data", "ext/2024/a.csv").await?, Bytes::from_static(b"alpha-v2-longer"));
    let gets = env.source.count_requests(Operation::GetObject, "2024/a.csv");
    assert!(gets >= 3, "every read reaches the source, saw {gets}");

    let head = env.client.head_object().bucket("data").key("ext/2024/a.csv").send().await?;
    assert_eq!(head.content_length(), Some(15));
    let etag = head.e_tag().expect("source ETag").to_string();
    let not_modified = env
        .client
        .head_object()
        .bucket("data")
        .key("ext/2024/a.csv")
        .if_none_match(&etag)
        .send()
        .await
        .expect_err("If-None-Match on the current ETag");
    assert_eq!(not_modified.raw_response().map(|r| r.status().as_u16()), Some(304));

    let missing = env
        .client
        .get_object()
        .bucket("data")
        .key("ext/none.txt")
        .send()
        .await
        .expect_err("absent on the source");
    assert_eq!(missing.code(), Some("NoSuchKey"));

    // A mounted object has no versions and no part layout of its own.
    let versioned = env
        .client
        .get_object()
        .bucket("data")
        .key("ext/top.txt")
        .version_id("00000000-0000-0000-0000-000000000001")
        .send()
        .await
        .expect_err("versionId below the mount point");
    assert_eq!(versioned.code(), Some("NoSuchVersion"));
    let part = env
        .client
        .get_object()
        .bucket("data")
        .key("ext/top.txt")
        .part_number(1)
        .send()
        .await
        .expect_err("partNumber below the mount point");
    assert_eq!(part.code(), Some("NotImplemented"));

    // The local part of the bucket is untouched.
    assert_eq!(get_body(&env, "data", "reports/q1.pdf").await?, Bytes::from_static(b"local"));
    assert_eq!(env.source.count_requests(Operation::GetObject, "reports/q1.pdf"), 0);
    Ok(())
}

#[tokio::test]
async fn listings_merge_the_mount_with_the_local_namespace() -> TestResult {
    let env = mounted_env().await?;

    let before = source_list_calls(&env);
    assert_eq!(list_all_v2(&env, "data", "", Some("/"), 1000).await?, ["ext/", "reports/"]);
    assert_eq!(source_list_calls(&env), before, "a rolled-up mount point needs no source listing");

    assert_eq!(list_all_v2(&env, "data", "ext/", Some("/"), 1000).await?, ["ext/2024/", "ext/top.txt"]);
    let everything = ["ext/2024/a.csv", "ext/2024/b.csv", "ext/top.txt", "reports/q1.pdf"];
    assert_eq!(list_all_v2(&env, "data", "", None, 1000).await?, everything);
    assert_eq!(
        list_all_v2(&env, "data", "", None, 1).await?,
        everything,
        "one key per page visits each entry once"
    );

    // ListObjects (v1) pages by marker over the same merged namespace.
    let mut marker: Option<String> = None;
    let mut v1 = Vec::new();
    loop {
        let output = env
            .client
            .list_objects()
            .bucket("data")
            .max_keys(2)
            .set_marker(marker.clone())
            .send()
            .await?;
        v1.extend(output.contents().iter().filter_map(|object| object.key().map(str::to_string)));
        if !output.is_truncated().unwrap_or(false) {
            break;
        }
        marker = v1.last().cloned();
    }
    assert_eq!(v1, everything);
    Ok(())
}

#[tokio::test]
async fn writes_below_a_mount_point_are_refused() -> TestResult {
    let env = mounted_env().await?;

    let put = env
        .client
        .put_object()
        .bucket("data")
        .key("ext/new.txt")
        .body(ByteStream::from_static(b"x"))
        .send()
        .await
        .expect_err("PUT below the mount point");
    assert_eq!(put.code(), Some("AccessDenied"));
    let delete = env
        .client
        .delete_object()
        .bucket("data")
        .key("ext/top.txt")
        .send()
        .await
        .expect_err("DELETE below the mount point");
    assert_eq!(delete.code(), Some("AccessDenied"));
    let copy = env
        .client
        .copy_object()
        .bucket("data")
        .key("ext/copy.txt")
        .copy_source("data/reports/q1.pdf")
        .send()
        .await
        .expect_err("CopyObject into the mount point");
    assert_eq!(copy.code(), Some("AccessDenied"));
    assert_eq!(
        env.source.count_requests(Operation::PutObject, "new.txt"),
        0,
        "writes never reach the source"
    );
    assert_eq!(env.source.count_requests(Operation::DeleteObject, "top.txt"), 0);

    env.client
        .put_object()
        .bucket("data")
        .key("reports/q2.pdf")
        .body(ByteStream::from_static(b"local"))
        .send()
        .await?;

    // Removing the table detaches the source: the prefix is local and empty again.
    let response = admin(&env, http::Method::DELETE, "data", None).await?;
    assert_eq!(response.status, 204, "clear mount table: {}", response.body);
    assert_eq!(
        list_all_v2(&env, "data", "ext/", None, 1000).await?,
        Vec::<String>::new(),
        "nothing was stored locally"
    );
    Ok(())
}

#[tokio::test]
async fn admin_api_validates_the_table_and_redacts_it() -> TestResult {
    let env = mounted_env().await?;

    let got = admin(&env, http::Method::GET, "data", None).await?;
    assert_eq!(got.status, 200, "get mount table: {}", got.body);
    assert!(got.body.contains("\"mount_point\":\"ext/\""));
    assert!(!got.body.contains(FAKE_SECRET_KEY), "GET redacts the source secret");

    let occupied = admin(&env, http::Method::PUT, "data", Some(json!({ "mounts": [mount(&env, "reports/")] }))).await?;
    assert_eq!(occupied.status, 400, "a mount point holding local objects: {}", occupied.body);
    let nested = admin(
        &env,
        http::Method::PUT,
        "data",
        Some(json!({ "mounts": [mount(&env, "a/"), mount(&env, "a/b/")] })),
    )
    .await?;
    assert_eq!(nested.status, 400, "nested mount points: {}", nested.body);

    env.rustfs.create_test_bucket("whole").await?;
    let whole = admin(&env, http::Method::PUT, "whole", Some(json!({ "mounts": [mount(&env, "")] }))).await?;
    assert_eq!(whole.status, 200, "whole-bucket mount: {}", whole.body);
    wait_for_body(&env, "whole", "top.txt", b"top").await?;
    assert_eq!(list_all_v2(&env, "whole", "", Some("/"), 1000).await?, ["2024/", "top.txt"]);

    let unset = admin(&env, http::Method::DELETE, "whole", None).await?;
    assert_eq!(unset.status, 204);
    let missing = admin(&env, http::Method::GET, "whole", None).await?;
    assert_eq!(missing.status, 404, "no table: {}", missing.body);
    Ok(())
}

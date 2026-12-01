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

//! `ListObjects` and `ListObjectsV2` over a bucket with external mounts.
//!
//! A listing that touches a mount point is answered from up to three kinds of
//! side, merged into one byte-ordered page: the local listing (with anything
//! under a mount point dropped, since the mount is authoritative there), the
//! source listing of every mount below the request prefix, and the mount
//! points themselves rolled up into common prefixes when a delimiter would
//! group them, so a mount shows up as a directory without a source call.
//!
//! Every side is listed from the same `start-after` key and the sides are
//! disjoint, so the cursor of a page is the last entry it returned: a plain
//! key that works as a v1 marker and as a v2 continuation token alike.

use super::storage_api::bucket_usecase::ECStore;
use super::storage_api::bucket_usecase::StorageObjectInfo as ObjectInfo;
use super::storage_api::bucket_usecase::contract::list::{ListObjectsV2Info as StorageListObjectsV2Info, ListOperations as _};
use super::storage_api::bucket_usecase::s3_api::bucket::ListObjectsV2Params;
use crate::app::bucket_list_through::source_object_info;
use crate::app::object::shared::{odm_source_unavailable_error, odm_state_error_class};
use crate::error::ApiError;
use crate::external_mount::{BucketMounts, MountState};
use crate::on_demand_migration::{SourceError, SourceListRequest};
use rustfs_s3_types::{S3Error, S3ErrorCode, S3Result};
use std::sync::Arc;
use std::time::Instant;

type ListObjectsV2Info = StorageListObjectsV2Info<ObjectInfo>;

/// Sorts after every key that starts with the same text: no UTF-8 key can
/// continue a string past U+10FFFF and still sort below it byte-wise.
const AFTER_EVERY_CONTINUATION: char = char::MAX;

/// One entry of a page in the bucket's key space.
#[derive(Debug, Clone)]
enum Entry {
    Object(Box<ObjectInfo>),
    Prefix(String),
}

impl Entry {
    fn key(&self) -> &str {
        match self {
            Entry::Object(object) => &object.name,
            Entry::Prefix(prefix) => prefix,
        }
    }
}

/// One side's page, already mapped into the bucket's key space.
#[derive(Debug, Default)]
struct SidePage {
    /// Sorted, after filtering.
    entries: Vec<Entry>,
    truncated: bool,
    /// The side's last entry before filtering: everything at or below it is
    /// known for this side, which bounds what a truncated side can vouch for.
    last_raw: Option<String>,
}

/// Which sides answer a listing.
#[derive(Debug)]
struct ListPlan {
    /// The local listing participates (the prefix is not inside a mount).
    local: bool,
    /// Mounts listed from their source, with the prefix relative to the mount point.
    sources: Vec<(Arc<MountState>, String)>,
    /// Mount points rolled up under the delimiter, as common prefixes.
    rolled_up: Vec<String>,
}

/// The sides answering `prefix`, or `None` when no mount overlaps it and the
/// ordinary local listing applies.
fn plan(mounts: &[Arc<MountState>], prefix: &str, delimiter: Option<&str>) -> Option<ListPlan> {
    let mut plan = ListPlan {
        local: true,
        sources: Vec::new(),
        rolled_up: Vec::new(),
    };
    for mount in mounts {
        let mount_point = mount.mount_point();
        if let Some(relative) = prefix.strip_prefix(mount_point) {
            // Inside a mount: mounts never nest, so this mount is the whole answer.
            return Some(ListPlan {
                local: false,
                sources: vec![(Arc::clone(mount), relative.to_string())],
                rolled_up: Vec::new(),
            });
        }
        let Some(rest) = mount_point.strip_prefix(prefix) else {
            continue;
        };
        match delimiter.and_then(|delimiter| rest.find(delimiter).map(|at| at + delimiter.len())) {
            Some(end) => plan.rolled_up.push(format!("{prefix}{}", &rest[..end])),
            None => plan.sources.push((Arc::clone(mount), String::new())),
        }
    }
    if plan.sources.is_empty() && plan.rolled_up.is_empty() {
        return None;
    }
    plan.rolled_up.sort();
    plan.rolled_up.dedup();
    Some(plan)
}

/// The exclusive lower bound every side lists from. A cursor that names a
/// common prefix resumes after everything that prefix rolled up.
fn resume_bound(cursor: Option<&str>, prefix: &str, delimiter: Option<&str>) -> Option<String> {
    let cursor = cursor.filter(|cursor| !cursor.is_empty())?;
    let names_common_prefix = delimiter.is_some_and(|delimiter| {
        cursor
            .strip_prefix(prefix)
            .and_then(|rest| rest.find(delimiter).map(|at| at + delimiter.len() == rest.len()))
            .unwrap_or(false)
    });
    Some(if names_common_prefix {
        format!("{cursor}{AFTER_EVERY_CONTINUATION}")
    } else {
        cursor.to_string()
    })
}

/// The `start-after` of a mount's source listing for `bound`, relative to the
/// mount point. `Err(())` when `bound` is past every key of the mount.
fn relative_bound<'b>(mount_point: &str, bound: Option<&'b str>) -> Result<Option<&'b str>, ()> {
    match bound {
        None => Ok(None),
        Some(bound) => match bound.strip_prefix(mount_point) {
            Some(relative) => Ok(Some(relative).filter(|relative| !relative.is_empty())),
            None if bound < mount_point => Ok(None),
            None => Err(()),
        },
    }
}

/// Merges the sides into one page of at most `max_keys` entries.
///
/// Entries above the smallest `last_raw` of a truncated side are held back:
/// that side has not listed them yet, so one of its keys could still sort
/// before them. The page then ends at that bound, which is always an entry the
/// side returned, so every page makes progress.
fn merge(pages: Vec<SidePage>, rolled_up: &[String], bound: Option<&str>, max_keys: usize) -> S3Result<ListObjectsV2Info> {
    let mut held_back_above: Option<String> = None;
    for page in pages.iter().filter(|page| page.truncated) {
        let Some(last) = page.last_raw.as_deref() else {
            return Err(S3Error::with_message(
                S3ErrorCode::InternalError,
                "a truncated listing page returned no entries",
            ));
        };
        if held_back_above.as_deref().is_none_or(|current| last < current) {
            held_back_above = Some(last.to_string());
        }
    }
    let mut entries: Vec<Entry> = pages
        .into_iter()
        .flat_map(|page| page.entries)
        .chain(rolled_up.iter().cloned().map(Entry::Prefix))
        .filter(|entry| bound.is_none_or(|bound| entry.key() > bound))
        .filter(|entry| held_back_above.as_deref().is_none_or(|limit| entry.key() <= limit))
        .collect();
    entries.sort_by(|a, b| a.key().cmp(b.key()));
    entries.dedup_by(|a, b| a.key() == b.key());

    let (is_truncated, cursor) = if entries.len() > max_keys {
        entries.truncate(max_keys);
        (true, entries.last().map(|entry| entry.key().to_string()))
    } else if held_back_above.is_some() {
        (true, held_back_above)
    } else {
        (false, None)
    };
    let mut info = ListObjectsV2Info {
        is_truncated,
        next_continuation_token: cursor,
        ..Default::default()
    };
    for entry in entries {
        match entry {
            Entry::Object(object) => info.objects.push(*object),
            Entry::Prefix(prefix) => info.prefixes.push(prefix),
        }
    }
    Ok(info)
}

/// What one listing asked for.
pub(crate) struct MountListRequest<'a> {
    pub(crate) bucket: &'a str,
    pub(crate) params: &'a ListObjectsV2Params,
    /// The v2 continuation token or the v1 marker, whichever the request carried.
    pub(crate) cursor: Option<&'a str>,
    pub(crate) fetch_owner: bool,
    pub(crate) incl_deleted: bool,
}

/// Answers a listing that touches a mount point, or `None` when no mount of
/// `table` overlaps the request prefix.
///
/// # Errors
///
/// `SourceUnavailable` (424) when a mount's source cannot be listed or its
/// breaker is open; otherwise the local store's error.
pub(crate) async fn list_with_mounts(
    store: &Arc<ECStore>,
    table: &BucketMounts,
    request: MountListRequest<'_>,
) -> Option<S3Result<ListObjectsV2Info>> {
    let params = request.params;
    let delimiter = params.delimiter.as_deref();
    let plan = plan(table.mounts(), &params.prefix, delimiter)?;
    Some(list_planned(store, table, &request, plan).await)
}

async fn list_planned(
    store: &Arc<ECStore>,
    table: &BucketMounts,
    request: &MountListRequest<'_>,
    plan: ListPlan,
) -> S3Result<ListObjectsV2Info> {
    let params = request.params;
    let Ok(max_keys) = usize::try_from(params.max_keys) else {
        return Err(S3Error::with_message(S3ErrorCode::InvalidArgument, "Invalid max keys"));
    };
    if max_keys == 0 {
        return Ok(ListObjectsV2Info::default());
    }
    let delimiter = params.delimiter.as_deref();
    let cursor = request.cursor.or(params.start_after_for_query.as_deref());
    let bound = resume_bound(cursor, &params.prefix, delimiter);

    let local = async {
        if !plan.local {
            return Ok(SidePage::default());
        }
        list_local(store, table, request, bound.as_deref()).await
    };
    let sources = futures::future::try_join_all(
        plan.sources
            .iter()
            .map(|(mount, relative_prefix)| list_source(request, mount, relative_prefix, bound.as_deref(), params.max_keys)),
    );
    let (local, sources) = futures::future::try_join(local, sources).await?;
    let pages = std::iter::once(local).chain(sources).collect();
    merge(pages, &plan.rolled_up, bound.as_deref(), max_keys)
}

async fn list_local(
    store: &Arc<ECStore>,
    table: &BucketMounts,
    request: &MountListRequest<'_>,
    bound: Option<&str>,
) -> S3Result<SidePage> {
    let params = request.params;
    let info = Arc::clone(store)
        .list_objects_v2(
            request.bucket,
            &params.prefix,
            None,
            params.delimiter.clone(),
            params.max_keys,
            request.fetch_owner,
            bound.map(str::to_string),
            request.incl_deleted,
        )
        .await
        .map_err(ApiError::from)?;
    let last_raw = info
        .objects
        .last()
        .map(|object| object.name.clone())
        .into_iter()
        .chain(info.prefixes.last().cloned())
        .max();
    // A mount is authoritative below its mount point, so a local entry there
    // (one written before the mount, or racing it) is not listed.
    let mounted = |key: &str| table.mount_for_key(key).is_some();
    let mut entries: Vec<Entry> = info
        .objects
        .into_iter()
        .filter(|object| !object.name.is_empty() && !mounted(&object.name))
        .map(|object| Entry::Object(Box::new(object)))
        .chain(info.prefixes.into_iter().filter(|prefix| !mounted(prefix)).map(Entry::Prefix))
        .collect();
    entries.sort_by(|a, b| a.key().cmp(b.key()));
    Ok(SidePage {
        entries,
        truncated: info.is_truncated,
        last_raw,
    })
}

async fn list_source(
    request: &MountListRequest<'_>,
    mount: &Arc<MountState>,
    relative_prefix: &str,
    bound: Option<&str>,
    max_keys: i32,
) -> S3Result<SidePage> {
    let Ok(start_after) = relative_bound(mount.mount_point(), bound) else {
        return Ok(SidePage::default());
    };
    let state = mount.source().await;
    let client = state
        .client()
        .map_err(|error| odm_source_unavailable_error(odm_state_error_class(error)))?;
    if !state.breaker().allow_request() {
        return Err(odm_source_unavailable_error("breaker_open"));
    }
    let started = Instant::now();
    let result = client
        .list_page(&SourceListRequest {
            prefix: Some(relative_prefix).filter(|prefix| !prefix.is_empty()),
            delimiter: request.params.delimiter.as_deref(),
            start_after,
            continuation_token: None,
            max_keys,
        })
        .await;
    // A 404 on a listing is the source bucket, not a key: keep it out of the
    // negative cache but let the breaker see everything else.
    match &result {
        Err(SourceError::NotFound) => {}
        other => state.observe_source(started.elapsed(), "", other.as_ref().err()),
    }
    let page = result.map_err(|err| odm_source_unavailable_error(err.class_label()))?;
    let last_raw = page
        .objects
        .last()
        .map(|object| object.key.as_str())
        .into_iter()
        .chain(page.common_prefixes.last().map(String::as_str))
        .max()
        .map(|key| mount.bucket_key(key));
    let mut entries: Vec<Entry> = page
        .objects
        .into_iter()
        .filter(|object| !object.key.is_empty())
        .map(|mut object| {
            object.key = mount.bucket_key(&object.key);
            Entry::Object(Box::new(source_object_info(request.bucket, object)))
        })
        .chain(
            page.common_prefixes
                .iter()
                .map(|prefix| Entry::Prefix(mount.bucket_key(prefix))),
        )
        .collect();
    entries.sort_by(|a, b| a.key().cmp(b.key()));
    Ok(SidePage {
        entries,
        truncated: page.is_truncated,
        last_raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_mount::ExternalMountSys;

    fn mounts(mount_points: &[&str]) -> Arc<BucketMounts> {
        let entries = mount_points
            .iter()
            .map(|mount_point| {
                format!(
                    r#"{{"mount_point":{mount_point:?},"source":{{"provider":"minio","endpoint":"https://legacy.example.invalid:9000","region":"us-east-1","bucket":"archive","credentials":{{"access_key":"AK","secret_key":"SK"}}}}}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let sys = ExternalMountSys::new();
        sys.publish("data", Some((format!(r#"{{"mounts":[{entries}]}}"#).as_bytes(), uuid::Uuid::new_v4())));
        sys.table("data").expect("table installed")
    }

    fn object(name: &str) -> Entry {
        Entry::Object(Box::new(ObjectInfo {
            name: name.to_string(),
            ..Default::default()
        }))
    }

    fn page(entries: &[&str], truncated: bool) -> SidePage {
        SidePage {
            entries: entries
                .iter()
                .map(|key| {
                    if key.ends_with('/') {
                        Entry::Prefix(key.to_string())
                    } else {
                        object(key)
                    }
                })
                .collect(),
            truncated,
            last_raw: entries.last().map(|key| key.to_string()),
        }
    }

    fn keys(info: &ListObjectsV2Info) -> Vec<String> {
        let mut keys: Vec<String> = info
            .objects
            .iter()
            .map(|object| object.name.clone())
            .chain(info.prefixes.iter().cloned())
            .collect();
        keys.sort();
        keys
    }

    fn summary(plan: &ListPlan) -> (bool, Vec<(String, String)>, Vec<String>) {
        (
            plan.local,
            plan.sources
                .iter()
                .map(|(mount, relative)| (mount.mount_point().to_string(), relative.clone()))
                .collect(),
            plan.rolled_up.clone(),
        )
    }

    #[test]
    fn a_prefix_inside_a_mount_lists_only_that_source() {
        let table = mounts(&["ext/", "data/raw/"]);
        let listed = plan(table.mounts(), "ext/2024/", Some("/")).expect("mounted");
        assert_eq!(summary(&listed), (false, vec![("ext/".into(), "2024/".into())], vec![]));
        let listed = plan(table.mounts(), "ext/", None).expect("mounted");
        assert_eq!(summary(&listed), (false, vec![("ext/".into(), String::new())], vec![]));
    }

    #[test]
    fn mount_points_below_the_prefix_roll_up_or_list_through() {
        let table = mounts(&["ext/", "data/raw/"]);
        let listed = plan(table.mounts(), "", Some("/")).expect("mounts below the root");
        assert_eq!(summary(&listed), (true, vec![], vec!["data/".into(), "ext/".into()]));

        let listed = plan(table.mounts(), "data/", Some("/")).expect("a mount below data/");
        assert_eq!(summary(&listed), (true, vec![], vec!["data/raw/".into()]));

        let listed = plan(table.mounts(), "", None).expect("a recursive listing reaches every source");
        assert_eq!(
            summary(&listed),
            (true, vec![("ext/".into(), String::new()), ("data/raw/".into(), String::new())], vec![])
        );

        assert!(plan_is_none(&table, "logs/", Some("/")), "a disjoint prefix lists locally");
        assert!(plan_is_none(&table, "extra", None), "a sibling of a mount point is not mounted");
    }

    fn plan_is_none(table: &BucketMounts, prefix: &str, delimiter: Option<&str>) -> bool {
        plan(table.mounts(), prefix, delimiter).is_none()
    }

    #[test]
    fn a_whole_bucket_mount_answers_every_prefix() {
        let table = mounts(&[""]);
        let listed = plan(table.mounts(), "", Some("/")).expect("mounted");
        assert_eq!(summary(&listed), (false, vec![(String::new(), String::new())], vec![]));
        let listed = plan(table.mounts(), "a/b", None).expect("mounted");
        assert_eq!(summary(&listed), (false, vec![(String::new(), "a/b".into())], vec![]));
    }

    #[test]
    fn a_common_prefix_cursor_resumes_after_its_whole_group() {
        assert_eq!(resume_bound(None, "", Some("/")), None);
        assert_eq!(resume_bound(Some(""), "", Some("/")), None);
        assert_eq!(resume_bound(Some("a/"), "", Some("/")), Some(format!("a/{AFTER_EVERY_CONTINUATION}")));
        assert_eq!(
            resume_bound(Some("a/b"), "", Some("/")),
            Some("a/b".into()),
            "an object key resumes after itself"
        );
        assert_eq!(
            resume_bound(Some("a/"), "a/", Some("/")),
            Some("a/".into()),
            "a key equal to the prefix is an object"
        );
        assert_eq!(resume_bound(Some("a/"), "", None), Some("a/".into()), "no delimiter, no groups");
        assert!(format!("a/{AFTER_EVERY_CONTINUATION}").as_str() > "a/zzzz\u{FFFF}");
    }

    #[test]
    fn source_bounds_are_relative_to_the_mount_point() {
        assert_eq!(relative_bound("ext/", None), Ok(None));
        assert_eq!(relative_bound("ext/", Some("abc")), Ok(None), "before the mount: list it all");
        assert_eq!(relative_bound("ext/", Some("ext/")), Ok(None));
        assert_eq!(relative_bound("ext/", Some("ext/a/b")), Ok(Some("a/b")));
        assert_eq!(relative_bound("ext/", Some("zzz")), Err(()), "past the mount: nothing left");
        assert_eq!(relative_bound("", Some("k")), Ok(Some("k")));
    }

    #[test]
    fn merge_orders_dedupes_and_pages_by_max_keys() {
        let info = merge(
            vec![page(&["a", "data/", "z"], false), page(&["ext/x"], false)],
            &["data/".to_string(), "ext/".to_string()],
            None,
            10,
        )
        .expect("merge");
        assert_eq!(keys(&info), ["a", "data/", "ext/", "ext/x", "z"]);
        assert!(!info.is_truncated);
        assert_eq!(info.next_continuation_token, None);

        let info = merge(vec![page(&["a", "b", "c"], false)], &[], None, 2).expect("merge");
        assert_eq!(keys(&info), ["a", "b"]);
        assert!(info.is_truncated);
        assert_eq!(info.next_continuation_token.as_deref(), Some("b"));
    }

    #[test]
    fn merge_holds_back_entries_a_truncated_side_has_not_reached() {
        // The source stopped at "ext/m"; local "z" must wait, a later source key may sort first.
        let info = merge(vec![page(&["a", "z"], false), page(&["ext/a", "ext/m"], true)], &[], None, 10).expect("merge");
        assert_eq!(keys(&info), ["a", "ext/a", "ext/m"]);
        assert!(info.is_truncated);
        assert_eq!(info.next_continuation_token.as_deref(), Some("ext/m"));

        // A truncated side whose entries were all filtered still bounds the page by its raw last key.
        let filtered = SidePage {
            entries: Vec::new(),
            truncated: true,
            last_raw: Some("ext/hidden".into()),
        };
        let info = merge(vec![filtered, page(&["ext/a", "ext/z"], false)], &[], None, 10).expect("merge");
        assert_eq!(keys(&info), ["ext/a"]);
        assert_eq!(info.next_continuation_token.as_deref(), Some("ext/hidden"));

        let stuck = SidePage {
            truncated: true,
            ..Default::default()
        };
        assert!(merge(vec![stuck], &[], None, 10).is_err(), "a truncated side must make progress");
    }

    #[test]
    fn merge_drops_entries_at_or_below_the_bound() {
        let bound = format!("data/{AFTER_EVERY_CONTINUATION}");
        let info = merge(vec![page(&["e"], false)], &["data/".to_string(), "ext/".to_string()], Some(&bound), 10).expect("merge");
        assert_eq!(keys(&info), ["e", "ext/"], "a rolled-up mount already returned is not repeated");
    }

    #[test]
    fn paginating_a_merged_listing_visits_every_entry_once() {
        // Local "a".."e" plus a mount "m/" whose source holds "m/1".."m/4", listed two keys a page.
        let local: Vec<String> = ["a", "b", "c", "d", "e", "n", "o"].iter().map(|k| k.to_string()).collect();
        let source: Vec<String> = ["m/1", "m/2", "m/3", "m/4"].iter().map(|k| k.to_string()).collect();
        let side = |all: &[String], bound: Option<&str>, max_keys: usize| {
            let rest: Vec<&str> = all
                .iter()
                .map(String::as_str)
                .filter(|key| bound.is_none_or(|bound| *key > bound))
                .collect();
            let truncated = rest.len() > max_keys;
            page(&rest[..rest.len().min(max_keys)], truncated)
        };
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let bound = resume_bound(cursor.as_deref(), "", None);
            let info = merge(
                vec![side(&local, bound.as_deref(), 2), side(&source, bound.as_deref(), 2)],
                &[],
                bound.as_deref(),
                2,
            )
            .expect("merge");
            seen.extend(keys(&info));
            if !info.is_truncated {
                break;
            }
            cursor = info.next_continuation_token;
        }
        let mut expected: Vec<String> = local.iter().chain(source.iter()).cloned().collect();
        expected.sort();
        assert_eq!(seen, expected);
    }

    mod paging_properties {
        use super::*;
        use proptest::prelude::*;
        use std::collections::BTreeSet;

        /// S3's view of one side: keys rolled up under the delimiter, listed
        /// after `bound`, at most `max_keys` entries.
        fn side_page(keys: &BTreeSet<String>, delimiter: Option<&str>, bound: Option<&str>, max_keys: usize) -> SidePage {
            let rolled: BTreeSet<String> = keys
                .iter()
                .map(|key| match delimiter.and_then(|d| key.find(d).map(|at| at + d.len())) {
                    Some(end) => key[..end].to_string(),
                    None => key.clone(),
                })
                .filter(|entry| bound.is_none_or(|bound| entry.as_str() > bound))
                .collect();
            let all: Vec<&String> = rolled.iter().collect();
            let taken = &all[..all.len().min(max_keys)];
            let delimited = |entry: &str| delimiter.is_some_and(|d| entry.ends_with(d) && entry.contains(d));
            SidePage {
                entries: taken
                    .iter()
                    .map(|entry| {
                        if delimited(entry) {
                            Entry::Prefix(entry.to_string())
                        } else {
                            object(entry)
                        }
                    })
                    .collect(),
                truncated: all.len() > max_keys,
                last_raw: taken.last().map(|entry| entry.to_string()),
            }
        }

        fn keys_starting_with(first: char) -> impl Strategy<Value = BTreeSet<String>> {
            proptest::collection::btree_set("[ab/]{0,3}", 0..12)
                .prop_map(move |rests| rests.into_iter().map(|rest| format!("{first}{rest}")).collect())
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                rng_seed: proptest::test_runner::RngSeed::Fixed(0xe7_0a17),
                ..ProptestConfig::with_cases(256)
            })]

            /// Paginating the merge of disjoint sides plus rolled-up mount
            /// points returns every rolled-up entry exactly once, in order.
            #[test]
            fn paginating_a_merge_visits_every_entry_once_in_order(
                local in keys_starting_with('a'),
                first_mount in keys_starting_with('b'),
                second_mount in keys_starting_with('d'),
                rolled_up_mount in any::<bool>(),
                delimited in any::<bool>(),
                max_keys in 1usize..5,
            ) {
                let delimiter = delimited.then_some("/");
                let rolled_up: Vec<String> = rolled_up_mount.then(|| "c/".to_string()).into_iter().collect();
                let sides = [&local, &first_mount, &second_mount];
                let mut expected: Vec<String> = sides
                    .iter()
                    .flat_map(|keys| side_page(keys, delimiter, None, usize::MAX).entries)
                    .map(|entry| entry.key().to_string())
                    .chain(rolled_up.iter().cloned())
                    .collect();
                expected.sort();

                let mut seen = Vec::new();
                let mut cursor: Option<String> = None;
                for _ in 0..200 {
                    let bound = resume_bound(cursor.as_deref(), "", delimiter);
                    let pages = sides
                        .iter()
                        .map(|keys| side_page(keys, delimiter, bound.as_deref(), max_keys))
                        .collect();
                    let info = merge(pages, &rolled_up, bound.as_deref(), max_keys).expect("merge");
                    prop_assert!(info.objects.len() + info.prefixes.len() <= max_keys);
                    let mut page = keys(&info);
                    seen.append(&mut page);
                    if !info.is_truncated {
                        break;
                    }
                    prop_assert!(info.next_continuation_token.is_some(), "a truncated page names its cursor");
                    cursor = info.next_continuation_token;
                }
                prop_assert_eq!(seen, expected);
            }
        }
    }
}

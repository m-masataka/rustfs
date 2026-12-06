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

//! Block-granular object data cache for ranged GETs.
//!
//! A ranged GET is resolved to the fixed-size plaintext blocks it overlaps
//! ([`OBJECT_DATA_CACHE_BLOCK_BYTES`], the erasure block size). When every
//! block is resident the window is assembled from them; otherwise the read is
//! widened to the block boundaries, which costs the same disk I/O and decode
//! because erasure reads decode whole blocks anyway, and the blocks are filled.

use crate::app::object_data_cache::ObjectDataCacheAdapter;
use crate::app::object_data_cache::body::{GetObjectBodyCacheLookup, lookup_get_object_body_cache_hit};
use crate::app::object_data_cache::planner::{
    GetObjectBodyCachePlan, GetObjectBodyCacheRequest, build_get_object_body_cache_block_plan,
};
use crate::app::storage_api::object_usecase::contract::range::HTTPRangeSpec;
use crate::app::storage_api::object_usecase::object_cache::GetObjectBodyCacheRangeWindow;
use bytes::{Bytes, BytesMut};
use rustfs_object_data_cache::OBJECT_DATA_CACHE_BLOCK_BYTES;
use std::sync::Arc;

/// Opt-in switch for the block cache while it is a prototype.
pub(crate) const ENV_OBJECT_DATA_CACHE_BLOCK_ENABLE: &str = "RUSTFS_OBJECT_DATA_CACHE_BLOCK_ENABLE";

/// Largest block-aligned read a single ranged GET may fill. Larger ranges keep
/// the normal read path so one request cannot flush the cache or buffer an
/// unbounded body.
const MAX_BLOCK_FILL_SPAN_BYTES: u64 = 8 * OBJECT_DATA_CACHE_BLOCK_BYTES;

pub(crate) fn block_cache_enabled() -> bool {
    static ENABLED: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| rustfs_utils::get_env_bool(ENV_OBJECT_DATA_CACHE_BLOCK_ENABLE, false));
    *ENABLED
}

/// The blocks `[first_block, last_block]` a ranged GET window overlaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GetObjectBodyCacheBlockSpan {
    first_block: u64,
    last_block: u64,
    total_len: u64,
    window_offset: u64,
    window_len: u64,
}

impl GetObjectBodyCacheBlockSpan {
    /// Returns `None` for an empty window or one whose aligned span exceeds
    /// [`MAX_BLOCK_FILL_SPAN_BYTES`].
    pub(crate) fn from_window(window: GetObjectBodyCacheRangeWindow) -> Option<Self> {
        let total_len = u64::try_from(window.total_len).ok()?;
        let window_offset = u64::try_from(window.offset).ok()?;
        let window_len = u64::try_from(window.length).ok()?;
        let window_end = window_offset.checked_add(window_len)?;
        if window_len == 0 || window_end > total_len {
            return None;
        }
        let span = Self {
            first_block: window_offset / OBJECT_DATA_CACHE_BLOCK_BYTES,
            last_block: (window_end - 1) / OBJECT_DATA_CACHE_BLOCK_BYTES,
            total_len,
            window_offset,
            window_len,
        };
        (span.aligned_len() <= MAX_BLOCK_FILL_SPAN_BYTES).then_some(span)
    }

    fn block_start(&self, block_index: u64) -> u64 {
        block_index * OBJECT_DATA_CACHE_BLOCK_BYTES
    }

    fn block_len(&self, block_index: u64) -> u64 {
        let start = self.block_start(block_index);
        OBJECT_DATA_CACHE_BLOCK_BYTES.min(self.total_len - start)
    }

    fn aligned_offset(&self) -> u64 {
        self.block_start(self.first_block)
    }

    fn aligned_len(&self) -> u64 {
        let end = (self.block_start(self.last_block) + self.block_len(self.last_block)).min(self.total_len);
        end - self.aligned_offset()
    }

    fn blocks(&self) -> impl Iterator<Item = u64> {
        self.first_block..=self.last_block
    }

    /// The block-aligned range to read on a miss (inclusive end, as HTTP).
    pub(crate) fn aligned_range(&self) -> HTTPRangeSpec {
        let start = self.aligned_offset();
        HTTPRangeSpec {
            is_suffix_length: false,
            start: i64::try_from(start).unwrap_or(i64::MAX),
            end: i64::try_from(start + self.aligned_len() - 1).unwrap_or(i64::MAX),
        }
    }

    /// Byte length the aligned read must return.
    pub(crate) fn aligned_body_len(&self) -> usize {
        usize::try_from(self.aligned_len()).unwrap_or(usize::MAX)
    }

    /// Cuts the requested window out of a body that starts at the aligned offset.
    pub(crate) fn window_of_aligned(&self, aligned: &Bytes) -> Option<Bytes> {
        let start = usize::try_from(self.window_offset - self.aligned_offset()).ok()?;
        let end = start.checked_add(usize::try_from(self.window_len).ok()?)?;
        (end <= aligned.len()).then(|| aligned.slice(start..end))
    }

    fn plan(
        &self,
        adapter: &ObjectDataCacheAdapter,
        request: GetObjectBodyCacheRequest<'_>,
        block_index: u64,
    ) -> GetObjectBodyCachePlan {
        let block_len = i64::try_from(self.block_len(block_index)).unwrap_or(i64::MAX);
        build_get_object_body_cache_block_plan(adapter, request, block_index, block_len)
    }
}

/// Result of looking up a ranged GET window in the block cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GetObjectBodyCacheBlockLookup {
    /// Every block was resident; the window assembled from them.
    Hit(Bytes),
    /// At least one block is missing; widen the read and fill.
    Miss,
    /// The read is not block-cacheable; keep the normal read unchanged.
    Skip,
}

/// Assembles the window from resident blocks. All-or-nothing: a partial hit is
/// a [`GetObjectBodyCacheBlockLookup::Miss`], so the response is read again
/// from one consistent source.
pub(crate) async fn lookup_get_object_body_cache_blocks(
    adapter: &ObjectDataCacheAdapter,
    request: GetObjectBodyCacheRequest<'_>,
    span: GetObjectBodyCacheBlockSpan,
) -> GetObjectBodyCacheBlockLookup {
    let mut blocks = Vec::new();
    for block_index in span.blocks() {
        let plan = span.plan(adapter, request, block_index);
        match lookup_get_object_body_cache_hit(adapter, &plan).await {
            GetObjectBodyCacheLookup::Hit(body) if u64::try_from(body.len()).ok() == Some(span.block_len(block_index)) => {
                blocks.push(body);
            }
            GetObjectBodyCacheLookup::Hit(_) | GetObjectBodyCacheLookup::Miss => return GetObjectBodyCacheBlockLookup::Miss,
            GetObjectBodyCacheLookup::Disabled | GetObjectBodyCacheLookup::Skip => return GetObjectBodyCacheBlockLookup::Skip,
        }
    }
    let aligned = match blocks.as_slice() {
        [single] => single.clone(),
        _ => {
            let mut joined = BytesMut::with_capacity(span.aligned_body_len());
            for block in &blocks {
                joined.extend_from_slice(block);
            }
            joined.freeze()
        }
    };
    match span.window_of_aligned(&aligned) {
        Some(window) => GetObjectBodyCacheBlockLookup::Hit(window),
        None => GetObjectBodyCacheBlockLookup::Miss,
    }
}

/// Splits an aligned body into its blocks and fills them off the response path.
/// Plans are built before returning so they bind the caller's metadata snapshot.
pub(crate) fn spawn_get_object_body_cache_block_fill(
    adapter: &Arc<ObjectDataCacheAdapter>,
    request: GetObjectBodyCacheRequest<'_>,
    span: GetObjectBodyCacheBlockSpan,
    aligned: &Bytes,
) {
    if aligned.len() != span.aligned_body_len() {
        return;
    }
    let mut fills = Vec::new();
    for block_index in span.blocks() {
        let GetObjectBodyCachePlan::Cacheable(plan) = span.plan(adapter, request, block_index) else {
            return;
        };
        let start = usize::try_from(span.block_start(block_index) - span.aligned_offset()).unwrap_or(usize::MAX);
        let end = start.saturating_add(usize::try_from(span.block_len(block_index)).unwrap_or(usize::MAX));
        if end > aligned.len() {
            return;
        }
        fills.push((plan, aligned.slice(start..end)));
    }
    let adapter = Arc::clone(adapter);
    tokio::spawn(async move {
        for (plan, body) in fills {
            let _ = adapter.fill_body(&plan, body).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: usize = 1024 * 1024;

    fn window(total_len: i64, offset: usize, length: usize) -> GetObjectBodyCacheRangeWindow {
        GetObjectBodyCacheRangeWindow {
            total_len,
            offset,
            length,
        }
    }

    #[test]
    fn span_covers_a_window_inside_one_block() {
        let span = GetObjectBodyCacheBlockSpan::from_window(window(8 * B as i64, 3 * B + 10, 100)).expect("span");
        assert_eq!(span.blocks().collect::<Vec<_>>(), vec![3]);
        let range = span.aligned_range();
        assert_eq!((range.start, range.end), (3 * B as i64, 4 * B as i64 - 1));
        assert_eq!(span.aligned_body_len(), B);
    }

    #[test]
    fn span_crosses_blocks_and_clips_the_short_last_block() {
        let total = 2 * B + 500;
        let span = GetObjectBodyCacheBlockSpan::from_window(window(total as i64, B - 1, B + 2)).expect("span");
        assert_eq!(span.blocks().collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(span.aligned_body_len(), total);
        assert_eq!(span.block_len(2), 500);
        assert_eq!(span.aligned_range().end, total as i64 - 1);
    }

    #[test]
    fn span_rejects_empty_out_of_bounds_and_oversized_windows() {
        assert_eq!(GetObjectBodyCacheBlockSpan::from_window(window(10, 0, 0)), None);
        assert_eq!(GetObjectBodyCacheBlockSpan::from_window(window(10, 5, 6)), None);
        let large = 64 * B as i64;
        assert!(GetObjectBodyCacheBlockSpan::from_window(window(large, 0, 8 * B)).is_some());
        assert_eq!(GetObjectBodyCacheBlockSpan::from_window(window(large, 1, 8 * B)), None);
    }

    #[test]
    fn window_is_cut_relative_to_the_aligned_offset() {
        let span = GetObjectBodyCacheBlockSpan::from_window(window(3 * B as i64, B + 2, 3)).expect("span");
        let aligned: Bytes = (0..B).map(|i| (i % 251) as u8).collect::<Vec<_>>().into();
        let cut = span.window_of_aligned(&aligned).expect("window");
        assert_eq!(&cut[..], &aligned[2..5]);
        assert_eq!(span.window_of_aligned(&aligned.slice(..4)), None);
    }

    fn fill_adapter() -> ObjectDataCacheAdapter {
        ObjectDataCacheAdapter::new(rustfs_object_data_cache::ObjectDataCacheConfig {
            mode: rustfs_object_data_cache::ObjectDataCacheMode::FillBufferedOnly,
            max_bytes: 64 * 1024 * 1024,
            min_free_memory_percent: 0,
            ..rustfs_object_data_cache::ObjectDataCacheConfig::default()
        })
        .expect("fill-enabled adapter")
    }

    fn request<'a>(info: &'a crate::storage::storage_api::StorageObjectInfo) -> GetObjectBodyCacheRequest<'a> {
        GetObjectBodyCacheRequest {
            bucket: "bucket",
            key: "object",
            info,
            response_content_length: info.size,
            has_range: false,
            part_number: None,
            encryption_applied: false,
        }
    }

    #[tokio::test]
    async fn lookup_assembles_a_window_across_filled_blocks_and_misses_otherwise() {
        let adapter = Arc::new(fill_adapter());
        let total = 2 * B + 100;
        let info = crate::storage::storage_api::StorageObjectInfo {
            etag: Some("etag".to_string()),
            size: total as i64,
            actual_size: total as i64,
            ..Default::default()
        };
        let object: Bytes = (0..total).map(|i| (i % 253) as u8).collect::<Vec<_>>().into();
        let span = GetObjectBodyCacheBlockSpan::from_window(window(total as i64, B - 3, 10)).expect("span");
        assert_eq!(
            lookup_get_object_body_cache_blocks(&adapter, request(&info), span).await,
            GetObjectBodyCacheBlockLookup::Miss
        );

        // The aligned body of blocks 0..=1 is what a widened read returns.
        spawn_get_object_body_cache_block_fill(&adapter, request(&info), span, &object.slice(..2 * B));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let hit = loop {
            match lookup_get_object_body_cache_blocks(&adapter, request(&info), span).await {
                GetObjectBodyCacheBlockLookup::Hit(body) => break body,
                _ if std::time::Instant::now() < deadline => tokio::task::yield_now().await,
                other => panic!("blocks were not filled: {other:?}"),
            }
        };
        assert_eq!(&hit[..], &object[B - 3..B + 7]);

        // Block 2 was never filled.
        let tail = GetObjectBodyCacheBlockSpan::from_window(window(total as i64, 2 * B, 50)).expect("span");
        assert_eq!(
            lookup_get_object_body_cache_blocks(&adapter, request(&info), tail).await,
            GetObjectBodyCacheBlockLookup::Miss
        );
    }

    #[tokio::test]
    async fn lookup_skips_reads_the_planner_refuses() {
        let adapter = fill_adapter();
        let info = crate::storage::storage_api::StorageObjectInfo {
            etag: None,
            size: 10,
            actual_size: 10,
            ..Default::default()
        };
        let span = GetObjectBodyCacheBlockSpan::from_window(window(10, 0, 4)).expect("span");
        assert_eq!(
            lookup_get_object_body_cache_blocks(&adapter, request(&info), span).await,
            GetObjectBodyCacheBlockLookup::Skip
        );
    }
}

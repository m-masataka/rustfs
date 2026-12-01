# External Mounts

**Use this when:** you want existing S3-compatible buckets (Amazon S3, MinIO, another RustFS, R2, GCS, Azure Blob) readable through a RustFS endpoint and its IAM without copying their data, or you are debugging a mounted prefix that answers 424 `SourceUnavailable`, 403 on a write, or an unexpected listing.
**Source of truth:** `rustfs/src/external_mount/` (`config.rs` for the wire model and its rules, `sys.rs` for the per-node runtime), `rustfs/src/app/object/get.rs` and `head.rs` for the read paths, `rustfs/src/app/bucket_external_mount_list.rs` for listings, `rustfs/src/storage/authorization/decision.rs` for the write refusal, and `rustfs/src/admin/handlers/external_mount.rs` for the admin API.

An external mount binds a **mount point** in a RustFS bucket to a **source bucket**, the way a filesystem mount table binds a directory to a device. Below the mount point the source is the only answer: every GET, HEAD and listing goes to the source as it is at that moment, nothing is stored locally, and object writes are refused. Outside every mount point the bucket stays an ordinary, writable RustFS bucket. A mount point is a directory-style key prefix such as `datasets/archive/`, or `""` to mount the whole bucket.

## Positioning

| Capability | What it moves | Where the authoritative copy is | When to use it instead |
|---|---|---|---|
| **External mount** (this page) | Nothing; every read is proxied | The source, permanently | Long-term coexistence with data that stays in another store |
| On-demand migration ([on-demand-migration.md](on-demand-migration.md)) | The objects clients read, plus an optional backfill | The source until pulled, local afterwards | Moving a bucket into RustFS without a stop-the-world copy |
| Tiering / ILM ([tier-ilm-debugging.md](tier-ilm-debugging.md)) | Cold local objects, by lifecycle rule | Local metadata, remote data | Extending capacity for data RustFS already owns |

A bucket uses either external mounts or an on-demand migration source, never both: the admin `PUT` of each refuses a bucket that has the other.

## Managing the mount table

The table is replaced as a whole. Requests are SigV4-signed like any S3 request; the examples use [`awscurl`](https://github.com/okigan/awscurl) with admin credentials.

| Route | Action | Behaviour |
|---|---|---|
| `PUT /rustfs/admin/v3/external-mount/{bucket}` | `admin:SetBucketExternalMount` | Validates the table, requires every mount point to be empty locally, probes every source (`HeadBucket` plus a one-key listing), then saves and asks peers to reload |
| `PUT /rustfs/admin/v3/external-mount/{bucket}?dry-run=true` | `admin:SetBucketExternalMount` | The same checks and probes; saves nothing (`updated_at` is `null`) |
| `GET /rustfs/admin/v3/external-mount/{bucket}` | `admin:GetBucketExternalMount` | The table with secrets replaced by `REDACTED`; `NoSuchConfiguration` (404) when unset |
| `DELETE /rustfs/admin/v3/external-mount/{bucket}` | `admin:SetBucketExternalMount` | Clears the table; idempotent, answers 204 |

```bash
cat > /tmp/mounts.json <<'JSON'
{
  "version": 1,
  "mounts": [
    {
      "mount_point": "archive/",
      "source": {
        "provider": "aws",
        "region": "us-east-1",
        "bucket": "legacy-archive",
        "credentials": { "access_key": "<source-key>", "secret_key": "<source-secret>" }
      }
    },
    {
      "mount_point": "datasets/shared/",
      "source": {
        "provider": "minio",
        "endpoint": "https://minio.internal:9000",
        "region": "us-east-1",
        "bucket": "research",
        "credentials": { "access_key": "<source-key>", "secret_key": "<source-secret>" }
      },
      "source_prefix": "published/"
    }
  ]
}
JSON

awscurl --service s3 --region us-east-1 \
  --access_key "$RUSTFS_ACCESS_KEY" --secret_key "$RUSTFS_SECRET_KEY" \
  --request PUT --header 'Content-Type: application/json' \
  --data "$(cat /tmp/mounts.json)" \
  "http://<host>:9000/rustfs/admin/v3/external-mount/data"
```

With that table, `data/archive/2020/a.csv` is `legacy-archive/2020/a.csv`, `data/datasets/shared/x.parquet` is `research/published/x.parquet`, and `data/reports/q1.pdf` is an ordinary local object.

## Configuration reference

The persisted blob is `external-mounts.json` in the bucket's metadata. Unknown fields are rejected rather than dropped, so a table written by a newer build fails loudly on an older one. Every rule below comes from `rustfs/src/external_mount/config.rs`.

| Field | Type | Default | Rules |
|---|---|---|---|
| `version` | integer | `1` | Must be `1` |
| `mounts` | array | — (required) | `1..=64` entries; delete the table instead of saving an empty one |
| `mounts[].mount_point` | string | — (required) | `""` (whole bucket, and then the only mount) or a prefix ending in `/`, not starting with `/`, with non-empty segments that are neither `.` nor `..`, no control characters, at most 1024 bytes. No mount point may be a prefix of another |
| `mounts[].source` | object | — (required) | The on-demand migration source block — `provider`, `endpoint`, `region`, `bucket`, `path_style`, `credentials`, `tls`, `azure`, `gcs` — with the same rules; see [on-demand-migration.md](on-demand-migration.md#configuration-reference). S3 providers need `credentials`: anonymous sources are not supported. A source naming this bucket on this deployment is rejected (`SelfReference`) |
| `mounts[].source_prefix` | string \| null | `null` | Null or non-empty. Replaces the mount point in the source key |
| `mounts[].negative_cache_ttl_secs` | integer | `0` | `0..=3600`. How long a source 404 is remembered; `0` consults the source on every request, so a new source object is visible at once |
| `mounts[].source_timeout` | object | `connect_ms` 5000, `first_byte_ms` 15000, `idle_ms` 30000 | Each `100..=600000` |

## Request semantics

| Request | Behaviour | Test |
|---|---|---|
| GET or HEAD of a key below a mount point | Answered by the source on every request, Range included; the local store is not read and nothing is written. The response carries what the source vouches for: ETag, `Last-Modified`, `Content-*`, `Cache-Control`, `Expires`, `x-amz-meta-*`; no version id, SSE header, storage class or checksum | `external_mount_test.rs::mounted_prefix_reads_from_the_source_and_reflects_source_changes` |
| Conditional headers (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`) | Evaluated against the source's answer with the usual S3 semantics | same test |
| `versionId` | `NoSuchVersion`: a mounted object has no versions | `external_mount_test.rs::mounted_prefix_reads_from_the_source_and_reflects_source_changes` |
| `partNumber` | `NotImplemented` | same test |
| Bucket policy with an `s3:ExistingObjectTag` condition | `AccessDenied`: the tags of a source object are not evaluated | — |
| `ListObjectsV2` and `ListObjects` touching a mount | One byte-ordered page merged from the local listing (without anything below a mount point), the listing of every source below the request prefix, and the mount points rolled up as common prefixes under the delimiter, so a mount shows as a directory without a source call. The continuation token and the v1 `NextMarker` are the last entry returned | `bucket_external_mount_list.rs::paging_properties::paginating_a_merge_visits_every_entry_once_in_order`, `external_mount_test.rs::listings_merge_the_mount_with_the_local_namespace` |
| `ListObjectVersions` | Local state only | — |
| Object writes below a mount point: PUT, POST, CopyObject into it, multipart, DELETE, DeleteObjects entries, tagging, ACL, retention, legal hold, restore, replication | `403 AccessDenied` for every principal, the owner included; denial reason `external_mount_read_only`. Writes outside every mount point are unaffected | `authorization/tests/external_mount.rs::a_mount_refuses_object_mutations_below_its_mount_point`, `external_mount_test.rs::writes_below_a_mount_point_are_refused` |
| Source answers 404 | `NoSuchKey`, negative-cached for `negative_cache_ttl_secs` | — |
| Source unreachable, 5xx, timeout, 403, or the source listing fails | `424 SourceUnavailable` with the error class as the message; repeated failures open the per-mount circuit breaker (5 failures in 30 s, open for 30 s) | — |
| Request carrying the anti-loop marker (`x-rustfs-source-proxy-request`) | Answered from local state, which holds nothing below a mount point, so chains of mounts and migrations terminate | — |

## Upgrade and rollback compatibility

The table is stored only when it is non-empty, so a bucket without mounts writes byte-identical bucket metadata. Older builds skip the unknown metadata keys: on such a node a mount is simply absent, and the mounted prefix reads as an empty, writable local prefix. Upgrade every node before configuring a mount, and remove the table before rolling back.

## Known limitations

- **Reads go to the source every time.** There is no cache; latency and egress are the source's.
- **CopyObject with a mounted object as the copy source is not supported**: the copy reads the local store and answers `NoSuchKey`.
- **The mount-point emptiness check and the write refusal are not one atomic step.** A write that lands below a mount point between the check and the table reaching a node stays local and is hidden by the mount; remove the table, delete it, and mount again.
- **A multipart upload started below a mount point before the mount** can still receive parts from its owner but can never complete; abort it.
- **Source credentials are stored in clear text in the bucket metadata**, like an on-demand migration source; see [remote-credential-sealing-adr.md](../architecture/remote-credential-sealing-adr.md).
- **A recursive listing above many mount points costs one source listing per mount per page.**

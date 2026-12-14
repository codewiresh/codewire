# Multi-region sandboxes (EU / US)

Cloud sandboxes run in a configured execution region (`eu` by default, or `us`
when the US execution cell is enabled). Each sandbox, snapshot, checkpoint, and
live fork capture records an immutable `(region, cell_id)` pair at creation
time. Snapshots, checkpoints, and live forks stay strictly within their region;
cross-region snapshot restores and forks fail closed with `400`. HTTPS previews
use the cell's regional preview domain (`*.cwpreview.sh` in EU,
`*.us.cwpreview.sh` in US). The work is Program #7671 (`codewire#7668`, `#7669`,
`#7670`). The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-13. Automated unit and isolated PostgreSQL integration tests
cover migration `0123_environment_region_cell.sql`, immutable `(region, cell_id)`
enforcement, region list filtering, regional preview URL generation, cross-region
snapshot and fork `400` rejections, CLI `--region` / `REGION` column, and
Dashboard region selection and badges. End-to-end live observations on Dev and
Production are not yet observed.

| ID | What | Dev | Production |
| --- | --- | --- | --- |
| `region-create-us` | create a US cloud sandbox via `cw create --cloud --region us` and Dashboard Create Sandbox, persisting immutable `(us, us-1)` and displaying `REGION` in `cw ls` and `US` badge in Dashboard (#7668) | not yet observed | not yet observed |
| `region-preview-us` | publish a port on a US sandbox and reach it on `https://<label>-<prefix>-<org>.us.cwpreview.sh` while EU sandboxes keep `*.cwpreview.sh` (#7668) | not yet observed | not yet observed |
| `region-snapshot-locality` | capture a snapshot of a US sandbox, inherit `(us, us-1)` on restore/fork when `--region` is omitted, and verify `400 cross_region_not_supported` when attempting to restore an EU snapshot into `--region us` or fork cross-region (#7668) | not yet observed | not yet observed |
| `region-lifecycle-immutability` | stop, start, hibernate, and resume a US sandbox and verify `(region, cell_id)` stays `(us, us-1)` (#7668) | not yet observed | not yet observed |

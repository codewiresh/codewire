# File calls from the SDKs

What a program sees when it works with files in an environment through the
Go, Python, TypeScript and Rust SDKs (SPEC.md, "File transfer", #5804). The
SDKs reach only cloud environments; a local VM's answers are held by the
supervisor's tests until they reach local VMs too. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-08. `files-full-paths-mkdir-remove` and `files-concurrent-and-large` observed on Dev across all four SDKs (TypeScript, Python, Go, and Rust) on `ec5523bd55` (`pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`, #7313).

| ID | Dev | Production |
| --- | --- | --- |
| `files-stat` | not yet observed | not yet observed |
| `files-write-many` | not yet observed | not yet observed |
| `files-full-paths-mkdir-remove` | observed (`ec5523bd55`, 2026-12-08) | not yet observed |
| `files-concurrent-and-large` | observed (`ec5523bd55`, 2026-12-08) | not yet observed |

## Before the walk

- On Dev, `scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND` runs one
  command as the synthetic Dev identity. Never use a person's sign-in.
- Run `cw` in a disposable home (`HOME` and `CW_CONFIG_DIR` under the walk's
  scratch directory).
- The examples use a cloud sandbox `files-a` holding `/workspace/f.txt`
  (5 bytes), the folder `/workspace/d` and the symlink `/workspace/link` to
  `f.txt`, made with `cw exec`. Remove it by exact name afterwards.

## `files-stat`: stat and exists

- **Entry points:** `files.stat` and `files.exists` in each SDK, over
  `StatFile`.
- **Driving it:** in each SDK, against `files-a`:
  1. `stat` and `exists` on `/workspace/f.txt`, `/workspace/d`,
     `/workspace/link` and `/workspace/missing`;
  2. `stat` on `/codewire/run/identity/k8s.jwt` and `/proc/1/environ`;
  3. with an API key made with `--no-permissions`, step 1 again;
  4. `exists` on `/workspace/f.txt` with a wrong organization ID, or in an
     environment of another organization.
- **What must be seen:**
  - `f.txt` has size 5 and is not a folder; `d` is a folder; for `link`,
    `is_symlink` is true (the Rust SDK's mode has `0o120000`), not the file
    it points to. Each matches its `ListFiles` row and `exists` is true for
    all three.
  - `missing` raises the SDK's not-found error from `stat`, with reason
    `FILE_NOT_FOUND`, and `exists` is false.
  - `/codewire/run/identity/k8s.jwt` and `/proc/1/environ` are refused with
    the same error `ListFiles` gives for them.
  - Step 3 gives the same answers as step 1.
  - Step 4 is an error from `exists`, not false.

## `files-write-many`: many files in one call

- **Entry points:** `files.write_many` in each SDK (`writeMany`,
  `WriteMany`), over `WriteFiles`.
- **Driving it:** in each SDK, against `files-a`:
  1. write `/workspace/proj/a.txt`, `/workspace/proj/src/b.txt` (a folder
     that doesn't exist yet) and `/workspace/f.txt` (replacing it) in one
     call, then `stat` each and read each back with `cw exec cat`;
  2. one call holding 1,001 files; one holding 17 MiB; one naming
     `/workspace/x.txt` twice; one naming `/codewire/run/x` beside a good path;
  3. with an API key made with `--no-permissions`, step 1 again with new
     paths.
- **What must be seen:**
  - step 1 returns the three paths with their sizes in order; each file
    holds exactly what was sent, with mode `0644`, and `/workspace/proj/src`
    now exists;
  - each call in step 2 is refused with `invalid_argument` naming the rule,
    and none of its files, the good path's included, exists afterwards;
  - step 3 writes as step 1 does.

## `files-full-paths-mkdir-remove`: paths beyond `/workspace`, symlinks, `Mkdir` and `Remove`

- **Entry points:** `files.mkdir`, `files.remove`, `files.write`,
  `files.download`, `files.stat`, `files.list` in each SDK (`MakeDir`,
  `Remove` in Go), over `Mkdir`, `Remove`, `WriteFiles`, `DownloadFile`,
  `StatFile`, and `ListFiles`.
- **Driving it:** in each SDK, against `files-a`:
  1. `mkdir("/tmp/walk/sub/nested", parents=true)`, write `/tmp/walk/sub/nested/a.txt`,
     `stat` and `download` `/tmp/walk/sub/nested/a.txt`, and `download` via a
     valid symlink `/tmp/walk/link.txt -> /tmp/walk/sub/nested/a.txt`;
  2. attempt `stat`, `download`, `mkdir`, and `remove` on `/codewire/run/identity/k8s.jwt`
     and through a symlink `/tmp/walk/escape -> /codewire/run/identity/k8s.jwt`;
  3. `remove("/tmp/walk/link.txt")` (removes link only, leaving target intact),
     then `remove("/tmp/walk", recursive=true, force=true)`, then repeat
     `remove("/tmp/walk", recursive=true, force=true)` on the now-missing path.
- **What must be seen:**
  - step 1 succeeds without shelling out; downloading the valid symlink returns
    the target's bytes while `stat` describes the symlink itself;
  - step 2 is refused with `invalid_argument`;
  - step 3 unlinks only the symlink first, removes the directory tree
    recursively next, and succeeds idempotently on the missing path when
    `force=true`.
- **Observed:**
  - **Dev (`ec5523bd55`, `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`, 2026-12-08, #7313):**
    observed across all four SDKs (TypeScript, stock Python with #7344, Go, and
    Rust `crates/codewire`) on a fresh `standard` sandbox (`cw` built from
    `ec5523bd55`, Dev smoke identity, removed by exact name afterwards with 0
    leftovers):
    - `/tmp` and `/workspace` `Mkdir` (`parents=true` nested & idempotent;
      `parents=false` missing parent returning `404 FILE_NOT_FOUND`),
      `WriteFiles`, `StatFile`, `exists`, `DownloadFile`, and `Remove`
      (symlink-only unlink leaving target intact, recursive tree removal,
      idempotent `force=true`, `404 FILE_NOT_FOUND` on `force=false`).
    - Valid symlinks inside both `/tmp` and `/workspace`: `StatFile` describes
      the symlink itself (`is_symlink=true` / Rust mode `0o120000`) while
      `DownloadFile` returns the target file's bytes.
    - Refusals: `/codewire/run/identity/k8s.jwt`, `/proc/1/environ`,
      path-traversal (`..`) attempts, escape file symlinks, and traversal
      through an escape directory symlink all refused with `400 INVALID_PATH`
      (`InvalidArgument`).
  - **Dev (`4dc3b452df`, 2026-12-07, #7313 — earlier partial walk):** also
    verified `/home/codewire` read/write/mkdir/remove across TypeScript, Python,
    and Go SDKs prior to the post-#7322 `pod-runtime` pin.

## `files-concurrent-and-large`: queued concurrent writes and >100 MiB uploads

- **Entry points:** `files.write` / `files.write_many` and `files.upload` in
  each SDK, over `WriteFiles` and `UploadFilePart`.
- **Driving it:** in each SDK, against `files-a`:
  1. issue 8 concurrent `files.write` (`WriteFiles`) calls targeting distinct
     files under `/tmp/conc/` (`Promise.all` / goroutines / threads);
  2. upload a 110 MiB payload to `/tmp/large-110m.bin` via `files.upload` (or
     `sandbox.files.write`), then verify its SHA-256 via `cw exec sha256sum`.
- **What must be seen:**
  - step 1: all 8 concurrent calls queue cleanly and succeed with zero
    `resource_exhausted` errors; every file holds its expected content;
  - step 2: the 110 MiB file uploads transparently via 64 MiB `UploadFilePart`
    parts with no manual caller-side splitting and matches the local SHA-256.
- **Observed:**
  - **Dev (`ec5523bd55`, `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`, 2026-12-08, #7313):**
    observed across all four SDKs on a fresh `standard` sandbox (Dev smoke
    identity, removed afterwards with 0 leftovers):
    - 8 concurrent `WriteFiles` calls targeting `/tmp/conc-*/` queued cleanly
      with zero `resource_exhausted` errors and verified contents: TypeScript
      `321 ms`, stock Python (with #7344) `328 ms`, Go `300 ms`, Rust `296 ms`
      (plus a 6 MiB `WriteFiles` write under `/tmp` verified via remote
      `sha256sum` in TypeScript).
    - 110 MiB (`115,343,360` bytes) transparent `UploadFilePart` under `/tmp` +
      remote `sha256sum` + `DownloadFile` SHA-256 exact match across all four
      SDKs: TypeScript upload `22.89 s` / download `3.60 s`, Python upload
      `22.88 s` / download `1.54 s`, Go upload `20.43 s` / download `1.58 s`,
      Rust upload `19.66 s` / download `1.69 s`.

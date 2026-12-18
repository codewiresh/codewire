# Local VM to Cloud Export

Exporting a local VM's persistent filesystem state and configuration into a
hosted `standard` cloud Sandbox via `cw export ENV --to cloud` (design:
`private-docs: designs/2026-12-18-local-vm-to-cloud-export.md`). Existing
`cw export ENV` declarative `codewire.yaml` export remains read-only and
unchanged. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-19.

| ID | Status |
| --- | --- |
| `export-local-to-cloud-dry-run` | not yet observed |
| `export-local-to-cloud-linux` | not yet observed |
| `export-local-to-cloud-resume` | not yet observed |
| `export-local-to-cloud-mac` | not yet observed |
| `export-local-to-cloud-refusals` | not yet observed |

## `export-local-to-cloud-dry-run`: pre-flight plan without mutating the source VM

- **Entry points:** `cw export ENV --to cloud --dry-run`.
- **States to exercise:**
  - a running local VM with files in `/workspace`, dotfiles in `/home/codewire`,
    a mounted host folder, and a `local:` credential profile;
  - plain `cw export ENV` before and after to verify backwards compatibility.
- **Driving it:**
  1. `cw export app --to cloud --dry-run`
  2. `cw export app --stdout`
- **Proof:**
  - `--dry-run` reports estimated uncompressed size, included areas, skipped host
    mounts, and `local:` references without stopping the VM or creating any cloud
    environment;
  - `cw export app --stdout` still emits valid declarative `codewire.yaml` with
    no secret values.
- **Observed:** not yet observed.

## `export-local-to-cloud-linux`: stop, capture, upload, hydrate, and boot on Linux x86_64

- **Entry points:** `cw export ENV --to cloud --stop --name NAME`.
- **States to exercise:**
  - a local Linux VM with dirty git checkout in `/workspace`, dotfiles in
    `/home/codewire`, a Codewire-delivered agent sign-in, and a user `~/.ssh/id_ed25519`;
  - `--include-mounts` opt-in for a host-mounted folder.
- **Driving it:**
  1. `cw export app --to cloud --stop --name app-cloud`
  2. `cw --cloud run --in app-cloud --no-tty -- sh -c 'ls -la /workspace && test ! -e ~/.codex/auth.json && test ! -e ~/.claude/.credentials.json && test ! -e ~/.ssh/id_ed25519'`
  3. `cw --local ls`
- **Proof:**
  - `app-cloud` boots on `standard` with `/workspace` and scrubbed `/home/codewire`
    intact (matching SHA-256 of workspace files);
  - Codewire-delivered logins, daemon sessions, and `~/.ssh/id_*` private keys
    are absent in `app-cloud`;
  - `app-cloud` has a brand-new environment ID and SSH host key;
  - local VM `app` remains intact and stopped.
- **Observed:** not yet observed.

## `export-local-to-cloud-resume`: interrupted upload resumes at exact byte offset

- **Entry points:** `cw export ENV --to cloud` interrupted mid-upload and re-run.
- **States to exercise:**
  - kill `cw` during `UploadImportPart`, then re-run the same command;
  - abandon an import and confirm Temporal idle timeout cleans up the hold
    Sandbox and PVC.
- **Driving it:**
  1. Start `cw export app --to cloud --name app-resume`, interrupt with SIGINT
     after >= 1 part uploads.
  2. Re-run `cw export app --to cloud --name app-resume`.
- **Proof:**
  - `GetImportStatus` resumes from the exact received byte offset without
    creating a second cloud environment (`cw --cloud ls` shows one `app-resume`);
  - completed environment matches source workspace checksums.
- **Observed:** not yet observed.

## `export-local-to-cloud-mac`: Apple Silicon arm64 local VM to x86_64 cloud Sandbox

- **Entry points:** `cw export ENV --to cloud` on macOS Apple Silicon (`vz`).
- **States to exercise:**
  - default export on `arm64` -> `x86_64` transfers `/workspace` only and warns
    about cross-architecture binaries;
  - explicit `--include-home` transfers scrubbed `/home/codewire` with warning.
- **Driving it:**
  1. `cw export mac-app --to cloud --stop --name mac-app-cloud`
  2. `cw --cloud run --in mac-app-cloud --no-tty -- uname -m`
- **Proof:**
  - `mac-app-cloud` runs `x86_64` with `/workspace` files intact and no `arm64`
    binary breakage.
- **Observed:** not yet observed.

## `export-local-to-cloud-refusals`: fail-closed boundaries and flag conflicts

- **Entry points:** `cw export` CLI and `EnvironmentImportService`.
- **States to exercise:**
  - running local VM without `--stop` is refused before capture;
  - `--to cloud` combined with `--file`, `--stdout`, or `--force` is refused by
    argument parsing;
  - `--to local` or targeting a cloud source is refused cleanly;
  - `--isolation confidential` is refused at admission;
  - archive exceeding destination disk cap (`floor(disk_gb * 0.85)`), decompression
    bomb, path traversal (`..`), escaping symlink, or setuid/device entry fails
    closed inside the VM before releasing import hold.
- **Observed:** not yet observed.

# Moving Environments Between Hosts (`cw move`)

Moving a local VM's persistent filesystem state and configuration into a
hosted `standard` cloud Sandbox via `cw move ENV --to cloud` (design:
`private-docs: designs/2026-12-18-local-vm-to-cloud-export.md`). The `--to`
target model supports moving between hosts generally (`--to cloud`,
`--to local`, `--to host:<NAME>`), with local-to-cloud shipped first. Existing
`cw export ENV` declarative `codewire.yaml` export remains read-only and
unchanged. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-19.

| ID | Status |
| --- | --- |
| `move-local-to-cloud-dry-run` | not yet observed |
| `move-local-to-cloud-linux` | not yet observed |
| `move-local-to-cloud-resume` | not yet observed |
| `move-local-to-cloud-mac` | not yet observed |
| `move-local-to-cloud-refusals` | not yet observed |

## `move-local-to-cloud-dry-run`: pre-flight plan without mutating the source VM

- **Entry points:** `cw move ENV --to cloud --dry-run`.
- **States to exercise:**
  - a running local VM with files in `/workspace`, dotfiles in `/home/codewire`,
    a mounted host folder, and a `local:` credential profile;
  - plain `cw export ENV` before and after to verify declarative export is
    unchanged.
- **Driving it:**
  1. `cw move app --to cloud --dry-run`
  2. `cw export app --stdout`
- **Proof:**
  - `--dry-run` reports included areas (O1 arch-aware default), O2 SSH private
    key exclusion, skipped host mounts, and `local:` references without stopping
    the VM or creating any cloud environment;
  - `cw export app --stdout` still emits valid declarative `codewire.yaml` with
    no secret values.
- **Observed:** not yet observed.

## `move-local-to-cloud-linux`: stop, capture, upload, hydrate, and boot on Linux x86_64

- **Entry points:** `cw move ENV --to cloud --stop --name NAME`.
- **States to exercise:**
  - a local Linux VM with dirty git checkout in `/workspace`, dotfiles in
    `/home/codewire`, a Codewire-delivered agent sign-in, and a user `~/.ssh/id_ed25519`;
  - `--include-mounts` opt-in for a host-mounted folder.
- **Driving it:**
  1. `cw move app --to cloud --stop --name app-cloud`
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

## `move-local-to-cloud-resume`: interrupted upload resumes at exact byte offset

- **Entry points:** `cw move ENV --to cloud` interrupted mid-upload and re-run.
- **States to exercise:**
  - kill `cw` during `UploadImportPart`, then re-run the same command;
  - abandon an import and confirm idle timeout cleans up the hold Sandbox and PVC.
- **Driving it:**
  1. Start `cw move app --to cloud --name app-resume`, interrupt with SIGINT
     after >= 1 part uploads.
  2. Re-run `cw move app --to cloud --name app-resume`.
- **Proof:**
  - `GetImportStatus` resumes from the exact received byte offset without
    creating a second cloud environment (`cw --cloud ls` shows one `app-resume`);
  - completed environment matches source workspace checksums.
- **Observed:** not yet observed.

## `move-local-to-cloud-mac`: Apple Silicon arm64 local VM to x86_64 cloud Sandbox

- **Entry points:** `cw move ENV --to cloud` on macOS Apple Silicon (`vz`).
- **States to exercise:**
  - default move on `arm64` -> `x86_64` transfers `/workspace` only (O1) and
    warns about cross-architecture binaries;
  - explicit `--include-home` transfers scrubbed `/home/codewire` with warning.
- **Driving it:**
  1. `cw move mac-app --to cloud --stop --name mac-app-cloud`
  2. `cw --cloud run --in mac-app-cloud --no-tty -- uname -m`
- **Proof:**
  - `mac-app-cloud` runs `x86_64` with `/workspace` files intact and no `arm64`
    binary breakage.
- **Observed:** not yet observed.

## `move-local-to-cloud-refusals`: fail-closed boundaries and target validation

- **Entry points:** `cw move` CLI and `EnvironmentImportService`.
- **States to exercise:**
  - running local VM without `--stop` is refused before capture;
  - `--to local` and `--to host:<NAME>` fail fast in v1 with clear unsupported
    messages;
  - `--include-home` combined with `--no-include-home` is refused by argument
    parsing;
  - `--isolation confidential` is refused at admission;
  - archive exceeding destination disk cap (`floor(disk_gb * 0.85)`), decompression
    bomb, path traversal (`..`), escaping symlink, or setuid/device entry fails
    closed inside the VM before releasing import hold.
- **Observed:** not yet observed.

---
title: Update and roll back
description: Upgrade cw from signed releases, roll back to any previous version without re-downloading, and move local VMs onto the new runtime.
updated: 2026-12-16
weight: 7
---

A managed `cw` (installed via `get.codewire.sh`) upgrades itself from signed releases and retains every previous version so rollbacks download nothing.

```sh
cw upgrade                       # interactive checklist (CLI + optional VM restart)
cw upgrade --cli                 # non-interactive CLI upgrade (refuses downgrade)
cw upgrade --version v0.4.19     # install a specific signed release
cw upgrade rollback              # switch back to the previous version
cw upgrade status --json
```

- **Homebrew / Nix:** update with `brew upgrade codewire` or `nix profile upgrade codewire` ([Install with Nix](@/install.md#install-with-nix)). `cw upgrade --vms` still works.
- **Windows:** `cw upgrade status` checks for updates; re-run `irm https://codewire.sh/install.ps1 | iex` (or pass `-Version vX.Y.Z`) to update ([Install on Windows](@/install.md#install-on-windows)). Update WSL2 `cw` with `wsl -- cw upgrade`.

## Local VMs across an upgrade

`cw upgrade` never stops running local VMs unless you ask it to. Running VMs stay on the previous supervisor (`ls`, `shell`, `run`, `logs`, `stop`, `rm`, and ports keep working), while creating, starting, or resizing VMs requires moving to the new supervisor:

```sh
cw upgrade --vms                 # restart running local VMs onto the new cw
cw upgrade --cli --vms           # upgrade CLI and restart VMs in one step
```

Or stop all local VMs manually; the next `cw create` / `cw start` switches over automatically. After a rollback, run `cw setup --local` to restore the previous VM runtime.

## FAQ

**Does `cw upgrade` stop my local VMs?** Only if you check the restart option in `cw upgrade` or pass `--vms`.

**What's the difference between `cw upgrade` and `cw update`?** `cw upgrade` updates the `cw` CLI binary; `cw update ENV` changes an environment's profile, secrets, or startup script.

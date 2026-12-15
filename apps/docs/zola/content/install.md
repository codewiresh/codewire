---
title: Install and sign in
description: Install cw on Linux, macOS, or Windows, set up local VMs or sign in, and uninstall.
updated: 2026-12-15
weight: 6
aliases: ["/guides/update"]
---

Install `cw` on Linux, macOS, or Windows, then run `cw setup` (hosted) or `cw setup --local` (local VMs, no account).

## Install

On Linux and macOS (recommended; verifies SHA-256 checksums and enables `cw upgrade`):

```sh
curl -fsSL https://get.codewire.sh | sh
```

Pass `--prefix` or `--version` after `sh -s --`:

```sh
curl -fsSL https://get.codewire.sh | sh -s -- --prefix ~/tools
curl -fsSL https://get.codewire.sh | sh -s -- --version v0.4.19
```

Installs into `/usr/local/bin` when writable, otherwise `~/.local/bin`.

### Install with Homebrew

Verified on Linux; macOS is not yet observed working. Updated via `brew upgrade codewire` (not `cw upgrade`):

```sh
brew trust codewiresh/codewire                 # once: trust the tap
brew install codewiresh/codewire/codewire
```

### Install with Nix

Works on Linux (x86_64/arm64, including NixOS) and macOS. Updated via `nix profile upgrade codewire` (not `cw upgrade`):

```sh
nix run github:codewiresh/codewire -- version     # run without installing
nix profile install github:codewiresh/codewire    # install to profile
```

### Install on Windows

In PowerShell 5.1 or PowerShell 7 (`cw` on Windows is not yet observed working on a Windows machine):

```powershell
irm https://codewire.sh/install.ps1 | iex
```

{% details(title="Windows installer options, WinGet and Scoop") %}
Installs `cw.exe` into `%LOCALAPPDATA%\Programs\Codewire\bin` (verified against `SHA256SUMS.windows`) and adds it to your user `PATH` unless `-NoModifyPath` is passed.

Custom directory or version:

```powershell
$env:CW_INSTALL_DIR = "$HOME\tools\bin"; $env:CW_INSTALL_VERSION = "v0.4.19"; irm https://codewire.sh/install.ps1 | iex
& ([scriptblock]::Create((irm https://codewire.sh/install.ps1))) -Version v0.4.19 -InstallDir "$HOME\tools\bin"
```

Releases also generate WinGet (`Codewire.cw`) and Scoop (`cw.json`) manifests as CI artifacts for local manifest installs (`winget install --manifest <dir>`, `scoop install <dir>\scoop\cw.json`). They are not published to upstream WinGet or Scoop buckets yet.
{% end %}

### Shell completion

```sh
cw completion --install          # zsh, bash or fish, from $SHELL
eval "$(cw completion zsh)"      # or generate manually
```

Tab completion asks `cw` dynamically as you press Tab, so it completes commands, flags and names:

- **Environments** (`ENV` and `--in`, local and cloud, following `--local` and `--cloud`)
- **Sessions** (`--session` on `attach`, `msg`, `logs`, `steer`, `interrupt` and session lifecycle commands)
- **Credentials and credential profiles** (`cw credentials …`, `--profile`)
- **Network policies** (`cw policy …`, `--policy`)
- **Mesh networks and nodes** (`cw network …`)
- **Presets** (`--preset`, `cw preset info`)
- **Snapshots and VM checkpoints** (`cw snapshot …`, `cw checkpoint …`, `--snapshot`, `--checkpoint`)
- **Organizations** (`--org`, `cw org …`)

Completion offers names only (never secret values), never starts a stopped VM or prompts to sign in, and stays bounded so it never hangs your shell. Run `cw doctor` to verify completion is installed and matches your `cw` version.

## Sign in and set up

```sh
cw setup --local    # local VMs only (downloads VM runtime + SSH config, no account)
cw setup            # also signs in via browser and picks a default organization
```

Use `cw login`, `cw whoami`, and `cw logout` to manage your session. For scripts and CI, use an [API key](@/organizations/api-keys.md).

## Update

On Linux and macOS, run `cw upgrade` (or `cw upgrade rollback`). On Windows, re-run the PowerShell installer. See [Update and roll back](@/update.md).

## System requirements

`cw` runs on Linux (x86_64, arm64), macOS (Apple Silicon, Intel), and Windows (x86_64, and Arm via x64 emulation). Hosted sandboxes need nothing else.

For **local VMs**, `cw setup --local` checks every requirement and prints exact fixes:

- **macOS:** Apple Silicon on macOS 26 or later. Everything else is bundled.
- **Linux (x86_64):** Linux 6.2+ with Landlock, KVM (`/dev/kvm` accessible by your user, not root), `vhost_vsock`, `e2fsprogs`, `git` at `/usr/bin/git` (for clones), and an unlocked Secret Service (GNOME Keyring / KWallet) for local secrets.
- **Windows:** Hosted `--cloud` runs natively in `cw.exe`. Local `--local` delegates to Linux `cw` inside WSL2.

{% details(title="Windows WSL2 requirements for local VMs") %}
- WSL2 with an x86_64 Linux distro (`wsl --install`, `wsl --update` for Linux 6.2+ with Landlock).
- Hardware virtualization enabled in firmware and `nestedVirtualization=true` under `[wsl2]` in `%USERPROFILE%\.wslconfig` (then `wsl --shutdown`).
- Linux `cw` and the Linux requirements above installed inside WSL2 (`CW_WSL_DISTRO` picks a non-default distro).
{% end %}

## Uninstall

1. Remove environments you no longer need (`cw ls`, then `cw rm NAME`). Hosted sandboxes keep billing until removed.
2. Remove the managed SSH block: `cw setup ssh remove`.
3. Remove `cw` and its local state:

{% tabs(labels=["Linux / macOS", "Windows (PowerShell)"]) %}
```sh
rm -f ~/.local/bin/cw                 # or /usr/local/bin/cw, or brew uninstall codewire
rm -rf ~/.local/share/codewire ~/.cache/codewire ~/.codewire ~/.config/cw
```
<!-- tab -->
```powershell
Remove-Item -Recurse -Force `
  "$env:LOCALAPPDATA\Programs\Codewire", `
  "$env:USERPROFILE\.config\cw", `
  "$env:USERPROFILE\.codewire" `
  -ErrorAction SilentlyContinue
```

Remove `%LOCALAPPDATA%\Programs\Codewire\bin` from your user `PATH`, and run the Linux cleanup inside WSL2 if you used `--local`.
{% end %}

Also remove any Codewire entries from your Secret Service (Linux) or Keychain (macOS). Your organization and hosted data stay until an owner deletes them ([Account and organization](@/organizations/_index.md)).

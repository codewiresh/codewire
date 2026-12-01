---
title: Install and sign in
description: Install cw, sign in, check what your machine needs for local VMs, and uninstall.
updated: 2026-12-01
weight: 6
aliases: ["/guides/update"]
---

## Install

On Linux and macOS:

```sh
curl -fsSL https://get.codewire.sh | sh
```

```text
==> Installed cw v0.4.19 to /home/user/.local/bin/cw
```

`get.codewire.sh` redirects to the installer at `https://codewire.sh/install.sh`,
which you can also fetch directly. The installer needs only a POSIX shell,
`curl` and a SHA-256 tool. It downloads the stable release for your platform
(Linux x86_64 and arm64, macOS Apple Silicon and Intel), checks it against the
release's `SHA256SUMS`, and installs it as a managed `cw`: in
`/usr/local/bin` when you can write to it, otherwise in `~/.local/bin`. A
`NOTE` line names the directory to add to your `PATH` when it is missing.
Pass options after `sh -s --`:

```sh
curl -fsSL https://get.codewire.sh | sh -s -- --prefix ~/tools   # into ~/tools/bin
curl -fsSL https://get.codewire.sh | sh -s -- --version v0.4.19  # an exact release
```

### Install on Windows

In Windows PowerShell 5.1 or PowerShell 7 (`cw` on Windows is not yet observed
working on a Windows machine):

```powershell
irm https://codewire.sh/install.ps1 | iex
```

```text
==> Installed cw v0.4.19 to C:\Users\user\AppData\Local\Programs\Codewire\bin\cw.exe
    Added C:\Users\user\AppData\Local\Programs\Codewire\bin to your user PATH; open a new terminal to use cw by name.
```

The installer needs only stock PowerShell 5.1 or later. It downloads the stable
`cw-<version>-windows-amd64.zip` archive from `releases.codewire.sh` (used on
x86_64 and, under x64 emulation, on Windows on Arm), verifies its SHA-256
digest against the release's `SHA256SUMS.windows` on `releases.codewire.sh`,
installs `cw.exe` into `%LOCALAPPDATA%\Programs\Codewire\bin\cw.exe` by default,
and adds that directory to your user `PATH` unless `-NoModifyPath` is passed.
With `irm | iex`, set `$env:CW_INSTALL_DIR` or `$env:CW_INSTALL_VERSION`, or
invoke the script block with parameters:

```powershell
$env:CW_INSTALL_DIR = "$HOME\tools\bin"; $env:CW_INSTALL_VERSION = "v0.4.19"; irm https://codewire.sh/install.ps1 | iex
& ([scriptblock]::Create((irm https://codewire.sh/install.ps1))) -Version v0.4.19 -InstallDir "$HOME\tools\bin"
```

Each release also generates WinGet (`Codewire.cw`) and Scoop (`cw.json`)
manifests as a release CI artifact, bound to the same archive SHA-256 digest,
for local manifest installs (`winget install --manifest <dir>` and
`scoop install <dir>\scoop\cw.json`). Neither manifest is published to the
upstream WinGet community repository (`microsoft/winget-pkgs`) or to a public
Scoop bucket yet, so `winget install Codewire.cw` and `scoop install cw` do not
work from upstream repositories yet, and local manifest installs on Windows are
not yet observed working.

### Install with Homebrew

Homebrew installs the same released `cw` from the Codewire tap, checked
against the release's digest. We have tried it on Linux; on macOS it is not
yet observed working:

```sh
brew trust codewiresh/codewire                 # once: let Homebrew load the tap
brew install codewiresh/codewire/codewire
```

Homebrew 7 loads formulae only from taps you trust, hence `brew trust`. A
`cw` installed this way is updated by Homebrew, not `cw upgrade`: run
`brew upgrade codewire`. On a Linux with an older glibc, Homebrew may first
install its own `glibc` and `gcc`; `cw` doesn't need them, and the installer
above installs nothing beside `cw`.

### Install with Nix

With Nix and flakes on, the repository's flake installs the same released
`cw`, checked against the release's digest:

```sh
nix run github:codewiresh/codewire -- version     # run it without installing
nix profile install github:codewiresh/codewire    # put cw on your PATH
```

It works on Linux x86_64 and arm64, NixOS included, and on macOS Apple Silicon
and Intel. A reviewed change moves the flake to each new release, so it can
trail a release until that change lands. A `cw` installed this way is updated
by Nix, not `cw upgrade`: run `nix profile upgrade codewire`, or update the
flake input in your NixOS or Home Manager configuration.

### Shell completion

```sh
cw completion --install          # zsh, bash or fish, from $SHELL
eval "$(cw completion zsh)"      # or generate it yourself
```

Completion offers commands and flags, and the names a command takes:
environments, from the VMs on this computer. A new `cw` may need the script
installed again; `cw doctor` says so.

## Sign in

Local VMs need no account. Hosted sandboxes need a Codewire
[account and organization](@/organizations/account.md); sign in once:

```sh
cw setup --local    # local VMs only: the VM runtime and the SSH config, no account
cw setup            # also signs you in in your browser and picks an organization
```

`cw login` signs in again, `cw whoami` shows who and which server you are
signed in to, and `cw logout` signs out. In scripts and CI, use an
[API key](@/organizations/api-keys.md) instead of a sign-in.

## Update

On Linux and macOS, `cw upgrade` updates `cw` from signed releases and
`cw upgrade rollback` goes back to the previous version. On Windows, re-run
`irm https://codewire.sh/install.ps1 | iex` (or pass `-Version vX.Y.Z`). See
[Update and roll back](@/update.md).

## System requirements

`cw` itself runs on Linux (x86_64 and arm64), macOS (Apple Silicon and Intel),
and Windows (x86_64, plus Windows on Arm running the x64 build under
emulation), and that is all hosted sandboxes need. Local VMs need more;
`cw setup --local`, `cw create --local` and `cw start --local` check these
first and name every unmet one with its fix.

**Linux** (x86_64):

- KVM: Intel VT-x or AMD-V enabled, the `kvm_intel` or `kvm_amd` module
  loaded, and your user able to open `/dev/kvm` (usually the `kvm` group).
- `vhost_vsock` loaded, with `/dev/vhost-vsock` readable and writable by you.
- Linux 6.2 or later with Landlock. Ubuntu 22.04 HWE or 24.04, Debian 13 and
  Fedora work; the Debian 12 and Ubuntu 22.04 GA kernels are too old.
- `e2fsprogs` (`mkfs.ext4`, `e2fsck`, `resize2fs`, `debugfs`).
- `git` at `/usr/bin/git`, only to clone a repository into a VM.
- A Secret Service (GNOME Keyring, KWallet) running and unlocked, for local
  credentials and application secrets.
- Your own user: `cw` refuses to run local VMs as root.

**macOS**: an Apple Silicon Mac on macOS 26 or later. The runtime ships its
own `git` and `e2fsprogs`; nothing else is installed.

**Windows** (x86_64, and Windows on Arm running x64 under emulation; not yet
observed working on a Windows machine):

- Hosted `--cloud` commands (`cw login`, `cw create --cloud`, `cw shell`,
  `cw exec`, and the rest) run natively in `cw.exe` in PowerShell and Windows
  Terminal, with no WSL needed.
- Local VM (`--local`) commands delegate transparently from `cw.exe` to Linux
  `cw` inside WSL2 (`wsl.exe -- cw ...`, translating Windows host paths):
  - WSL2 with a Linux x86_64 distribution (`wsl --install`, and `wsl --update`
    if the WSL2 kernel is older than Linux 6.2 with Landlock).
  - Hardware virtualization (Intel VT-x or AMD-V) enabled in firmware and
    nested virtualization enabled in `%USERPROFILE%\.wslconfig` (`[wsl2]` with
    `nestedVirtualization=true`, followed by `wsl --shutdown`), plus the Linux
    requirements above inside WSL2 (`/dev/kvm`, `e2fsprogs`, `git`).
  - Linux `cw` installed inside the WSL2 distribution
    (`curl -fsSL https://codewire.sh/install.sh | sh`; set `CW_WSL_DISTRO` to
    pick a non-default distribution).

## Uninstall

1. Remove the environments you no longer want. Local VMs: `cw --local ls`,
   then `cw rm NAME`. Hosted sandboxes keep running, and are billed, until you
   remove them with `cw rm NAME` or from the dashboard.
2. Take `cw`'s block out of your SSH config:

   ```sh
   cw setup ssh remove
   ```

3. Delete `cw` and its files:

   On Linux and macOS:

   ```sh
   rm -f ~/.local/bin/cw                 # or /usr/local/bin/cw, or PREFIX/bin/cw
   brew uninstall codewire               # instead, if Homebrew installed it
   rm -rf ~/.local/share/codewire ~/.cache/codewire ~/.codewire ~/.config/cw
   ```

   On Windows (PowerShell):

   ```powershell
   Remove-Item -Recurse -Force `
     "$env:LOCALAPPDATA\Programs\Codewire", `
     "$env:USERPROFILE\.config\cw", `
     "$env:USERPROFILE\.codewire" `
     -ErrorAction SilentlyContinue
   $bin = "$env:LOCALAPPDATA\Programs\Codewire\bin"
   $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
   if ($userPath) {
     $kept = ($userPath -split ';') | Where-Object { $_ -and ($_.TrimEnd('\') -ine $bin.TrimEnd('\')) }
     [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
   }
   ```

   If you passed a custom `-InstallDir` to `install.ps1`, delete `cw.exe` from
   that directory and remove it from your user `PATH` instead; if you also
   installed Linux `cw` inside WSL2 for `--local` VMs, run the Linux cleanup
   steps inside WSL2 as well.

Local credentials keep their secret material in the Secret Service (Linux)
or the Keychain (macOS); remove the Codewire entries there too. Your
organization and its hosted data stay until an owner deletes them; see
[Account and organization](@/organizations/account.md).

---
title: Images & presets
description: The default Codewire workspace image (Ubuntu 24.04 + systemd + toolchains + Docker + agents), warm snapshots, and org-shared presets for cloud sandboxes.
updated: 2026-12-28
weight: 3
aliases: ["/guides/presets", "/environments/workspace-image"]
---

Every environment starts from the default Codewire **workspace image** (`--image workspace`) unless you pick another OCI image or an org-shared **preset**.

## The workspace image

You work as `codewire` (UID 1000) in `/workspace` with `systemd` as PID 1 and passwordless `sudo` (on custom non-systemd local VMs, `--no-docker` disables `sudo`):

| Category | Preinstalled |
| --- | --- |
| **System** | Ubuntu 24.04 LTS, `systemd` (PID 1 + `systemctl --user`), `build-essential`, `curl`, `jq`, `tmux`, `vim`, `rsync`, `strace`, `gdb`, `psql` |
| **Languages** | Node.js 22 (`npm`, `pnpm`, `yarn`, `bun`), Python 3.12 (`uv`, `poetry`, `pipx`), Go 1.27, Rust (`cargo`, `rustfmt`, `clippy`) |
| **Containers & Git** | Docker Engine + Buildx + Compose ([Docker inside](@/environments/docker.md)), `git`, GitHub CLI (`gh`), Forgejo CLI (`fj`) |
| **Coding agents** | Claude Code (`claude`), Codex (`codex`), Gemini CLI (`gemini`), Amp (`amp`), Aider (`aider`) |

Add extra tools per environment (`sudo apt-get install`), per repo (`install_command` in [`codewire.yaml`](@/environments/codewire-yaml.md)), or across your org (a preset below).

## Warm builds with snapshots

New environments start with empty compiler caches. Build once, snapshot the disk, and boot future cloud sandboxes already warm:

```sh
cw stop app
cw --cloud snapshot create app --name app-built
cw --cloud create --snapshot app-built
```

Snapshots keep `/workspace` and `/home/codewire` (including Cargo, npm, and Go caches). Remove personal tokens or `.env` files before snapshotting; Codewire-delivered sign-ins are cleared automatically ([Snapshots](@/reference/cli/environments.md#cloud-snapshots)).

## Org-shared presets (cloud)

A **preset** saves an image, install/startup commands, default CPU/RAM/disk, and TTL once for your whole organization, like a server-side `codewire.yaml` shown in `cw create --preset` and the dashboard's **Create Sandbox** form:

```sh
cw preset create team-web --name 'Team web' --image workspace \
  --install 'sudo apt-get update && sudo apt-get install -y redis-tools' \
  --memory 16384 --ttl 4h --description 'Workspace image with redis-cli, 16 GiB'

cw create --name ana-web --preset team-web --repo https://github.com/octocat/Hello-World
```

```sh
cw preset list                     # list org presets
cw preset info team-web            # inspect pinned image digest and defaults
cw preset rm PRESET_ID             # delete by ID (refused while sandboxes use it)
```

Custom images pin to their digest on creation (`workspace` always tracks the current release). Use `--save-preset NAME` on `cw create` to save flags as a preset, or `--write-preset` to write `./codewire.yaml`.

{% details(title="Claude Code image defaults & Amp orb preset recipe") %}
- **Claude Code defaults:** `CLAUDE_CODE_NO_FLICKER=1` enables fullscreen TUI (`unset CLAUDE_CODE_NO_FLICKER` restores inline). `/workspace` and Git repos up to 3 levels deep are auto-trusted in `~/.claude.json` on start.
- **Amp self-hosted orbs:** use a `--startup` script to create UID/GID 1100 `user` with `/home/user` symlinked into `/workspace/.amp-orb/home`, `NOPASSWD:ALL` in `/etc/sudoers.d/90-amp-orb`, and `/usr/local/bin/amp -> /opt/codewire/agents/npm/bin/amp`. Pass `ORB_TOKEN` per run, never in the preset or disk. See [Self-hosted Amp Orbs on Codewire](@/agents/amp.md#self-hosted-amp-orbs-on-codewire) for the full preset and dispatch walkthrough.
{% end %}

## Android CI preset (nested KVM) {#android-ci-preset-nested-kvm}

Organizations with nested KVM enabled expose `/dev/kvm` (`0666`) directly to the default `codewire` user (UID 1000), allowing hardware-accelerated Android Emulator runs (`-accel on`) inside cloud sandboxes without `/dev/vhost-net`.

### 1. Create the versioned `android-15-ci` preset

Pin the Android command-line tools revision, API 35 platform, build-tools `35.0.0`, `system-images;android-35;google_apis;x86_64`, and OpenJDK 17, and place the Gradle cache under `/workspace/.gradle` so warm dependencies survive stops and disk snapshots:

```sh
cat > android-15-install.sh <<'SCRIPT'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq openjdk-17-jdk-headless unzip curl ca-certificates \
  libpulse0 libgl1 libnss3 libxcomposite1 libxcursor1 libxi6 libxtst6 libxcb-cursor0

export ANDROID_SDK_ROOT="$HOME/android-sdk"
export ANDROID_AVD_HOME="$HOME/.android/avd"
export GRADLE_USER_HOME=/workspace/.gradle
mkdir -p "$ANDROID_SDK_ROOT/cmdline-tools" "$ANDROID_AVD_HOME" "$GRADLE_USER_HOME"

if [ ! -x "$ANDROID_SDK_ROOT/cmdline-tools/latest/bin/sdkmanager" ]; then
  curl -fsSL https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip \
    -o /tmp/cmdline-tools.zip
  unzip -q /tmp/cmdline-tools.zip -d "$ANDROID_SDK_ROOT/cmdline-tools"
  mv "$ANDROID_SDK_ROOT/cmdline-tools/cmdline-tools" "$ANDROID_SDK_ROOT/cmdline-tools/latest"
  rm -f /tmp/cmdline-tools.zip
fi

export PATH="$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$ANDROID_SDK_ROOT/emulator:$ANDROID_SDK_ROOT/platform-tools:$PATH"
yes | sdkmanager --licenses >/dev/null || true
sdkmanager --install \
  "platform-tools" \
  "emulator" \
  "platforms;android-35" \
  "build-tools;35.0.0" \
  "system-images;android-35;google_apis;x86_64"

echo "no" | avdmanager create avd --force \
  -n android35_ci \
  -k "system-images;android-35;google_apis;x86_64" \
  --device "pixel_6"
SCRIPT

cw preset create android-15-ci --name 'Android 15 CI' --image workspace \
  --install "$(cat android-15-install.sh)" \
  --cpu 4 --memory 16384 --disk 60 --ttl 2h \
  --description 'Pinned Android 15 (API 35) SDK, emulator, JDK 17, and warm Gradle cache layout'
```

You can also check the equivalent declarative [`benchmarks/android-kvm/codewire.yaml`](https://github.com/codewiresh/codewire/blob/main/benchmarks/android-kvm/codewire.yaml) into your repository.

### 2. Warm Gradle caches & fan out concurrent PR runs

Build your base sandbox once, warm Gradle dependencies under `/workspace/.gradle` (plus a first AVD boot so userdata is initialized), stop it, and capture a reusable disk snapshot. Each incoming PR then boots an isolated clone in a few seconds:

```sh
# 1. Seed the warm base sandbox once (for example on main)
cw create --cloud --name android-base --preset android-15-ci --no-profile --ttl 2h --yes
cw --cloud exec --in android-base -- su - codewire -c 'GRADLE_USER_HOME=/workspace/.gradle ./gradlew testDebugUnitTest --no-daemon'
cw stop android-base
cw --cloud snapshot create android-base --name android-15-warm

# 2. Fan out two isolated PR sandboxes concurrently from the warm snapshot
cw create --cloud --name pr-101 --snapshot android-15-warm --cpu 4 --memory 16GB --disk 60GB --no-file --no-profile --ttl 30m --yes &
cw create --cloud --name pr-102 --snapshot android-15-warm --cpu 4 --memory 16GB --disk 60GB --no-file --no-profile --ttl 30m --yes &
wait

# Resetting or wiping the AVD and /workspace/.gradle in pr-101 never affects pr-102.
```

See the [Android 15 Emulator nested KVM benchmark](@/benchmarks/_index.md#android-15-emulator-nested-kvm-benchmark) for `-accel on` vs `-accel off` timings, per-run compute cost, and concurrent PR isolation results.

### 3. State persistence matrix

| Mechanism | Command | `/workspace` & Gradle cache | `/home/codewire` (SDK & AVD userdata) | Running processes & guest RAM | Nested KVM (`nested=on`) support | Best fit for Android CI |
| --- | --- | --- | --- | --- | --- | --- |
| **Disk snapshot** | `cw stop` + `cw --cloud snapshot create` + `cw create --snapshot` | **Preserved** (CoW clone per sandbox) | **Preserved** (CoW clone per sandbox) | Cleared (fresh boot) | **Supported** | Warm SDK, AVD userdata, and `/workspace/.gradle` fan-out across concurrent PRs |
| **Live checkpoint** | `cw --cloud checkpoint save` / `restore` | **Preserved** (in-place revert) | **Preserved** (in-place revert) | **Preserved** (memory + devices) | **Disabled** (fails closed on `nested=on`) | Non-nested JVM / Gradle unit-test sandboxes that revert state between trials |
| **Live fork** | `cw --cloud fork --count N` | **Preserved** (independent copy per fork) | **Preserved** (independent copy per fork) | **Preserved** (cloned live memory + processes) | **Disabled** (fails closed on `nested=on`) | Non-nested Gradle daemon / build-cache fan-out without an emulator |

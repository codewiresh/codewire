---
title: Troubleshooting
description: Diagnose and recover cloud sandboxes and local VMs with cw info, cw doctor, cw logs, and cw daemon repair.
updated: 2026-12-20
weight: 6
aliases: ["/guides/troubleshoot-local-vms", "/reference/troubleshooting-hosted"]
---

Start with the built-in diagnostics:

```sh
cw info ENV                  # current state and error code
cw doctor                    # CLI, server, org, SSH config (add `local` for VM leftovers)
cw daemon status ENV         # inspect daemon inside a running environment
cw daemon repair ENV         # reconcile daemon without recreating the environment
```

{% tabs(labels=["Cloud sandbox", "Local VM"]) %}
### Create, start, or setup fails

- **Inspect setup:** `cw logs ENV --setup --follow` shows cloning, `install_command`, and `startup_script`. If setup hangs in `pending`, make sure `startup_script` backgrounds servers with `setsid ... > /tmp/dev.log 2>&1 < /dev/null &` ([`codewire.yaml`](@/environments/codewire-yaml.md)).
- **Quota / rate limits:** `quota_exceeded` (stop or remove a running sandbox), `resource_limit_exceeded` (choose smaller CPU/RAM), `rate_limited` (max 10 creates/starts per minute).
- **Private repo clone fails:** check the [Codewire GitHub App](@/access/git.md) repository selection.
- **Stuck in `error`:** run `cw daemon repair ENV`, or `cw stop ENV && cw start ENV`; `cw prune` removes stuck sandboxes.

### SSH, VS Code, or preview URL won't connect

- **Check transport:** `cw doctor tailnet ENV` shows whether you got direct UDP, relay, DERP, or WebSocket fallback. Make sure the sandbox is `running`, and re-run `cw setup ssh` if `cw shell` works but `ssh` fails.
- **Preview URL silent:** confirm something is listening (`cw run --in ENV -- ss -ltn`), check `cw logs ENV --session NAME`, and sign in for `creator` / `org_members` previews.
- **Managed conversation won't resume:** conversations cannot resume if credentials/secrets changed, the working directory disappeared, or it is a child worker (resume the parent). Start a new one with `cw run --agent` ([Messages & orchestration](@/agents/run.md#after-a-hosted-sandbox-stops-and-starts)).
<!-- tab -->
### Host requirements & runtime

- **`this host cannot run local VMs yet`:** run the exact fix printed (`usermod -aG kvm` + re-login, `modprobe vhost_vsock`, Linux 6.2+ kernel, `e2fsprogs`). See [Install & system requirements](@/install.md#system-requirements).
- **`this cw needs its local VM runtime`:** run `cw setup --local`. With an application firewall, allow `cw` (`~/.local/share/codewire/cli/versions/`) to reach `releases.codewire.sh`, `ghcr.io`, and `pkg-containers.githubusercontent.com`.
- **`your local VMs ... still run on the cw you updated from`:** run `cw upgrade --vms` or stop them ([Update](@/update.md)).
- **`Local VMs aren't available on Linux arm64 yet`:** local VMs require Linux x86_64 or Apple Silicon macOS 26+. Use cloud sandboxes elsewhere.

### Common local VM errors

| Error | Fix |
| --- | --- |
| `managed VM agents require a selected credential profile` | Attach a profile with `codex`/`openai` or `anthropic` (`cw update ENV --profile NAME`). |
| Secret Service unreachable | Start/unlock GNOME Keyring or KWallet (and a D-Bus session bus on headless Linux). |
| `create_registry_platform` (macOS) | Image lacks `linux/arm64`; pass another `--image`. |
| `create_guest_docker_tooling_missing` | Image lacks Docker tooling; pass `--no-docker`. |
| `create_guest_workspace_failed` | `install_command` or `startup_script` exited non-zero; inspect the last 64 KiB locally with `cw logs ENV --setup` (stored mode `0600` under `~/.codewire/native-v1/engine.noindex/setup-logs/`). |
| `start_direct_share_changed` | Mounted host folder moved/deleted while stopped; move it back or recreate with `cw rm --local NAME`. |

Failed local creates leave no VM behind (downloaded image layers stay cached for retries; inspect leftovers with `cw doctor local`).
{% end %}

Still stuck? Email `hello@codewire.sh` with the environment name and output of `cw doctor` and `cw info ENV`.

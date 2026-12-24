<div align="center">

<a href="https://codewire.sh">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/readme-wordmark-light.svg" />
    <img alt="Codewire" src="docs/assets/readme-wordmark-light.svg" height="40" />
  </picture>
</a>

<p>
  <strong>Infrastructure for AI agents and their humans.</strong>
</p>

<p>
  Isolated Linux microVMs on your machine, on your own servers, or in the cloud, driven by one CLI and SDK.
  Provider credentials stay in the host proxy and never enter the VM.
  Open source under AGPL-3.0-only.
</p>

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0_(MIT_SDKs)-1f2328?style=flat-square" alt="License: AGPL-3.0 (MIT SDKs)" /></a>
  <a href="https://codewire.sh/docs/install"><img src="https://img.shields.io/badge/Local_VMs-Linux_KVM_%7C_macOS_Apple_Silicon-1f2328?style=flat-square" alt="Local VMs: Linux KVM and Apple Silicon macOS" /></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Runtime-Cloud_Hypervisor_%7C_SEV--SNP-1f2328?style=flat-square" alt="Runtime: Cloud Hypervisor and AMD SEV-SNP" /></a>
  <a href="https://codewire.sh/docs"><img src="https://img.shields.io/badge/Docs-codewire.sh%2Fdocs-0969da?style=flat-square" alt="Documentation" /></a>
</p>

<p>
  <a href="#30-second-quickstart">Quickstart</a> ·
  <a href="#sdk-quickstart">SDKs</a> ·
  <a href="#credential-proxy">Credential proxy</a> ·
  <a href="#why-a-microvm-for-every-environment">Why microVMs</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#self-hosting-vs-codewire-cloud">Self-host vs Cloud</a> ·
  <a href="#everyday-commands">Commands</a> ·
  <a href="https://codewire.sh/docs">Docs</a>
</p>

</div>

## 30-second quickstart

Install `cw` on Linux or macOS (verifies SHA-256 checksums; `cw upgrade` keeps it current):

```sh
curl -fsSL https://get.codewire.sh | sh
```

Also available via [Homebrew](https://codewire.sh/docs/install#install-with-homebrew) (`brew trust codewiresh/codewire && brew install codewiresh/codewire/codewire`), [Nix](https://codewire.sh/docs/install#install-with-nix) (`nix run github:codewiresh/codewire`), and [Windows PowerShell](https://codewire.sh/docs/install#install-on-windows).

### On your machine (free, no account)

Requires x86_64 Linux with KVM or an Apple Silicon Mac (macOS 26+).

```sh
cw setup --local                              # downloads the pinned VM runtime
cw create --local --name hello --path .       # mounts this folder live inside a Linux microVM
cw run --in hello --name web --detach -- python3 -m http.server 3000
cw ports hello --publish 3000                 # opens http://127.0.0.1:3000
cw rm hello                                   # removes the VM; your folder is untouched
```

[![A terminal running the local VM walk: the VM runtime is installed, a VM is created with the current folder mounted, a server in it is opened on 127.0.0.1 and answers, and the VM is removed](docs/assets/readme-walkthrough-local.svg)](docs/assets/readme-walkthrough-local.svg)

### In the cloud (with credential proxy and private HTTPS previews)

Requires a [Codewire account](https://codewire.sh/signup). Local VMs and cloud sandboxes share the same CLI, daemon, and credential proxy model.

```sh
# 1. Sign in via your browser
cw setup

# 2. Create an SSH key that stays outside the VM
cw credentials --cloud generate ssh --name my-key
cw credentials --cloud --profile work set ssh my-key

# 3. Boot a sandbox with a repository and your credential profile
cw create --cloud --name api --repo https://github.com/codewiresh/example.git --profile work

# 4. Run an agent or server in a durable session (Ctrl-B, d detaches without stopping it)
cw run claude --in api
cw run --cloud --in api --name web --detach -- python3 -m http.server 3000

# 5. Publish any port as a private HTTPS URL
cw ports --cloud api --publish 3000 --label web --access creator
```

<details>
<summary><strong>See the full cloud walkthrough recording</strong></summary>

<br />

[![A terminal running the cloud walkthrough: an SSH key and a secret are added, a sandbox is created, a server in it gets a preview URL, and the sandbox is stopped and removed](docs/assets/readme-walkthrough.svg)](docs/assets/readme-walkthrough.svg)

</details>

## SDK quickstart

Official MIT-licensed SDKs drive the same API against your self-hosted control plane or [codewire.sh](https://codewire.sh):

```sh
pip install codewire          # Python (libs/sdk-python)
npm install @codewire/sdk     # TypeScript / Node.js 22+ (libs/sdk-ts)
go get codewire.sh/sdk-go     # Go (libs/sdk-go)
cargo add codewire            # Rust (crates/codewire)
```

```python
from codewire import Sandbox

with Sandbox.create() as sandbox:
    sandbox.run_code("x = 41")
    result = sandbox.run_code("print('ok')\nx + 1")
    print(result.stdout, result.text)  # "ok\n" "42"
```

```ts
import { Codewire } from "@codewire/sdk";

const client = new Codewire();
const sandbox = await client.sandboxes.create({ image: "workspace" });

try {
  const res = await sandbox.commands.run("uname -sr");
  console.log(res.stdout);
} finally {
  await sandbox.remove();
}
```

## Credential proxy

Codewire's credential proxy keeps real API keys, sign-in tokens, and SSH keys outside the VM boundary. Inside the environment, processes receive only a per-environment `cwp1_` placeholder (or a sign-only `SSH_AUTH_SOCK`). Even if an agent or compromised dependency dumps every environment variable or file, it never sees your real keys.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-proxy-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/readme-proxy-light.svg" />
    <img alt="Codewire credential proxy: the VM holds only cwp1_ placeholders and an SSH signing socket while the proxy outside the VM reads real keys from the protected store and swaps them only on bound HTTPS hosts." src="docs/assets/readme-proxy-light.svg" width="880" />
  </picture>
</p>

- **Scope any secret to an exact domain.** Bind any API key or token to a specific host with `--host` (`cw secrets --cloud --project myapp set STRIPE_KEY --host api.stripe.com`), alongside built-in support for model providers, GitHub, container registries, and SSH keys. Stock CLIs (`claude`, `codex`, `git`, `gh`) work without base-URL overrides.
- **Strict host-bound substitution and redaction.** The proxy swaps a placeholder for the real value only when an outbound HTTPS request matches the bound host (canonical TLS SNI and HTTP `Host` match) and carries that environment's exact placeholder in the expected auth header. Requests to any other domain bypass the proxy untouched, and real keys are redacted from responses.
- **Live rotation and instant revocation.** Rotating (`cw credentials rotate`) or revoking (`cw credentials revoke`) a credential takes effect on the next request without restarting running environments.
- **Use on your host without a VM.** Run any local command, shell, or Docker container behind the exact same proxy and profiles with `cw proxy run`, `cw proxy shell`, or `cw proxy serve --bind container`.

See the [credential proxy guide](https://codewire.sh/docs/secrets/credential-proxy) and [security model](https://codewire.sh/docs/reference/security).

## Why a microVM for every environment

- **Dedicated Linux kernel per environment.** Every cloud sandbox runs a Cloud Hypervisor KVM microVM (and every local VM runs KVM on Linux or Apple Virtualization on macOS). Shared-kernel container escapes cannot cross the hypervisor boundary. Inside the guest you get full Linux: `systemd`, a guest-local Docker daemon (`dind`), and a built-in 1080p browser desktop.
- **Explicit egress policy and OIDC workload identity.** Restrict outbound network access to explicit host allowlists. Mint short-lived ES256 OIDC tokens (`cw identity token`) signed outside the VM so AWS, GCP, Kubernetes, and Vault verify the environment instead of a static key.
- **Suspend, hibernate, checkpoint, and fork.** Pause a VM with memory intact (zero CPU, zero idle billing in the cloud) and wake on the first packet, hibernate memory to disk, save and restore in-place VM checkpoints (`cw checkpoint`), or fork a running VM's memory and disks into parallel sandboxes (`cw fork`).
- **Confidential compute (private alpha).** Opt into AMD SEV-SNP encrypted memory on SNP-capable nodes for workloads that require hardware memory encryption.
- **Durable sessions and private networking.** Every command and coding agent runs inside a session managed by the in-guest daemon. Detach, close your laptop, and reattach later over WireGuard (direct UDP with relay fallback), SSH/VS Code, or private HTTPS preview URLs.

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/readme-architecture-light.svg" />
    <img alt="Codewire architecture: clients connect to the control plane and external credential proxy, which manage hardware-isolated microVMs in the cloud, locally on your machine, or on enrolled hosts." src="docs/assets/readme-architecture-light.svg" width="880" />
  </picture>
</p>

Every Codewire deployment separates **where the control plane runs** (`codewire.sh`, single-machine Docker Compose, or Kubernetes) from **where microVMs run** (cloud sandboxes, local VMs on your laptop, or your own enrolled Linux/Mac hosts via `cw host run`).

<details>
<summary><strong>Repository layout</strong></summary>

| Path | Responsibility | License |
| --- | --- | --- |
| `crates/` | Rust control-plane services (`orchestration`, `idp`, `mesh`, `billing`), `cw` CLI, in-guest daemon, and Cloud Hypervisor VMM | AGPL-3.0-only (`codewire-oidc`: MIT OR Apache-2.0; `codewire` SDK: MIT) |
| `libs/` | Official SDKs (`sdk-python`, `sdk-ts`, `sdk-go`) and examples | MIT |
| `apps/` | Dashboard web UI, Zola documentation site (`codewire.sh/docs`), CLI packaging, and iOS client | AGPL-3.0-only |
| `deployments/` | Self-hosting stacks: Docker Compose (`deployments/compose`), Helm chart (`deployments/helm`), and EKS | AGPL-3.0-only |
| `docs/` & `SPEC.md` | Product specification, architecture, glossary, and self-hosting guides | AGPL-3.0-only |

</details>

## Self-hosting vs. Codewire Cloud

Run the full control plane on one Linux machine with Docker Compose (no Kubernetes cluster, no Stripe account, no dependency on `codewire.sh`):

```sh
git clone https://github.com/codewiresh/codewire.git
cd codewire/deployments/compose
./init
```

Enroll your own Linux KVM or Apple Silicon macOS machines with `cw host run`, or deploy on Kubernetes with [`deployments/helm`](deployments/helm/codewire/README.md). See [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).

| | Local VMs (`cw --local`) | Self-hosted (`deployments/compose` / Helm) | Codewire Cloud ([codewire.sh](https://codewire.sh)) |
| --- | --- | --- | --- |
| **Control plane** | None required | Runs on your server (Docker Compose or Kubernetes) | Managed by Codewire |
| **MicroVM compute** | Your Linux KVM or Apple Silicon Mac | Your enrolled Linux/Mac hosts or Kubernetes KVM nodes | Managed KVM fleet + optional BYO hosts |
| **Credential proxy & egress policy** | Built in (keys stay on your machine) | Built in (keys stay on your control plane) | Built in (keys stay in your Codewire account) |
| **Account & billing** | Free, no account | Free (AGPL-3.0-only) | Per-second compute while running ($0 while suspended or hibernated) |

## Everyday commands

| Command | What it does |
| --- | --- |
| `cw create --name NAME` | Create an environment (`--local` for a VM on this machine, `--cloud` for hosted) |
| `cw run --in NAME -- CMD` | Start a command in a durable session that outlives your terminal |
| `cw run AGENT --in NAME` | Run a [supported coding agent](https://codewire.sh/docs/agents/run) (`claude`, `codex`, etc.) in a session |
| `cw exec --in NAME -- CMD` | Run a command once and wait for its exit code |
| `cw shell NAME` / `cw attach NAME` | Open a shell or reattach to a running session |
| `cw ports NAME --publish PORT` | Publish a port (`127.0.0.1` locally, or a private HTTPS URL in the cloud) |
| `cw proxy run CMD` | Run a local command, shell, or container behind the credential proxy without a VM |
| `cw fork NAME --count N` | Fork a running VM's memory and disks into `N` independent sandboxes |
| `cw checkpoint save\|restore` | Save or restore an in-place VM checkpoint (memory, device state, and disks) |
| `cw snapshot create NAME` | Capture a reusable named snapshot for `cw create --snapshot` |
| `cw stop NAME` / `cw start NAME` / `cw rm NAME` | Stop, resume, or delete an environment |

Run `cw help --all` for the full command list.

## Benchmarks

Every Codewire benchmark harness is reproducible against your own organization and measures real `standard` Cloud Hypervisor KVM microVMs through guest command execution (not just control-plane `200 OK` responses).

- **Reproducible harnesses:** Burst-100 Time to Interactive (TTI), warm snapshot boot, live memory fork (`cw fork`), and in-place VM checkpoint restore in [`codewire.sh/docs/benchmarks`](https://codewire.sh/docs/benchmarks).
- **Independent cross-provider results:** [ComputeSDK benchmarks leaderboard](https://github.com/computesdk/benchmarks).

## Documentation

- **User guide:** [codewire.sh/docs](https://codewire.sh/docs), starting with the [Quickstart](https://codewire.sh/docs/quickstart).
- **For coding agents:** the entire guide as one Markdown file at [llms-full.txt](https://codewire.sh/docs/llms-full.txt).
- **Specification and architecture:** [SPEC.md](SPEC.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/dev/LOCAL-DEV.md](docs/dev/LOCAL-DEV.md).

## Status, security, and license

Codewire is pre-1.0. Breaking changes can land between releases.

- **Security:** Report vulnerabilities as [SECURITY.md](SECURITY.md) describes.
- **Code of conduct:** Contributors follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License:** Codewire is licensed under AGPL-3.0-only. See [LICENSE](LICENSE). Official SDKs (`libs/sdk-python`, `libs/sdk-ts`, `libs/sdk-go`, `crates/codewire`) are licensed under MIT ([LICENSE-MIT](LICENSE-MIT)). `codewire-oidc` is dual-licensed under MIT OR Apache-2.0.

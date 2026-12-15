---
title: Security model
description: What isolates an environment, where secrets and credentials live, and what each placement does not protect.
updated: 2026-12-15
weight: 4
aliases: ["/security", "/environments/isolation-evidence"]
---

Codewire isolates work at three layers: a dedicated VM boundary with its own kernel, a credential proxy that keeps real keys outside the VM, and egress policies that restrict outbound network destinations. This page documents the exact blast radius if an agent installs a compromised package or falls for a prompt injection, including what stays outside the VM and where each boundary stops. For independent supply-chain assessments of the repository, see the [OpenSSF security posture](@/reference/openssf.md).

## At a glance: what an agent inside can and cannot see

| Boundary | Hosted sandbox | Local VM | Trusted host |
| --- | --- | --- | --- |
| **Host kernel & filesystem** | Isolated (own VM kernel) | Isolated (own VM kernel; mounted project only) | Shared (your user account) |
| **Provider keys & OAuth logins** | Outside VM (`cwp1_` placeholders) | Outside VM (host Keychain / keyring) | Your host logins |
| **SSH private keys** | Outside VM (`SSH_AUTH_SOCK` sign-only) | Outside VM (`SSH_AUTH_SOCK` sign-only) | Your host keys |
| **Host-bound app secrets (`--host`)** | Outside VM (swapped on bound HTTPS host) | Outside VM (swapped on bound HTTPS host) | Plain env vars |
| **Plain app secrets** | Readable by processes in VM | Readable by processes in VM | Readable by processes |
| **Outbound network** | Controlled by [egress policy](@/secrets/egress.md) | Controlled by host / egress policy | Full host network |

## Who can access what

| Caller | Scope | Personal profiles? | How access is revoked |
| --- | --- | --- | --- |
| **Org owner / admin** | Manage org members, presets, org secrets, and org sandboxes | Own profiles only | Change role or remove member |
| **Org member** | View org sandboxes; create and operate own sandboxes | Own profiles only | Remove member or revoke `cw share` |
| **Sandbox share (`cw share`)** | `viewer`, `operator`, or `owner` on one named sandbox | No (uses sandbox's attached profile) | `cw share revoke ENV --user ID` |
| **Org API key (`cw_…`)** | Automation / CI in one organization | Never (refused before send) | `cw api-keys revoke` |
| **Process inside the VM** | Project workspace, plain app secrets, and bound proxy placeholders | Never sees raw keys | `cw credentials revoke` (next request) |

## A VM per environment

Containers share the host kernel, so one kernel exploit reaches every
environment on the node. Codewire runs each environment in its own
hardware-virtualized VM with its own kernel.

- **Hosted sandbox**: one VM per environment on the platform. The default
  `standard` runtime profile runs Codewire's Cloud Hypervisor KVM VM runtime
  inside the Pod. A `confidential` profile (AMD SEV-SNP) exists for eligible
  hosts; it is not available on every plan.
- **Local VM**: Cloud Hypervisor on KVM on Linux, Virtualization.framework on
  an Apple Silicon Mac. The host tools `cw` runs are confined with Landlock on
  Linux and run under Seatbelt on macOS.
- **Trusted host session**: no containment. Sessions run as your own user with
  your files, your tools and your network. Codewire only owns process cleanup.

Docker inside a hosted sandbox or a local VM is a daemon inside that VM. The
host's container runtime is never mounted or proxied into an environment. In a
local VM the workload can use that daemon, so it can act as root inside the VM,
which reaches the VM's own disks and the folders shared into it, such as your
project folder, and nothing else on your machine. `--no-docker` turns Docker off (see
[Docker inside an environment](@/environments/docker.md#root-inside-a-local-vm)).

## The in-environment daemon

Every environment runs the Codewire daemon, which is the `cw` binary itself.
It serves terminal and agent sessions, files, an SSH server with SFTP and SCP
on port 2222, and the environment's tailnet peer. There is no per-environment
gateway or sidecar.

In a hosted sandbox the daemon starts, binds to the platform with its
workspace token, receives its access grant, then serves SSH and joins the
tailnet. The platform records the daemon's SSH host key, and
`cw setup ssh` configures OpenSSH to ask the platform for it, so there is no
trust-on-first-use.

## Reaching an environment

`cw` builds a WireGuard tunnel to the daemon and tries direct UDP, then the
shared UDP relay, then DERP (TCP), and finally a WebSocket proxy through the
platform. The relays carry encrypted packets only. The browser terminal goes
through the platform to the daemon.

Preview URLs forward HTTPS requests to one application port. A private preview
requires the viewer's Codewire sign-in; Codewire cookies and headers never
reach the application, and the proxy strips the credential it authenticated
with. See [Ports and preview URLs](@/access/ports.md).

## Application secrets and provider credentials

These are two different things with two different boundaries. See
[Secrets and credentials](@/secrets/_index.md).

**Application secrets** (for example `DATABASE_URL`) are delivered to the
environment's processes as an environment projection under their original
names. Every process in the environment, and its root user, can read them.
Codewire does not promise secrecy from the workload itself.

**Provider credentials** (Codex and OpenAI, Anthropic, GitHub, SSH keys) stay
outside the environment. A credential profile selects identities; the
environment receives endpoints, placeholders and a bounded capability, and a
broker performs the typed operation: an HTTP proxy that injects the real key
and redacts it from responses, a Git and `gh` route, or an SSH signer that
returns only signatures.

- Hosted: the broker is an isolated platform service. The daemon's credential
  bridge carries only typed requests and ciphertext.
- Local VM: the broker runs on your host. Material is stored in the Secret
  Service on Linux or the Keychain on macOS and never enters the VM.
- Trusted host: there is no broker. Agents use your own installed clients and
  their own logins.

**Agent login files (placeholders only).** Codex, Claude Code and Antigravity
receive Codewire-managed login files carrying per-environment placeholders (with
a managed placeholder refresh token), never your real sign-in tokens. The TLS
front door outside the environment swaps the placeholder for the real token on
its way to the provider, and environments without a paired front door receive
no agent login file at all. Refresh tokens, API keys, Claude setup tokens,
GitHub and SSH material and organization-owned credentials never enter the
environment.

A change to a credential applies to the next request. Removing a credential
from a profile, or revoking it, stops its use in running environments.

## Repository access

The Codewire GitHub App requests Contents (read and write), Pull requests
(read and write) and Metadata (read). An environment that uses your GitHub
connection, and the agents in it, can read, push to and open pull requests in
every repository the installation covers that your GitHub account can also
reach. Install the App with **Only select
repositories** to keep that reach small; your GitHub token never enters the
environment.

## Accounts

- Two-factor authentication is TOTP. Codewire offers it at every sign-in until
  it is enabled; once enabled it cannot be turned off, only replaced.
- Five failed passwords or codes lock the account for 15 minutes.
- Browser sessions last 8 hours and are listed in Settings → Account, where
  you can sign out any of them.
- API keys carry the `cw_` prefix and are stored hashed.

## Feedback

`cw feedback` stores the message with the `cw` version, operating system,
architecture, local or cloud placement and, when you name one, an environment
ID. Signed in, it also records your account and current organization;
anonymous feedback records neither. Your network address is never stored:
only a keyed hash of it, used to limit how much one address can send. Deleting
your account deletes your feedback; deleting an organization keeps the
feedback without the organization. Only Codewire's platform admins can read
feedback; it is never shown to other users. See
[cw feedback](@/reference/cli/cw.md#cw-feedback).

## Inspecting isolation evidence (`cw trust`)

Run `cw trust ENV` (or `--output json`) on any cloud sandbox to inspect its runtime handler, isolation tier (`standard` or `confidential`), pinned image digests, and explicit warnings about what is and is not attested. Local VMs and trusted hosts do not emit a cloud trust report.

## What you still own

- The code an agent writes, the dependencies it installs and the services it
  reaches from inside the environment.
- Who you invite to an organization and which environments you share.
- The repositories the GitHub App installation covers.
- On a trusted host, everything: the session is your user.

To report a vulnerability, follow `SECURITY.md` in the Codewire source
repository.

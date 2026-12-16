# Codewire documentation

Where each kind of documentation lives, and who it is for:

| Audience | Start at | What it holds |
| --- | --- | --- |
| Users of `cw` and the dashboard | [codewire.sh/docs](https://codewire.sh/docs), built from `apps/docs/zola/content` | Install, first environment, concepts, how-to guides, the CLI reference, the security model as a user sees it |
| Engineers and self-hosters | [SPEC.md](../SPEC.md) | The one current specification: product model, components, contracts, access paths, security model, configuration and delivery |
| Contributors | [CONTRIBUTING.md](../CONTRIBUTING.md), then this directory | How the system is built, verified and documented |
| Maintainers and agents | `AGENTS.md`, [dev/AGENT-WORKFLOW.md](dev/AGENT-WORKFLOW.md) | Repository rules and the commands behind them |

Shipped behaviour is documented here, under `docs/`. Designs, plans and
research live in the maintainers' private design repository, never here. The
public site under `apps/docs/zola` is the user guide; `crates/README.md`,
`proto/README.md`, `scripts/README.md` and the other READMEs describe one
directory each.

## Product and architecture

- [SPEC.md](../SPEC.md): the specification, and the place to start.
- [ARCHITECTURE.md](ARCHITECTURE.md): how the hosted platform is put
  together on Kubernetes: CRDs, warm pools, runtime profiles, the workspace
  Pod and the environment lifecycle.
- [GLOSSARY.md](GLOSSARY.md): canonical terms.
- [TONE-OF-VOICE.md](TONE-OF-VOICE.md): writing voice across docs, landing
  pages, CLI output, and UI copy.
- [CONFIGURATION.md](CONFIGURATION.md): the registries and hosts a
  deployment configures, and which values are required.
- [SELF-HOSTING.md](SELF-HOSTING.md): self-hosting the Codewire control plane
  with Docker Compose on one Linux machine.
- [SELF-HOSTING-EKS.md](SELF-HOSTING-EKS.md): self-hosting Codewire on Amazon
  EKS with CloudFormation and Helm, written before the code (#6706).
- [dev/SANDBOX-DAEMON.md](dev/SANDBOX-DAEMON.md): the in-environment daemon,
  its SSH server, tailnet peer and credential bridge.
- [dev/DERP-STUN.md](dev/DERP-STUN.md): how `cw` reaches an environment
  (direct UDP, UDP relay, DERP, WebSocket fallback).
- [dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md](dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md):
  `commodity` and `confidential` runtime profiles and Docker inside the VM.
- [dev/SECRETS-AND-CREDENTIALS.md](dev/SECRETS-AND-CREDENTIALS.md): application
  secrets, provider credentials and credential profiles.
- [dev/AUTH-POLICY.md](dev/AUTH-POLICY.md): authentication credential flavors.
- [dev/SANDBOX-PREVIEWS.md](dev/SANDBOX-PREVIEWS.md): preview URLs.
- [dev/SANDBOX-DESKTOP.md](dev/SANDBOX-DESKTOP.md): an environment's
  graphical desktop over VNC, written before the code (#3223).
- [dev/SANDBOX-BROWSER.md](dev/SANDBOX-BROWSER.md): an environment's managed
  Chromium browser over an authenticated CDP WebSocket gateway, written before
  the code (#7566).
- [dev/SYSTEMD-WORKSPACE.md](dev/SYSTEMD-WORKSPACE.md): an opt-in workspace
  image in which sessions see systemd as PID 1, written before the code (#5638).
- [dev/SANDBOX-SLEEP.md](dev/SANDBOX-SLEEP.md): the contract for `standard`
  Sandboxes that hibernate and restore with processes intact, written before
  the code (#6647).

## Using `cw`

- [dev/CLI-MANAGED-INSTALL.md](dev/CLI-MANAGED-INSTALL.md): installing and
  updating `cw`.
- [dev/CLI-NIX-INSTALL.md](dev/CLI-NIX-INSTALL.md): installing `cw` with Nix,
  and how a release moves the flake.
- [dev/CLI-HOMEBREW-INSTALL.md](dev/CLI-HOMEBREW-INSTALL.md): installing `cw`
  with Homebrew, and how a release moves the tap.
- [dev/CW-RUNTIME-JOURNAL.md](dev/CW-RUNTIME-JOURNAL.md): updating the `cw`
  a hosted sandbox runs, and how a request whose owner died is settled.
- [dev/LINUX-LOCAL-VMS.md](dev/LINUX-LOCAL-VMS.md): local VMs on Linux.
- [dev/LOCAL-VM-SLEEP.md](dev/LOCAL-VM-SLEEP.md): the contract for local Linux
  VMs that suspend, resume, hibernate, and wake on access, written before the
  code (#5529).
- [dev/MACOS-CLI.md](dev/MACOS-CLI.md): local VMs on macOS.
- [dev/CLI-ORCHESTRATION.md](dev/CLI-ORCHESTRATION.md): durable sessions and
  managed agents.
- [dev/TERMINAL-LAUNCH-LIFETIME.md](dev/TERMINAL-LAUNCH-LIFETIME.md) and
  [dev/TERMINAL-RETENTION.md](dev/TERMINAL-RETENTION.md): session launch
  budgets and transcript retention.

## Developing Codewire

- [dev/LOCAL-DEV.md](dev/LOCAL-DEV.md): local development loop.
- [TESTING.md](TESTING.md): dashboard and full-stack testing.
- [dev/CONTRACT-TESTING.md](dev/CONTRACT-TESTING.md): contract tests.
- [dev/DATABASE-MIGRATIONS.md](dev/DATABASE-MIGRATIONS.md): schema histories.
- [dev/PROTO-STYLE.md](dev/PROTO-STYLE.md): protobuf authoring rules.
- [dev/CONNECT-ERROR-MODEL.md](dev/CONNECT-ERROR-MODEL.md): the decisions behind the Connect error contract.
- [dev/CONNECT-SERVER.md](dev/CONNECT-SERVER.md): the decisions behind the shared Connect serving stack.
- [dev/ORCHESTRATION-FENCING.md](dev/ORCHESTRATION-FENCING.md): how orchestration keeps a stale worker from writing.
- [dev/OIDC-PROVIDER-THREAT-MODEL.md](dev/OIDC-PROVIDER-THREAT-MODEL.md): the threats the OIDC provider is designed against, the mitigation for each, and what is not in place yet.
- [dev/CI-CONFIGURATION.md](dev/CI-CONFIGURATION.md): the Forgejo settings
  and Actions variables a site that runs Codewire's CI sets.
- [dev/BROWSER-TERMINALS.md](dev/BROWSER-TERMINALS.md) and
  [dev/BROWSER-ACCOUNT-SESSIONS.md](dev/BROWSER-ACCOUNT-SESSIONS.md):
  dashboard contracts.
- [dev/AGENT-WORKFLOW.md](dev/AGENT-WORKFLOW.md): the maintainers' command
  reference for the repository rules in `AGENTS.md`.
- [journeys/README.md](journeys/README.md): acceptance journeys, one file
  per feature: what to run, what must be seen, and when it was last seen.

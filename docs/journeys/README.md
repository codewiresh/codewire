# Journeys

A journey file says how to prove that one user-facing feature works: what to
run, what must be seen, and when it was last seen. `AGENTS.md` ("Done means
observed working") requires every user-visible change to walk its acceptance
journey. The journeys are written down here so that the next person or agent
runs the same commands and holds the result to the same standard.

| File | Journey |
| --- | --- |
| [sandbox-settings.md](sandbox-settings.md) | Create and edit a hosted Sandbox through the dashboard settings modals |
| [settings.md](settings.md) | Unified Settings sidebar inventory (Personal / Organization / Admin), Settings modal navigation contract, and core save/edit/delete flows. Written first; every step is not yet observed |
| [automations.md](automations.md) | Create and run a Sandbox automation, switch organizations, and disable scheduling before a launch (#6750). Observed on Dev (`044826180a`, 2026-11-29), except live provider-backed Agent prompt; Kind and Production not yet observed |
| [tool-compatibility.md](tool-compatibility.md) | Homepage compatibility cards and the Rex/Orca plugin setup guides: branding, links, agent rotation, themes and mobile layout |
| [agent-quickstart.md](agent-quickstart.md) | Copy a setup prompt or follow the human walkthrough with the public TanStack Router and Vite example |
| [public-controls.md](public-controls.md) | Public-site pill buttons and rounded segmented controls on the homepage and pricing page |
| [book-demo.md](book-demo.md) | Public-site Cal.com "Book a demo" placements, idle-preloaded native booking dialog, CSP frame boundary and privacy processor entry. Observed locally; Dev and Production not yet observed |
| [homepage-safety.md](homepage-safety.md) | The homepage Safety section: the credential proxy and network egress control panels, their animation, reduced motion, no JavaScript, themes and widths |
| [homepage-speed-previews.md](homepage-speed-previews.md) | The homepage Speed and Live previews sections: the startup stopwatch, the suspend and fork drawings, the preview URL picture beside the commands that publish the port, reduced motion, no JavaScript, themes and widths. Written first, not yet observed |
| [rex-server.md](rex-server.md) | A Rex server inside a cloud environment or a local VM: Rex's own install over the `cw setup ssh` host, the computer's Rex reaching the server over a Unix-socket forward, and what happens after a stop |
| [launch.md](launch.md) | The public-launch walk (#4370), step by step: what the launch asks of each step, which journey below holds it, and where the walk stands |
| [nix-install.md](nix-install.md) | Installing `cw` with Nix (#5399): `nix run` and `nix profile install` from the public flake, the released bytes, `cw upgrade` deferring to Nix, and a release moving the flake. Written first; only the local half of a wrong hash's refusal is observed |
| [homebrew-install.md](homebrew-install.md) | Installing `cw` with Homebrew (#5407): `brew trust` and `brew install` from the tap, the released bytes, Homebrew's own checks, `cw upgrade` deferring to Homebrew, and a release moving the tap. Linux x86_64 observed; macOS not yet observed |
| [windows-cli.md](windows-cli.md) | `cw` on Windows (#6797): `install.ps1`, WinGet and Scoop, cloud commands and interactive shells in native `cw.exe`, `--local` delegated to Linux `cw` in WSL2, and the WSL2 `/dev/kvm` advice. Written first; every step is not yet observed |
| [local-vm-mac.md](local-vm-mac.md) | Local VMs on a Mac (#4370 step 11): install, create, shell, run, stop and start on macOS 27 and 26 |
| [local-vm-upgrade.md](local-vm-upgrade.md) | Local VMs across an upgrade that changes the guest runtime ABI (#4980): a start moves a stopped environment onto the installed runtime, and old VM checkpoints say why they can't be restored and can be removed |
| [local-vm-credentials-smoke.md](local-vm-credentials-smoke.md) | The automated local VM credentials and proxy smoke (#5220): a profile added after create, each credential type through the proxy and revoked, attach across a restart, an upgrade with the previous release's authority or VM in place, and the proxy down |
| [local-vm-limits.md](local-vm-limits.md) | Limits inside a local VM (#5384, #5464): a workload that forks without end is refused by the guest, and the VM stays up; `sudo` works with Docker on and refuses with `--no-docker` |
| [local-vm-docker.md](local-vm-docker.md) | Docker in a local VM (#5418): `docker exec` runs in the container it names, also after the VM is stopped and started |
| [local-vm-git.md](local-vm-git.md) | Git in a local VM's mounted folder (#5478): a mounted checkout, its nested repositories and submodules work with nothing set by hand, and a user's own `safe.directory` lines stay |
| [local-vm-linux.md](local-vm-linux.md) | Local VMs on Linux: the steps that differ from the Mac's, including `linux-vm-systemd` (#6880, observed on Linux and macOS `mac-vm-systemd`), `linux-vm-setup-logs` (#5475, observed on Linux and macOS `mac-vm-setup-logs`), `linux-vm-image-disk` (#4646, trial branch), `linux-vm-wasm-runner`, and `browser-wasm-playground` |
| [local-vm-sleep.md](local-vm-sleep.md) | Local Linux VM sleep (#5529): `cw suspend`, `cw resume`, `cw hibernate`, wake-on-access, `--idle-suspend` / `--idle-hibernate` with busy guards, and unrestorable-memory cold-boot fallback. Written first; every step is not yet observed |
| [local-vm-export.md](local-vm-export.md) | Moving environments between hosts (`cw move ENV --to cloud`): pre-flight `--dry-run`, scrubbed Linux and macOS capture boot with O1/O2 defaults, resumable chunked upload into an `IMPORTING`-hold `standard` Sandbox, VM-side extraction, and fail-closed refusals. Written first; every step is not yet observed |
| [invitations.md](invitations.md) | Invite a teammate by email, who accepts, is listed and can be removed, within the invitation limits |
| [email.md](email.md) | Every email Codewire sends (#4553): one plain layout and a text part, from `Codewire <hello@codewire.sh>`, and which have been seen arriving |
| [self-hosted.md](self-hosted.md) | The self-hosted walk (#4121): install, the first admin, invite links and sign-up without an invite |
| [self-hosted-aws-eks.md](self-hosted-aws-eks.md) | Self-hosting Codewire on Amazon EKS (#6706): CloudFormation stack deploy, Helm bootstrap with Envoy Gateway and TLS, first admin, enrolled host lifecycle, failure/recovery, IMDS isolation, and clean teardown. Written first; every step is not yet observed |
| [interruptions.md](interruptions.md) | Every way a running cloud Sandbox is restarted, stopped, cut off or disconnected (#6084): what the user sees for each, the journey that proves it, and the issue for each gap |
| [node-reboot.md](node-reboot.md) | Production keeps serving through one node's drain or reboot, and a sandbox on that node says why it restarted (#3542, #4461, #3772) |
| [cross-node-migration.md](cross-node-migration.md) | Phase 1 cross-node Sandbox migration (#8020, #8021, #8022): DRBD background sync + `hibernate_migrate`, fail-closed refusals/rollback, and `PrepareNodeMaintenance` peer evacuation with same-node hibernate fallback. Written first; every step is not yet observed |
| [billing-and-credits.md](billing-and-credits.md) | USD billing plans and compute credit (#3381, #6659, #7412): Pro, Max, Ultra and Pay as you go plans, monthly compute allowances, cards, top-ups, receipts, costs and refusals |
| [onboarding.md](onboarding.md) | First-run 5-step onboarding overlay (#6659): name organization, choose plan, condensed 2FA setup, connect code and connect AI credentials |
| [previews-and-ports.md](previews-and-ports.md) | Reaching a server in an environment: `cw ports` on a local VM (#4347), cloud previews of loopback servers (#4357), local HTTPS hostnames (#4316), and Unix sockets forwarded over SSH (#5608) |
| [cloud-sandbox.md](cloud-sandbox.md) | A cloud sandbox: create it, see why a create failed, run commands and shells, stop a session and every process it started, stop and start it and restart its sessions by name, the list of steps its page shows while it starts, copy files with `cw cp`, and keep working across an orchestration rollout |
| [sdk-files.md](sdk-files.md) | File calls from the SDKs (#5804, #7313): `stat` and `exists`, `write_many`, full sandbox paths/symlinks/`Mkdir`/`Remove`, queued concurrent writes, and >100 MiB uploads. `files-full-paths-mkdir-remove` and `files-concurrent-and-large` partly observed on Dev (`4dc3b452df`, 2026-12-07; `/tmp`/symlink follow pending post-#7322 `pod-runtime` pin, Python concurrency fixed in #7344, Rust pending); remaining steps not yet observed |
| [sdk-sandbox.md](sdk-sandbox.md) | Native `Sandbox` object in the TypeScript and Python SDKs (#5804, #7314): create, find, lifecycle, commands, stateful `runCode`, files, terminal, ports, and typed errors. `sandbox-run-code` observed on Dev in TypeScript (`4dc3b452df`) and Python (`838cb532fb`, 2026-12-07); other steps not yet observed |
| [environment-labels.md](environment-labels.md) | Environment labels (#5804): set at create, changed, and used to find environments, in the cloud, on a local VM and from the four SDKs, within their limits. Written first; every step is not yet observed |
| [systemd-workspace.md](systemd-workspace.md) | A cloud sandbox that boots systemd (#5638): systemd as PID 1 for every session, with the daemon as a unit, sessions and Docker as in a default sandbox, a user's own units across a restart, a clean stop, and `rex server install`. Written first; not yet observed |
| [standard-runtime.md](standard-runtime.md) | A cloud sandbox on the `standard` runtime profile (#5602, #7506): the VM Codewire's own runtime starts inside the Pod, commands, application secrets and Docker in it, its network through the node's egress service, stop and start, the admission rule, and `commodity` retirement. `standard-admission` observed on Dev, and `standard-create`, `standard-exec`, `standard-application-secrets`, `standard-docker`, `standard-network`, `standard-stop-start` partly observed on Dev; `commodity-retired` and other steps not yet |
| [nested-kvm.md](nested-kvm.md) | Hosted Metal V2 nested KVM access request, admin approval/revocation, and per-sandbox `--nested-kvm` cloud gating (#8818, #9010). Written first; every step is not yet observed |
| [confidential-runtime.md](confidential-runtime.md) | A confidential cloud sandbox on `pod-runtime` with AMD SEV-SNP and Trustee (#76, #2321): `codewire.sh/sev-snp` (`/dev/kvm` + `/dev/sev`) device plugin, Cloud Hypervisor v55 IGVM measured boot, in-guest Trustee KBS attestation and LUKS2+`dm-integrity` Block PVC unlock, untrusted-host egress/binding boundary, and fail-closed refusals. `confidential-device-plugin` observed on Dev (`e2fd24f47729`, 2026-12-13), and `confidential-attestation-and-storage`, `confidential-egress-and-binding`, and `confidential-refusals` partly observed on Dev (remaining gaps noted in file); Production not yet observed |
| [gvisor-runtime.md](gvisor-runtime.md) | A cloud sandbox on the opt-in, discounted `gvisor` tier (#6935): organization opt-in gating, rootless `workspace` + pinned `CAP_NET_ADMIN` `egress-tunnel` sidecar without `/dev/kvm` or Docker, `cw exec`/SSH/setup, broker-mode `cw-egress` + TLS front-door interception, lifecycle & unsupported-feature refusals, admission fencing, and 50% compute billing + telemetry. Written first; every step is not yet observed |
| [idle-stop.md](idle-stop.md) | Idle stop (#3384): a cloud Sandbox nobody uses stops itself after its timeout, keeps its files and says why; CPU, input, agent turns and preview requests keep it up. Observed on Dev 2026-11-21, but the agent, a gone daemon, the dashboard, the browser terminal and a signed-in preview |
| [fast-start.md](fast-start.md) | Fast sandbox starts (#2238): a create from the warm pool usable in seconds, under 5% of Production creates cold, and no image pull on the first start after a release |
| [editor.md](editor.md) | A cloud sandbox in a desktop editor over Remote-SSH (#4641): `cw vscode`, `cw setup ssh`, editing, a reconnect after sleep, and what a failed connection says |
| [signup-and-verification.md](signup-and-verification.md) | Getting an account and proving its address: email sign-up, verification, GitHub and Google, and the abuse gates (#4481, #4062, #3297, #2053) |
| [hosts.md](hosts.md) | Hosts (#3609): enroll a computer, keep its agent connected through proxies, logouts and reboots, the Hosts page, and environments created on a host |
| [snapshots-and-forks.md](snapshots-and-forks.md) | Disk snapshots and forks: capture, list, inspect and remove a snapshot, and create sandboxes from it, in the cloud and on a local VM (#3046, #4370); VM checkpoints of a local VM, restored in place or forked, on Linux and a Mac (#4654) |
| [claude-in-a-sandbox.md](claude-in-a-sandbox.md) | Claude Code starts in a Sandbox with no screen (#5813): typed or detached, in bypass permissions mode, a managed agent in bypass mode, the user's own settings kept, and an administrator's off switch. Observed on Dev 2026-11-22, but the off switch and a local VM |
| [credentials.md](credentials.md) | Connecting provider credentials with `cw credentials`, the same with `--local` and `--cloud` (#4717): first the Claude sign-in (#4714) |
| [updates.md](updates.md) | The public Updates page: a Liminal CMS site's posts, newest first, the sidebar link, the CMS down and the page switched off. The empty state observed on Dev and Production, the sidebar link on Dev; a published post not yet observed |
| [analytics.md](analytics.md) | Web analytics (infra#2677): cookie-free anonymous page views and CTA clicks on public pages, and account-identified analytics (`umami.identify`) on signed-in pages, with no consent banner and no query, fragment or token sent. Written first; not yet observed |
| [feedback.md](feedback.md) | Feedback (#4061): `cw feedback` signed in and anonymous, the stored row, the hourly limits and the admin page |
| [sandbox-identity.md](sandbox-identity.md) | Sandbox identity (#4661): each organization's OIDC issuer, its keys and their rotation, the groups and audiences an admin sets, the tokens a Sandbox mints for Kubernetes, OpenBao and cloud verifiers, and the token files. Discovery and custody observed on Dev; audiences, stop and resume, limits and audit records partly; the token files not yet built |
| [build-cache.md](build-cache.md) | Build Cache (#5935): organization-isolated, trust-scoped remote build cache over WebDAV and CAS with unified Sandbox and CI OIDC auth and an in-sandbox daemon loopback proxy. Written first; every step is not yet observed |
| [sandbox-api-auth.md](sandbox-api-auth.md) | Authenticated in-sandbox `cw` via `pod-runtime` `vsock:7785` proxy and fail-closed `Principal::Sandbox` (#6978): self-only reads (`cw whoami`, `cw info`, `cw ports`), zero bearer tokens inside the guest VM, `locked` egress compatibility, fail-closed refusal of non-self/privileged RPCs, and instant revocation on stop. Written first; every step is not yet observed |
| [network-and-egress.md](network-and-egress.md) | Network policies, refusals and agents through the front door (#3997): choosing what an environment may reach, the refusal log, and Claude Code and Codex with stock settings and no token inside. Partly observed on local VMs and Dev (including `hosted-enforcement` locked-API refusal and custom allowlist on Dev `0b06869b4d`, 2026-12-06, #5565); Production and remaining steps not yet observed |
| [audit-log.md](audit-log.md) | A hosted Sandbox's audit log (#6189): access, lifecycle, policy, refusals and credential use, who may read it, `cw audit` and the dashboard page. Partly observed on Dev (`8c68d9ecd4`, 2026-11-29); access, credential reporting, authenticated dashboard UI, and multi-role checks not yet observed |
| [own-tailnet.md](own-tailnet.md) | Your own tailnet from a cloud sandbox (#5741): the image's `tailscale` in userspace mode, joining with a one-use key, reaching a tailnet service through the local proxy, relays without UDP, refused keys, leaving, Codewire's own networking untouched, plus managed org Tailscale/Headscale OIDC WIF setup and Workspace UI. Manual join and hosted refusal log observed on Dev 2026-11-23 and 2026-12-03; `cw network connect` while joined and the managed OIDC WIF setup/UI steps are not yet observed |
| [ios-app.md](ios-app.md) | The iOS app (#3825): create an environment from the app, follow its setup steps and open its shell. Written first; not yet observed |
| [cli-completion.md](cli-completion.md) | Tab completion of names in `cw` (#5108): environments, sessions, credentials, profiles, policies, mesh networks, presets, snapshots, checkpoints and organizations in zsh, bash and fish, bounded and never prompting. Observed on Linux local VMs and live Dev (`0b06869b4d`, API key and saved OAuth cache/`cw logout`) in zsh/bash PTYs and fish engine; non-empty cloud presets/networks/two-org account, interactive fish and macOS zsh not yet observed |
| [cli-servers.md](cli-servers.md) | Multiple Codewire servers in `cw` (#7534): concurrent per-server OAuth sign-ins, `-s` / `--server <NAME_OR_URL>`, `CODEWIRE_SERVER`, `cw server`, per-server orgs, Prod/Dev guardrails, cross-server `cw use` refusal, and legacy `CW_CONFIG_DIR` compatibility. Observed on Linux local host (2026-12-10); Dev and Production not yet observed |
| [mesh.md](mesh.md) | Mesh Networks (#3350, #5115, #5118, #5119): Sandboxes on one Mesh Network reach each other's published ports and nothing else does, and the dashboard shows the same Mesh Networks, nodes and join state as `cw`. `mesh-sandbox-network` (#5115) observed on Dev 2026-12-06 (`0b06869b4d`); Kind, Production and remaining steps not yet observed |
| [agent-mesh.md](agent-mesh.md) | Agent-to-agent Mesh messaging and peer commands (#7478): zero-credential peer discovery, managed agent messaging with reply-to-inbox delivery, and `--access` command boundaries across Cloud Sandboxes, BYOM Host VMs, Local VMs, Trusted Local Hosts, and offline `cw mesh up`. Phase 1 and Phase 2 (`cloud` `open`/`locked` ↔ `local-vm` ↔ `host`) observed on Linux local (`cw mesh up` + KVM Local VM + Trusted Local Host) and 2-replica live Dev (`bf19e89140`, `0b76365c49`, 2026-12-13; BYOM `--on host:NAME` pending Dev host enrollment); Production not yet observed |
| [account-access.md](account-access.md) | What an account can still reach after a sign-out, a disable or a revoked credential (#3586): first, a terminal ticket from a session that has ended |
| [host-bound-secrets.md](host-bound-secrets.md) | Host-bound application secrets (#4003): a secret bound to hosts reaches the environment as a placeholder and is swapped only on those hosts, the re-entry rule, host changes, hints, presets and the dashboard. Observed on Linux local VM and Dev (gaps noted in file); macOS local VM, Production and dashboard not yet observed |
| [host-proxy.md](host-proxy.md) | Host credential proxy (`cw proxy`): running local agents, scripts, containers, or MCP servers behind Codewire's name-constrained TLS front door with `--local` and `--cloud` stores (`run`, `shell`, `serve`). Observed on Linux (`--local`, `--cloud` live `200 OK` swap + echo redaction against Dev, and Docker container via `serve`, 2026-12-10); macOS not yet observed |
| [registry-credentials.md](registry-credentials.md) | Registry (Docker/OCI) credentials (#5967, #7224): saving registry credentials as Codewire credentials, OCI token exchange with epoch-held bearer tokens and token placeholders behind the front door, managed Docker config and `certs.d` trust, and platform-side private image pulls. Enrollment, profile binding, dashboard SSR and redesigned add-registry modal (#7224), and Linux helper protocol observed on Dev (`6435ddca96`, `224d1a029f`) and isolated Linux local (2026-12-06); end-to-end runtime pulls, local VM, and Production not yet observed |
| [secret-project-environments.md](secret-project-environments.md) | Secret project environments (#6314): opt-in user-created environments under a secret project, key overrides, `--secrets PROJECT/ENV`, `codewire.yaml` `secrets.environment`, `--local` parity, deletion guards and the dashboard. Written first; every step is not yet observed |
| [api-keys.md](api-keys.md) | API keys (#5688, #7337): permissions and an expiry chosen at creation, made only from a sign-in, keys from before, what ends a key, and its audit. `key-create` observed on Dev (`2176b94711`, 2026-12-07), and `key-permissions`, `key-existing`, and `key-revoke` partly observed on Dev (multi-account, upgrade-replay, and destructive gaps noted in file); `key-audit` and Production not yet observed |
| [sdk-sign-in.md](sdk-sign-in.md) | Signing in from the environment (#5687, #5688, #5109, #7337): an SDK, a script or `cw` with an API key or a user token from `cw auth token`, from code, the environment or `.env`; what ends a user token; binding a profile with one. `sdk-config` (all four SDKs) and `cli-env` observed on Dev (`94aa53e8b8`, 2026-12-07), `user-token` re-verified on Dev (`2176b94711`, 2026-12-07, redesigned Settings → User tokens UI), and `user-token-bind` (all four SDKs, placeholders/interception, and all refusal legs) observed on Dev except the real-account/destructive gaps noted in file; Production not yet observed |
| [native-sign-in.md](native-sign-in.md) | Staying signed in (#6145): `cw`, the desktop app and the iOS app across a 1-hour access token's expiry, refreshing ahead and once on a refused token, with no sign-in screen until the sign-in ends. `native-lifetime`, `native-refresh-ahead`, and `native-refresh-on-401` observed on Dev (`d1d96d1a6a`, 2026-12-07), `native-stream-past-expiry` partly observed on Dev (60-minute soak pending), Production rotated refresh grant observed (`v0.4.59`, #4786), and `native-apps` pending owner devices |
| [admin-overview.md](admin-overview.md) | Admin in unified Settings secondary sidebar (#7772, `admin-secondary-sidebar` not yet observed): Account menu / Quick Search / Settings sidebar (`Personal` → `Organization` → `Admin`) entry and `.cw-context-nav` layout parity. Admin → Overview (#5304): the Sandboxes card shows the ones active now, and nothing else; the month's cost is compute credit in US dollars, and its hours are every organization's running sessions (#5318, #6659). Admin → Organizations (#6086): each organization's Sandboxes created, running, stopped, failed and deleted, with totals. `admin-overview-month` partly observed on Dev 2026-12-06 (Org Home/Billing/`cw cost`, non-admin refusal, and read-only DB parity); authenticated admin `/admin/` render and other steps not yet observed |
| [admin-rate-limits.md](admin-rate-limits.md) | Admin → Rate Limits (#7540): inspect, edit and reset global `rate_limit_settings`, search users and manage per-user `rate_limit_overrides` (also surfaced on `/admin/accounts/`), edit `billing_plan_definitions` sandbox rate limits, and view live active `rate_limit` windows. All four journeys observed on Dev (`f77e46c2dc`, 2026-12-14); Production not yet observed |
| [deletion.md](deletion.md) | Deleting an account or an organization (#4823): the account-deletion page and `cw org delete` say it is permanent, before it happens |
| [dashboard-keyboard.md](dashboard-keyboard.md) | Keyboard focus in the dashboard (#4531, #4533): the Create Sandbox drawer is modal and returns focus to its opener, and a control waiting on its request keeps focus. Written first; every step is not yet observed |
| [desktop.md](desktop.md) | An environment's desktop (#3223): `cw desktop`, the dashboard's Desktop tab, an agent drawing on `DISPLAY=:1`, its Codewire look and Chromium, who may open it, and what ends it. `cw desktop` observed from Linux on Dev, Production and a Linux local VM, and from macOS on Dev; the Desktop viewer partly on Kind and Dev, not yet in Production |
| [browser.md](browser.md) | Managed sandbox browser over CDP (#7566): `browser.cdp.v1`, authenticated `/cdp` WebSocket gateway, 1-call `BrowserSessionService`, TTL eviction, security boundaries and headed-with-desktop mode. Written first; every step is not yet observed |
| [sandbox-tabs.md](sandbox-tabs.md) | Unified Sandbox workspace tabs: Tab Home Page on empty Sandbox and `+`, Desktop as a tab with Close confirmation, and Agent composer with cascading agent/model picker. Written first; every step is not yet observed |
| [sidebar-sessions.md](sidebar-sessions.md) | Sidebar sessions per Sandbox (#7039): desktop pill sidebar and mobile switcher/drawer, top tab and session header alignment, `codewire-daemon` OSC 7501 status and zero-polling live updates, and OSC 7577 verified session resume in daemon and `cw`. `sidebar-sessions-osc-7577-cli` observed on Dev (`434fbf03fb`), `sidebar-sessions-osc-7577-daemon` and `sidebar-sessions-osc-7501` (except real-provider `claude`) observed on Dev (`94aa53e8b8`, `pod-runtime` `a2bc4cd89f`, 2026-12-07), and desktop/mobile multi-Sandbox geometry, hover/close/collapse, and touch-target audits partly observed on Dev (`94aa53e8b8`; two frontend bugs recorded and fixed pending Dev re-observation); Kind and Production not yet observed |
| [assistant-channels.md](assistant-channels.md) | Per-organization Assistant channels opt-in, Gmail/Slack OAuth & BYO Linq/Blooio credentials behind the TLS front door, and per-Sandbox inbound webhook wake-up. Written first; every step is not yet observed |
| [artifacts.md](artifacts.md) | Codewire Artifacts (#8074): per-organization rollout gate, in-sandbox and CLI versioned publish, protected viewer (`/a/<id>/<version>`) with signed-out return and sharing, Send to Sandbox handoff after source deletion, disable/re-enable, and interrupted upload retry. Written first; every step is not yet observed |
| [mcp.md](mcp.md) | Hosted Streamable HTTP MCP server at `/mcp` (`SPEC.md` §11): RFC 9728 discovery, bearer-only auth, OAuth 2.1 (CIMD, DCR, RFC 8707 `resource`), and sandbox lifecycle, exec, sessions, files, snapshots, ports, and logs tools. Observed on Dev for discovery/auth, sandbox lifecycle, exec/files, sessions, and permissions/bounds (2026-12-19); external HTTPS CIMD happy-path, snapshot fork, and authenticated Production smoke remaining |
| [org-otel-export.md](org-otel-export.md) | Organization-level OpenTelemetry export (`SPEC.md` §12, #7761): Max/Ultra/unlimited plan gating, write-only OpenBao-encrypted custom headers, SSRF-safe OTLP/HTTP delivery of Metrics, Traces, and Audit/Lifecycle Logs, Test connection, and circuit-breaker recovery. Written first; every step is not yet observed |
| [edge-caching.md](edge-caching.md) | Caching at the edge (#5054, #5123, #5072): no cache in front of Codewire keeps one caller's response for another; the homepage is the one reviewed exception. Observed on Dev 2026-11-21 |

## What a journey file holds

A file opens with one paragraph naming the feature and its `SPEC.md` section,
or, for a walk across features, the issue that defines it. Then each
sub-feature has a short stable ID and these fields, in this order:

- **Entry points:** every way a user reaches it (dashboard, `cw`, SDK).
- **States to exercise:** the empty, failure and recovery states, not only
  the one that works.
- **Driving it:** the preconditions, then each action as the exact command
  and the result a user can see.
- **Proof:** the value that tells success from failure. "It answered" is not
  proof; a checksum, an ID that changed or a balance that moved is.
- **Gotchas:** what wastes a run or makes its result meaningless.
- **Observed:** one line per observation, as below.

## What "observed" means

A sub-feature is observed when someone ran its commands on a named surface
and saw the result. The record gives:

- the surface (a local VM, Kind, Dev, Production);
- the source commit or release that surface was running;
- the date, and where the evidence is (an issue comment or a pull request).

Everything else reads **not yet observed**. A passing test, a merged pull
request and a design are not observations. Dev and Production are recorded
separately, and an observation on Dev counts only on the source Dev had
rolled out.

## Rules

- A command, script or spec named here exists in this repository. Where
  nothing can drive a step yet, the file says "no command yet" and names the
  issue. A gap is written down, never worked around. Policy holds the paths
  to this: `python3 scripts/checks/repo_checks.py journey-paths` fails on a
  repository path, in inline code or a code block, that is not in the tree,
  and on a link to a file that does not exist. It does not check that a `cw`
  command exists.
- A journey is never weakened to pass. A proof through one entry point does
  not count for the others.
- A proof on a stand-in (Kind for Dev, Dev for Production) lists what the
  stand-in did that the real target will not.
- This is public text: no private hosts, no credentials, no names of people's
  machines.

## Not built yet

These belong to #4356 and do not exist. Do not rely on them:

- `covers:` lines that name the source paths a journey proves. Journey
  files carry none yet. Only the dashboard specs have them today
  (`docs/TESTING.md`).
- `scripts/dev/preflight.sh --explain` printing the journeys a change
  selects.

## Adding or changing a journey

1. Check that every command and path exists before writing it down.
2. Run it. Record what was seen under **Observed**, or write "not yet
   observed".
3. When behaviour changes, change the journey in the same pull request, and
   remove an observation that no longer describes the product.

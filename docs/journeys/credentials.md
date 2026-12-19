# Credentials

Connecting provider credentials with `cw credentials` and using them in an
environment, the same with `--local` (the operating system's protected store)
and `--cloud` (the platform credential service), as the local and cloud
parity audit records (#4717). Each setup is walked on three surfaces: a local
VM on Linux, a local VM on a Mac, and a hosted Sandbox on Dev. A walk on one
surface proves nothing about another. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-17. Every step not listed as observed is **not yet
observed**.

- **Dashboard Settings → Credentials layout (#6350):** observed on Dev,
  2026-12-06, Dev source `6435ddca96` (`codewire/deploy` `4ed8fe60`, dashboard
  `sha256:20871f7d9d67`), headless Chromium at `1440×900` and `390×844` across
  synthetic Dev identities `personal-walk` (`codewire-dev-personal-walk`),
  `e2e@codewire.sh` (`codewire-dev-e2e`), and `billing-rehearsal`
  (`codewire-dev-billing-rehearsal`): all three sections (**Credentials**,
  **Profiles**, **Git commit identity**) rendered with space, typography, and
  1 px header hairlines, zero `.cw-card` boxes, zero horizontal overflow, and
  zero console/API/CSP errors; **Add credential** and **Create profile**
  dialogs kept their modal box (1 px border, 12 px radius), fit both
  viewports, and closed cleanly with zero mutating requests; row `•••` menus
  opened and closed on `Escape` without overflow.
- **One-step credential delete and profile detach (#7263):** observed on Dev,
  2026-12-07 (`14:31:41Z`–`14:31:48Z`), Dev source `a2bc4cd89f` (`promote-dev`
  #100698, carrying #7271 `3eb464e627` + migration `0098`), via
  `with-dev-personal-walk.sh --browser-sessions 1` (headless Chromium
  `156.0.8078.79` at `1440×900`, `cw 0.1.0`): a synthetic active Anthropic API
  key attached to two scratch profiles (`prof-1` with an untouched OpenAI key,
  `prof-2` with only the Anthropic key) showed **Delete** directly in its row
  `•••` menu with plain dialog copy naming both profiles and provider-side
  access, deleted in one step (`Credential deleted.`, 0 console/page/alert
  errors), and atomically advanced both profiles (`prof-1` rev 2→3 keeping
  OpenAI, `prof-2` rev 1→2 to empty); singular-profile dialog copy and
  `cw credentials --cloud delete … --yes` one-step detach (`prof-1` rev 3→4 to
  empty) were also observed, with all scratch credentials and profiles removed
  by exact name and zero leftovers. Local VM delete-detach and live bound-Sandbox
  refusal not yet observed.

| ID | Linux local VM | Mac local VM | Hosted Sandbox (Dev) |
| --- | --- | --- | --- |
| `cred-github` | partly observed, 2026-11-24: Use under interception (#4001 comment 139398) and a failed check's log on a build of #6323 at b216d9758, under the default and `locked` policies (#5737 comment 139451); 2026-12-06 on released `cw v0.4.59` (`551ffbdcce`) in an isolated `file` store: device code screen, Ctrl-C cancel (`Login cancelled; no credential was changed`), and `github/` prefix refusal; completed enrol, remove and the rest not yet observed | partly observed, 2026-11-24: enrol, and a failed check's log with `cw` from main at 7a380f3f9, under the default and `locked` policies (#5737 comment 140347); the rest not yet observed | partly observed on Dev, 2026-11-24 to 2026-12-13: Use under interception (#4001 comment 139127), a failed check's log at source 694706e71 and under `locked` (#5737 comments 139909 and 140296), running-Sandbox connection changes (#6093: disconnect while running on source `deb79fc5e2`, 2026-11-24; reconnect while running and next-start client application on source `5f93780a58`, 2026-11-29), 2026-12-06 on released `cw v0.4.59` (`551ffbdcce`) against Dev source `eb8ae62169` (`promote-dev` #98131) via `with-dev-personal-walk.sh`: `EnrollGithub` device code screen, `github/` prefix refusal, and Ctrl-C cancel with nothing saved (plus released `cw v0.4.59` loopback h2c verification of `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` with valid, missing and malformed `install_url`, and `cargo test -p codewire credentials::tests::github` 8/8 passing), and 2026-12-13 on released `cw v0.4.80` against Dev source `8a2b0a1e95` (`#6535`): pending `EnrollGithub` stream survived a live `codewire-credential-service` rollout (12 s roll, draining Pod held 3→1 idle DB connections and kept the stream open >4.5 min while new RPCs routed to new Ready Pods) and pre-roll `--grace-period=1` deletion cut it short in 2 s with `"GitHub enrollment acknowledgement is unknown"` and 0 saved credentials; on Production, the owner reported connecting GitHub working on 2026-11-15 and 2026-11-18 (#4899, #5303); dashboard/credential-service startup config check (#5303), live Dev approval on a real GitHub account (including approving across a roll or without the Codewire GitHub App installed, #5479), 15-minute code expiry, completed enrol, remove, live `refresh_failed`, same-Pod regain after disconnect, and the rest not yet observed |
| `cred-codex-sign-in` | not yet observed | not yet observed | not yet observed |
| `cred-openai-key` | not yet observed | not yet observed | not yet observed |
| `cred-anthropic-key` | not yet observed | not yet observed | not yet observed |
| `cred-gemini-key` | partly observed, 2026-11-26, main `82978587f9` (#6555): synthetic `AIzaSy…` canary via stdin, `list` (text + JSON), `--profile` bind, Cloud Hypervisor VM boot with 48-byte `cwp1_` `GEMINI_API_KEY` and `GOOGLE_API_KEY` unset, front-door `x-goog-api-key` swap reaching Google (`400 API_KEY_INVALID`, 0 canary bytes), all 5 broker refusals (raw/percent-encoded `?key=`, disallowed `Authorization`, header+query `credential_conflict`, cross-provider `api.openai.com`), `--policy locked` isolation, `scan-token-shapes.py` clean (`placeholder cwp1 1`), and rotate/delete lifecycle; real Gemini API key turn not yet observed | not yet observed | partly observed on Dev, 2026-11-26 (`78401cfc72`, `codewire/deploy` `7c92e1ca`, `promote-dev` #82343) and 2026-12-07 (`7a8a7e1d55`, `codewire/deploy` `c6c29a55`, #6555): synthetic `AIzaSy…` CLI lifecycle, Hosted Sandbox `GEMINI_API_KEY` `cwp1_` projection (`GOOGLE_API_KEY` unset), live front-door `x-goog-api-key` swap (`400 API_KEY_INVALID`, 0 canary bytes), all 6 broker refusals (`selected_credential_only`, raw/percent-encoded `?key=`, disallowed `Authorization`, `credential_conflict`, cross-provider unswapped), `scan-token-shapes.py` clean (`placeholder cwp1 1`), and headless Chromium (`156.0.8078.79`, `1440×900`) dashboard walk (`#icon-gemini` in chooser and saved row, **Add Gemini API key**, **Create profile** / **Edit profile** **Gemini** selector, **Rotate API key**, **Revoke**, one-step **Delete** detaching bound profile, 0 console/page/5xx errors); real Gemini API key turn not yet observed |
| `cred-amp-key` | not yet observed | not yet observed | not yet observed |
| `cred-kimi-key` | not yet observed | not yet observed | not yet observed |
| `cred-zai-key` | not yet observed | not yet observed | not yet observed |
| `cred-antigravity-sign-in` | partly observed, 2026-11-26, main `82978587f9` (#6555): `cw credentials --local connect antigravity` Google OAuth URL (`accounts.google.com/o/oauth2/auth`, 6 scopes, PKCE S256, `antigravity.google/oauth-callback`) and EOF cancel with nothing saved, `antigravity-oauth-token` absent when unbound, and all Antigravity hosts denied under `--policy locked`; interactive browser sign-in, real `agy -p` turn, and delete revocation not yet observed | not yet observed | partly observed on Dev, 2026-11-29 (`04e7529b3c`, `codewire/deploy` `8ab966b4`), 2026-12-05 (`064e1acb9d`, #6791), and 2026-12-07 (`7a8a7e1d55`, `codewire/deploy` `c6c29a55`, #6555): real `agy -p` turn (`WALKOK`, exit 0), local `www.googleapis.com/oauth2/v2/userinfo` broker response (`200`), `0600` placeholder-only `antigravity-oauth-token`, `scan-token-shapes.py` clean (`placeholder cwp1 1`, exit 0), `daily-cloudcode-pa.googleapis.com` `403` refusals, `rotate` refusal, follow-up `cw credentials --cloud --profile … set antigravity` slot acceptance passing on `064e1acb9d` (with `RouteHost::AntigravityOAuth` live on Dev), and headless Chromium (`156.0.8078.79`, `1440×900`) dashboard walk (`#icon-antigravity`, two-step **Connect Antigravity** dialog rendering Google OAuth S256 link + 6 scopes + `code` input, **Create profile** / **Edit profile** **Antigravity** selector, 0 console/page/5xx errors); owner-side `POST oauth2.googleapis.com/token` managed refresh probe, interactive browser sign-in/delete revocation, and `locked` policy not yet observed |
| `cred-claude-setup-token` | not yet observed | not yet observed | not yet observed |
| `cred-claude-sign-in` | observed, #4798 at f5657302c, 2026-11-15 (steps 1–4; the plan and `/usage`, step 5, not yet observed) | observed, cw v0.4.24 on macOS 27.2.1, 2026-11-19 (every step: the login file holds only a placeholder, `claude -p` answers, `/status` names the plan and `/usage` shows its weekly usage; #3999 comment 117487) | link screen and paste prompt observed, v0.4.18, 2026-11-14; a completed sign-in not yet observed; dashboard sign-in not yet observed |
| `cred-ssh-key` | not yet observed | not yet observed | not yet observed |
| `cred-sign-in-screen` | partly observed, #4885 at aea6abdb8, 2026-11-16 (steps 1 and 2 for Claude and Codex at a pty; GitHub, `cw login`, piped, `TERM=dumb` and SSH not yet observed) | not yet observed | not yet observed |
| `profile-revisions` | not yet observed | not yet observed | not yet observed |
| `profile-default` | not yet observed | not yet observed | not yet observed |
| `profile-edit-live` | not yet observed | not yet observed | observed on Dev, 2026-11-29 (`7f5f85da80`, `#6781` + `#6787`, `codewire/deploy` `cec03f42`) and 2026-12-06 (`codewire/deploy` `d8b19e86`, `cw` from `3dc841f282`, via `with-dev-personal-walk.sh --browser-sessions 1`, `#6339` + `#6798`): live personal profile edits (`set anthropic` key A→B, `unset anthropic`, dashboard `set` A, live add/swap `claude_sign_in`) hot-sync with zero restarts and identical slot-only `cwp1_` placeholder (persistent `claude` stream-json PID completes Turn 1 and Turn 2 across OAuth swap; stale placeholder after `unset` refused `403` `codewire-refusal: no_credential_selected`); plain user secret live add/update/rename/delete (`--user-secrets platform`) take effect on the next `cw --cloud exec` with unchanged `operation_generation=1` and `boot_id`; CLI `set`/`unset` and dashboard `/settings/credentials/` status banner report exact reach (`Applied to 1 running environment. 1 stopped one gets it when it starts.`); `cw --cloud audit --kind credentials` records per-Sandbox `detached`/`attached` events on the running Sandbox only (`events: []` on stopped); stopped Sandbox boots cleanly on the latest revision (#6736). Live Dev direct-delivery confirmation prompt (needs real Claude/Codex sign-in; verified in unit/SSR tests), admin-only `audit_logs` (`access_profile.updated`) live query, and org profiles (#6354) not yet observed |
| `cred-delivery-diagnosis` | observed, #5237 at a8c2d9625, 2026-11-17 (the token, no-profile and stopped states; the sign-in and older-guest states not yet observed) | not yet observed | local VMs only |
| `cred-creator-departed` | not applicable | not applicable | observed on Dev, 2026-12-06 (`224d1a029f`, `codewire/deploy` `acfb4936`) and 2026-12-08 (`77066b9dfb`, `codewire/deploy` `edf9feea`, `cw 0.1.0`, `#6406`): `cw org member rm` (56 s / 3.6 s), `cw org leave` (57 s), and admin account-disable (`HTTP 403 Codewire-Refusal: credential_owner_disabled` in 29.6 s / 57.9 s) all refused open owner exec loops while keeping the owner session open; both admin re-enable (84.7 s) and org re-invite (385.7 s, < 10 min, after intermediate plain `403`) automatically recovered at the next credential epoch; user-token owner `StartEnvironment` of a stopped departed-creator Sandbox (with `operator` grant) returned `HTTP 200 START_OUTCOME_STARTED` and booted `running` while both `cw exec` and OpenSSH failed closed (`environment launch denied or expired`); real Claude OAuth sign-in `~/.claude/.credentials.json` clearance (forbidden on synthetic Dev accounts; covered by broker/daemon tests) and Production not yet observed |
| `cred-provider-unresolved` | observed, #5286: #5295 at bdcb89c00, the early replacements on that build plus their change, and `main` at 4cae0f601 through the smoke, 2026-11-18 (a name that resolves only to an address Codewire won't dial, and a sign-in's token host, not walked) | observed, #5286: main's tree at 57b68c6be (#5295 and #5312), 2026-11-18, with a name resolving only to private addresses; the provider came back at the regular replacement, not the early ones (a sign-in's token host not walked) | local VMs only |
| `cred-file-store` | observed, #5552 on main 22bcc705e (2026-11-20), main 8880d56e7 (2026-11-21), main `224d1a029f` (2026-12-06), and main `7d265ac37f` (2026-12-07, #5255): a local VM from a `file` root is served a lease; a new `file` root keeps its key in `protected-v1` alone (0700 dir, 0600 entry), `cw credentials --local list` prints the file-store line on stderr and `"protected_store": "file"` in JSON, `cw doctor` reports `local credential store ok accepts a test write (file, not encrypted by cw)`, and a `0644` `config.toml` is refused with `chmod 600` remediation; a root with nothing set uses Secret Service and says so first; an existing Secret Service root created by released `v0.4.26` stays on Secret Service after updating to `8880d56e7`; on `7d265ac37f` in isolated `file` roots with `DBUS_SESSION_BUS_ADDRESS` unset, `chmod 0644` on the material entry is refused at the VM's lease (`HTTP/2 503`, `codewire-refusal: credential_unavailable`) without repairing mode `0644` while `list` still reads metadata, and a due synthetic Codex sign-in refreshes in-VM (`HTTP/2 200`, `material_generation` 1→2, `material-v2` mode `0600`, 0 journal rows, no broker exit) | the macOS file store; not part of this check | local stores only |
| `cred-same-name` | observed, #4928 on released v0.4.26, 2026-11-21 (steps 1 to 6, with an Anthropic and an OpenAI API key in place of the two sign-ins; a store holding a literal `github/work` not walked); step 6 with a running VM holding the credential, `main` at 569a5c7a53, 2026-11-25 (#6128) | observed, #4928 on released v0.4.43 (macOS 27.2.1, Apple silicon), 2026-11-28 (steps 1 to 6, with synthetic Anthropic and OpenAI API keys in a throwaway keychain, including step 6 with a running VM holding the earlier profile revision; a store holding a literal `github/work` not walked); earlier step 6 on `main` at 3e020c3405, 2026-11-25 (#6128) | observed on Dev, 2026-11-28, Dev source af17223b15 with released v0.4.43, as the personal-walk identity (step 7: steps 1 to 6 in the cloud with synthetic Anthropic and OpenAI API keys and the dashboard's credentials list; step 8 and a store holding a literal `github/work` not walked) |
| `cred-wording` | observed, 2026-12-06 (#4938, #7156 at `074f2d6141`): local CLI walk on a built `cw` in an isolated `file` store (`--help` and subcommands, first-run empty state, signed-out `--cloud list`, empty stdin, `--expires-at` bad and valid `YYYY-MM-DD`, duplicate name, wrong kind for a profile slot, not-found credential and profile, piped unconfirmed `delete`, `delete --yes`, and interactive PTY prompt cancel `x Cancelled; nothing was changed.`) with `credential-words` green across 54 CLI, dashboard and fixture files and zero exceptions | observed, 2026-12-17 (#4938, released `cw v0.4.85` at `9176f6c5fc`, macOS 27.2.1, Apple silicon): local CLI walk in a throwaway `HOME` and throwaway keychain (`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`) covering `--help` and subcommands, first-run empty states, signed-out `--cloud list`, empty stdin, bad and valid `--expires-at 2027-11-15`, duplicate name, wrong kind for a profile slot, not-found credential and profile, piped unconfirmed `delete`, `delete --yes`, and interactive PTY prompt cancel (`✗ Cancelled; nothing was changed.`, exit 1), with 0 banned-word hits across all captured output and `credential-words` green across 57 files (2,015 shown texts, zero exceptions) | observed on Dev, 2026-12-06, Dev source `3d628e0000` (`codewire/deploy` `55e8aa74`, `promote-dev` #98100, including #7156 `074f2d6141` and #7177 `df51677c39`) via `with-dev-personal-walk.sh --browser-sessions 1`: `--cloud` CLI wording walk (baseline `list`/`profiles`, empty stdin refusal, bad and valid `--expires-at 2027-11-15`, duplicate name, wrong kind for a profile slot, not-found credential/profile, piped unconfirmed `delete`, and `delete --yes` cleanup) and live `/settings/credentials/` browser walk (page/section copy, `Git commit identity` note, canary row `Expires Nov 15, 2027` and menu `Rename, Rotate API key, Revoke`, Revoke and Add OpenAI key dialogs including `placeholder="Up to 256 characters"`, profile menu `Rename, Edit credentials, Delete`, Create profile name help, zero console/page errors, and in-memory `credential-words` scan over live SSR HTML: 168 shown texts, 0 failures) |
| `cred-pickers` | partly observed, main at 569a5c7a53, 2026-11-25 (#6286) and released `cw v0.4.59` (`551ffbdcce`), 2026-12-06 (#5446, #6286, #6929, #7052) in an isolated `file` store: unified 9-row `Which credential?` picker (`--local connect`, `connect --local`, `--local add`), 7-row `set` picker, Esc cancel, explicit `connect claude` screen, SSH import and paste; a completed sign-in through the picker not yet observed | not yet observed | partly observed on Dev, 2026-11-25 (#6286) and 2026-12-06 on released `cw v0.4.59` (`551ffbdcce`) against Dev source `eb8ae62169` (`codewire/deploy` `3a8f9c12`, `promote-dev` #98131) via `with-dev-personal-walk.sh` (account with two saved credentials): identical 9-row `Which credential?` picker (`connect --cloud`, `--cloud connect`, `--cloud add`), identical 7-row `set` picker, Esc cancel with saved credentials, and explicit `connect claude` screen; a completed sign-in through the picker not yet observed |
| `cred-github-notice` | not applicable | not applicable | partly observed on Dev, 2026-12-06, Dev source `3d628e0000` (`#7175`, `promote-dev #98100` `55e8aa74`): `/settings/credentials/` renders in 16.7–26.2 ms `no-org` (med 19.7 ms) / 24.9–44.0 ms `with-org` (med 28.8 ms; `shell` 7.1–12.7 ms, `reads` 14.4–34.1 ms) with `Server-Timing` having no `github` phase, and cross-site / header-less / non-htmx requests to `/settings/credentials/_fragments/github-permissions` return 403 (earlier Dev 2026-11-22 also observed the deferred fragment running outside the page request in 406–524 ms with `outcome=ok`, and Production `v0.4.26` 2026-11-21 observed `GET /settings/credentials/` in 54 ms edge / 42.5 ms root span); pending-permission notice display itself not yet observed (needs an installation lacking required permissions) |
| `cred-host-bound-header` | observed, 2026-12-07, main `7d265ac37f` (#7270 enrollment refusals, delete-in-use gate, zero-canary guest scan) and main `58b0645b63` (#7294, isolated Linux KVM Cloud Hypervisor v54 `file` store with `58b0645b63` `seed=14` initramfs `sha256=194b2334d593a56a`): `add bound`, `list --output json` (0 canary bytes), forge pair selection (`walk-header` + `walk-basic` on `echo-walk.codewire-dev.sh`, `walk-second` on `httpbin.org`), bound-only VM boot (`walk5043-live`), guest projection (`vt_cwp1_` 51 chars, `cwp1_` 48 chars, `SSL_CERT_DIR=/etc/ssl/certs:/run/codewire-host/egress-ca.d`, `/run/codewire-host/ca-certificates.crt`), front-door leaf cert (`issuer=CN = Codewire environment egress CA`), header Bearer swap (`request_id=f9c7f694956c49cd99079e6f1c6bfc44`) + `/echo` redaction (`7e9248f7a136459a8bdf05a31999f231`), second-host `X-Api-Key`/`none` swap + redaction (`httpbin.org`, `200`, 0 canary bytes), cross-host and wrong-header refusals (`403 credential_not_bound_to_host`, `403 placeholder_outside_binding`), unbound `example.com` passthrough (`200`), in-place rotation (`b5e0730b157548f2a5074296fb1b75c9`), live revocation (`403 credential_revoked`), and clean teardown (`envs=[]`, `creds=[]`, 0 loaded units) | not yet observed | observed on Dev, 2026-12-06, Dev source `fd382e303a` (`codewire/deploy` `8354a0024a`, `promote-dev` #99237, carrying #7166, #7230, #7251; `cw 0.1.0` from `d527f7bb68`), via `with-dev-personal-walk.sh` (run `walk5043-20261206165348-0a35b6`): enrollment refusals, `add bound`, `list --output json` metadata (zero canary bytes), forge pair selection and duplicate-host refusal, Sandbox create (`1.2s`), guest projection (`vt_cwp1_` 51 chars, `cwp1_` 48 chars, `SSL_CERT_DIR`), front-door leaf cert, header Bearer swap (`request_id=40070ade097f438cae39e3a2c0b8e82b`) + `/echo` redaction (`cec39ab1764243bea139e5867edb13aa`), unbound host passthrough (placeholder only), all 10 runtime refusals (`credential_not_bound_to_host`, `placeholder_outside_binding`, `credential_conflict`, `selected_credential_only`), in-place rotation (`1871bf3e7de542b39859819730069e5a`), revocation (`403 credential_revoked`), and zero-canary scan passed with 0 leftovers; `locked` network policy, org-admin gate, and macOS local VMs not yet observed |
| `cred-host-bound-basic-git` | partly observed, 2026-12-07, main `58b0645b63` (#7294, isolated Linux KVM Cloud Hypervisor v54 `file` store with `58b0645b63` `seed=14` initramfs `sha256=194b2334d593a56a`): `add bound --basic --username walk-git-bot`, forge pair beside `header` on `echo-walk.codewire-dev.sh`, guest Git credential helper + `http.https://echo-walk.codewire-dev.sh/.sslcainfo=/run/codewire-host/ca-certificates.crt` (no `insteadOf`, `git credential fill` returns `walk-git-bot` + 48-char `cwp1_` placeholder on forge host and empty on `httpbin.org`), Basic swap (`request_id=f5b6d3d82fb04884b8bc6de0187c1f2f`) + `/echo` redaction (`546a01fde0d84641bb3c396852f5d717`), cross-host and cross-presentation refusals (`403 credential_not_bound_to_host`, `403 placeholder_outside_binding`), live revocation of last active bound credential on host (`403 credential_revoked`), and clean teardown (`envs=[]`, `creds=[]`, 0 loaded units); live `git clone` against a non-GitHub forge not yet observed | not yet observed | partly observed on Dev, 2026-12-06, Dev source `fd382e303a` (`codewire/deploy` `8354a0024a`, `promote-dev` #99237, carrying #7166, #7230, #7251; `cw 0.1.0` from `d527f7bb68`), via `with-dev-personal-walk.sh` (run `walk5043-20261206165348-0a35b6`): `add bound --basic --username walk-git-bot`, forge pair beside `header` on `echo-walk.codewire-dev.sh`, Sandbox Git credential helper + `http.<host>/.sslCAInfo` (no `insteadOf`, unbound host empty), Basic swap (`request_id=fc5b1d546ebd401cab8a5cf7f22fe6c9`) + `/echo` redaction (`0e4b45f6767b4aa5aae4e66d4d2f3ad9`), cross-host and cross-presentation refusals (`credential_not_bound_to_host`, `placeholder_outside_binding`), revocation staying `403 credential_revoked` past `WATCH_INTERVAL` (4s) after revoking the last active credential on the host (#7251), and zero-canary scan passed with 0 leftovers; live `git clone` against a non-GitHub forge and macOS local VMs not yet observed |
| `cred-first-run` | observed, main at `1b6dcccbf7` (#7150 `d2b77ca471`), 2026-12-06 (#4937): fresh scratch `HOME` signed-out and isolated local `file`-store flows (steps 1–7, PTY store picker, `--output json`, piped, `NO_COLOR=1`, and `TERM=dumb` ANSI-free) | not yet observed | observed on Dev, 2026-12-06, `cw` from main at `1b6dcccbf7` (#7150 `d2b77ca471`), via `scripts/runtime/dev/with-dev-personal-walk.sh` (empty cloud as `invitee` and populated cloud + synthetic CRUD as `personal-walk`, steps 1–2 and 5–7, #4937) |
| `cred-profile-choice` | not yet observed (#4929, #4944) | not yet observed (#4929, #4944) | not yet observed (#4929, #4944) |
| `cred-github-only` | not yet observed (#5480) | not yet observed (#5480) | not yet observed (#5480) |

## Before the walk

- **Local, Linux:** never walk against the workstation's own keyring. A
  throwaway `HOME` alone doesn't keep `cw` out of it (#5255). For walks with
  synthetic credentials only, set `local_credential_store = "file"` in a
  `0600` `$HOME/.codewire/config.toml` and unset `DBUS_SESSION_BUS_ADDRESS`
  so credentials stay inside `protected-v1` (plaintext on disk; never use
  real credentials there). For walks that exercise Secret Service, give the
  walk a private Secret Service too: its own `dbus-daemon` and
  `gnome-keyring-daemon` on a private `XDG_RUNTIME_DIR`, either through
  `scripts/ci/verify/lib/local-smoke-isolation.sh` or `dbus-run-session` (see
  `docs/dev/LINUX-LOCAL-VMS.md`). `cw`'s authority reads only
  `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`, so that pair selects the
  store. Never script or loop calls to the workstation's own Secret Service
  (#5256). The runtime is built from the same source as `cw`
  (`docs/dev/LINUX-LOCAL-VMS.md`).
- **Local, Mac:** cw-dogfood's `cw` on the M3, in a session where the login
  keychain is unlocked (a GUI or rex shell; over SSH, `security
  unlock-keychain` first), as in [local-vm-mac.md](local-vm-mac.md).
- **Hosted:** Dev, signed in with `cw login --server https://codewire-dev.sh`
  in the same `HOME`. An API key can't run credential commands: they are
  account-global, and an API key is organization-scoped. The owner's Dev
  account already holds a GitHub connection, a Codex sign-in, a Claude
  sign-in and an SSH key; a hosted walk uses those through a profile and adds
  only synthetic credentials.
- **Hosted, with no person:** a walk that needs only synthetic credentials
  runs as the synthetic Dev personal-walk identity, a password account with
  no API key that is a plain member of one organization on the regular rate
  card (#6074). A second synthetic account with no password, linked sign-in,
  session, CLI sign-in or API key owns that organization. Every billing write
  needs an owner or admin, so the identity's sign-in can't turn automatic
  top-up on or add credit, and the organization's EUR 5 of credit is a
  ceiling the server holds. The identity also may not create an organization
  of its own.
  - `scripts/runtime/dev/provision-dev-personal-walk-user.sh` creates and
    rotates it, with its password in the OpenBao document
    `apps/codewire/dev/ci-personal-walk`. Each run makes or keeps the owner
    account, removes any way in it has, and checks the roles, the quota of
    two environments, the EUR 5 credit and that automatic top-up is off. An
    organization of that slug made by any other account stops it. A rotation
    proves the new password, then revokes the account's other sessions and
    CLI sign-ins by id.
  - `CW_BIN=… scripts/runtime/dev/with-dev-personal-walk.sh -- COMMAND` signs
    `cw` in as it, through device sign-in in a fresh config folder on tmpfs,
    and runs the command. Afterwards it signs out and asks the server whether
    the sign-in's tokens are gone, revoking any that is not. The server
    revokes a CLI token only by the token itself and can't list an account's
    CLI grants (#6180), so a token from a refresh in between would never be
    checked. A CLI access token lasts 720 hours, so a walk of minutes never
    refreshes. If the access token changed anyway, the helper fails and says
    to rotate the identity, which revokes every CLI token by id.
  - `with-dev-personal-walk.sh --browser-sessions N -- COMMAND` also signs
    a browser in, for a walk that drives the dashboard, such as a sign-out in
    a second tab (#5660). N is exactly 1 or 2; anything else is refused
    before OpenBao is read. The browser never sees the password:
    - Before the password file is removed, the helper makes N password
      sessions of its own. Each must be the identity's before its
      second-factor setup is skipped, and its id, never its token, is
      logged.
    - Each session's cookie goes into a Playwright storage-state file, 0600
      in the private folder on tmpfs, and COMMAND gets the paths in
      `PERSONAL_WALK_BROWSER_STORAGE_STATES`, separated by colons. A token is
      never on a command line or in an environment; curl reads it from a
      0600 cookie jar.
    - COMMAND may overwrite a file with its context's final state and must
      keep no other copy: no trace, screenshot or saved session. Anything
      else in the files, such as page storage, goes with the folder.
    - Afterwards, and on a signal, the helper signs out every Dev session
      token it made or finds in those files. It fails the run if the server
      still knows one, naming its id, or if a file can't be read.

    The idp mints a session token only at sign-in, so a walk's sessions
    never change token. A `kill -9` of the helper skips the sign-out: up to N
    sessions then live for 8 hours after their last use. Revoke them by the
    ids the run logged.
  - `with-dev-personal-walk.sh --identity invitee …` does all of the above
    as the synthetic invitee (`provision-dev-invitee-user.sh`, OpenBao
    `apps/codewire/dev/ci-invitee`), for a walk that needs a second person,
    such as removing a member from an organization (#3586). Its document is
    checked against the invitee's email. `--document-stdin` is refused with
    it, because only the personal-walk identity has a CI reader (#6302).
  - `scripts/runtime/dev/personal-credentials-walk.sh`, run under it, adds a
    synthetic Anthropic API key, selects it in a profile, creates a Sandbox
    with that profile, checks that the server refuses it a billing write
    with `permission_denied`, and deletes all three by id. With `--sweep` it
    reports what the account holds that is older than a day, and deletes
    nothing.
  - It holds only synthetic, canary-marked credentials. A real provider key
    on it is an incident: revoke it at the provider and delete it here by
    id.
- **Secrets:** nobody pastes a real API key or token into a chat or a
  command line. API keys and the Claude setup token are walked with synthetic
  values, which prove every step up to the provider refusing them. Only the
  provider sign-ins (the Codex and GitHub device codes, the Claude browser
  sign-in) need a person, asked for once in a batch.
- Name everything the walk creates with one prefix, delete exactly those
  names afterwards, and put back any account setting the walk changes, such
  as the default profile.

## Every setup's steps

Each setup below runs the same five steps on each surface. The section lists
only what differs.

1. **Enrol:** `cw credentials --local|--cloud …` as the section says. Expect
   the same prompts and screens in both placements, as the owner approved
   them (2026-11-15, private-docs `designs/2026-11-15-credentials-screens.html`):
   a title line `Connect PROVIDER as NAME, on this computer` (or `in your
   Codewire account`), the step, then one result line
   `✓ PROVIDER connected as ACCOUNT`. Each section shows its screen.
   The result line is on stdout and the screen on stderr. With
   `--output json`, stdout holds only the credential, in `list --output
   json`'s shape. Connecting a name that already exists asks once, the same
   in both placements (#4717, C2), naming no ID or revision:
   `Reconnect Codex "NAME" on this computer? It stays in its profiles and
   becomes active; its expiry is kept.` A status other than active follows
   the name (`"NAME" (expired)`), and a Claude token's question ends `its
   one-year expiry restarts`. `--yes` answers it; with no terminal and no
   `--yes`, `connect` stops at once and names `--yes`. Not yet observed.
   Locally, a `connect` checks that the store accepts a write before the
   provider step: an older store with a local VM running, or a missing or
   locked keychain, stops `cw` before any code or link appears, saying what
   to do, and nothing is saved.
   Locally, a keyring that doesn't answer (a hidden unlock prompt, a stuck
   daemon) is shown within a second, on stderr: `Waiting for your keyring
   (Secret Service) to answer · unlock it if it asks`, or `your login
   keychain` on macOS. The same line shows while a command waits behind a
   store call another command left unanswered (a `cw doctor` that gave up,
   say): the name check before the key is asked for, a rotate's lookup, and
   a connect's checks before the provider step (#5271; not yet observed).
   When it gives up (the keyring's bound is 2 minutes, so a
   person can still answer a prompt), every local connect, add, generate and
   rotate says `your keyring (Secret Service) didn't answer within 2 minutes,
   so your WHAT wasn't saved; unlock it, or restart it, then run this again`,
   with `→ systemctl --user restart gnome-keyring-daemon` (on macOS, the login
   keychain and `→ security unlock-keychain`). It shows no gRPC or transport
   text and exits non-zero. The authority never made that write ready, so
   nothing lists or uses it; a stray value can stay in the keyring until the
   pending row's cleanup removes it, and is never used (cw-network,
   2026-11-18, #5271). `cw doctor` asks a local credential authority that is
   already running (never starting one) for a test write: a missing, locked
   or unanswering local store is a warning with the same next step, and one
   that doesn't answer within 10 s says so. Piped, the waiting line is one
   plain line; with `--output json` there is none. Walk it only inside a private
   D-Bus session (`scripts/ci/verify/lib/local-smoke-isolation.sh`) with its
   keyring stopped, never the host's keyring (#5271). Not yet observed.
   A save refused after the provider step says why in fixed words and that
   nothing was saved, with one `→` command, the same in both placements:
   the name is in use, the credential was deleted or changed during the
   sign-in, GitHub is already connected, or (on this computer) the keychain
   is locked or missing, naming the file `CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`
   sets. Any other refusal says only that the store refused it and nothing
   was saved. Only a lost connection or a timeout leaves the outcome
   unknown ("may or may not be saved", `→ cw credentials --local list`). No
   RPC code, internal name or store or service text is shown (#4826). Not
   yet observed.
2. **List:** `cw credentials --local|--cloud list` and `list --output json`.
   Expect the credential with its provider, kind, status `active` and, where
   the provider gives one, an account hint.
3. **Profile:** `cw credentials --local|--cloud --profile P set SLOT NAME`,
   then `--profile P get`. Expect the slot to name the credential. Once
   #4944 lands, `--profile P use NAME` does the same without the slot, and
   the question after the enrol step is section 18's. Not yet observed.
4. **Use:** a local VM created with `cw create --local --profile local:P …`,
   or a hosted Sandbox created with `cw create --cloud --profile P …`, then
   the section's check inside the environment. When one of P's credentials
   is revoked, expired or needs reconnecting, the create, and `cw update`
   with that profile, still succeed and print on stderr, before the next
   step, an attention block per such credential: for example `! Claude (sign-in)
   'walk' in profile work is revoked` with the indented reconnect command
   `cw credentials --cloud connect claude --name walk` (`--local` for a local
   VM, #5545). Not yet observed.
5. **Remove:** `cw credentials --local|--cloud delete NAME`, or Settings →
   Credentials → row menu → **Delete** (#7263: observed on Dev, 2026-12-07,
   Dev source `a2bc4cd89f`, `promote-dev` #100698; local VM and live
   bound-Sandbox refusal not yet observed).
   - A credential selected by one or more profiles — including while one or more
     Sandboxes or local VMs are bound to a current or earlier revision selecting
     it — is detached from current profile revisions automatically (each
     affected profile advances to a new revision without it) and deleted in one
     step, whether active or already revoked (#7263, #7819). Bound Sandboxes and
     local VMs immediately stop receiving the deleted credential without
     crashing or losing other credentials in the same profile (not yet observed
     on Dev for bound Sandboxes).
   - In the CLI, `cw` asks once ("Revoke and delete local credential "NAME"?"
     for an active one, naming any profiles it will be removed from). `--yes`
     goes ahead without asking. With no terminal, it refuses and names `--yes`.
   - In the dashboard, an active or revoked non-GitHub credential offers
     **Delete** directly in its row menu, with plain dialog copy explaining
     what deleting does, naming any profiles it will be removed from, and
     noting provider-side access.
   - An active credential is revoked first, then deleted. If the revoke
     succeeds and the delete fails or may not have landed, `cw` says it was
     revoked but may not have been deleted, and to run `delete` again.

   Expect it gone from `list`, and one line saying what remains at the
   provider; the section says what that is. `revoke NAME` asks the same
   way.

## 1. `cred-github`: connect GitHub

- **Enrol:** `connect github --name NAME`. A device code, approved by a person
  at github.com/login/device. Expect, with the code alone on its line (bold
  at a terminal):

  ```text
  Connect GitHub as NAME, on this computer

    Open this link to sign in:
    https://github.com/login/device

    Enter this code:
    K7QF-2M9X
  ```

  then `✓ GitHub connected as LOGIN`. The copy key and the waiting line
  under the code come with #4885. Locally, the next line names what the
  sign-in can reach: your own account as `LOGIN (all repositories)` or
  `LOGIN (selected repositories)`, and every other account where the App is
  installed, another person's or an organization's, only as "repositories
  you can access in ACCOUNT", never with that installation's own selection.
  Walk it with a login that is a collaborator on one repository of another
  user's account where that user installed the App on all repositories
  (#5443). Not yet observed. A second connection under another name is
  refused, saying "GitHub is already connected as NAME" and how to
  reconnect it.
- **No App installation:** with the Codewire GitHub App installed on no
  account the approving GitHub login can use, both placements stop after the
  approval, save nothing, and say the same sentence (in the cloud after the
  `Save the sign-in in your Codewire account:` label):

  ```text
  the Codewire GitHub App is not installed on any account this GitHub login can use; install it, choose the accounts and repositories, then connect again: https://github.com/apps/codewire-sh/installations/new
  ```

  The link is the install page of the App the connection uses: locally the
  Codewire App's, which `cw` carries; in the cloud the one the server sends
  for its own App, which on Dev and Production is the Codewire App, so the
  line is the same. A server that sends no link, or one that isn't exactly a
  GitHub App install page, gets the sentence without the `: LINK` ending,
  never another App's link. After installing it there, the same
  `connect github` succeeds. In the cloud it never says "acknowledgement is
  unknown" for this (#5479). A
  Codewire server whose GitHub App settings are missing refuses before any
  code with "GitHub App authorization is not configured on this Codewire
  server; no platform credential was changed; ask an administrator to finish
  the GitHub App setup" (#5303). At startup, the dashboard refuses to start
  when only one of `GITHUB_APP_SLUG` or `GITHUB_APP_CLIENT_ID` is set, or when
  `GITHUB_APP_REQUIRED=true` and either is missing, naming the missing setting
  and never its value; a self-hosted install with neither set and
  `GITHUB_APP_REQUIRED` unset/false still starts and logs a startup warning
  naming the unset settings (not yet observed on Dev, #5303). On Production,
  the owner reported connecting GitHub working on 2026-11-15 and 2026-11-18
  after `v0.4.21` (#4899, #5303).
  - Observed 2026-12-06 on released `cw v0.4.59` (`551ffbdcce`, PGP- and
    SHA-256-verified from `releases.codewire.sh/cw/v1/channels/stable.json`):
    - Live Dev (`https://codewire-dev.sh`, Dev source `eb8ae62169`,
      `codewire/deploy` `3a8f9c12`, `promote-dev` #98131) via
      `with-dev-personal-walk.sh` (synthetic account with no GitHub
      connection): `cw credentials --cloud connect github --name
      github/walk-5479` refused pre-challenge (`A credential's name can't start
      with github/, which reads as a provider; choose another name`, exit 1);
      `cw credentials --cloud connect github --name walk-5479-dev` in a PTY
      opened the `EnrollGithub` stream and rendered `Connect GitHub as
      walk-5479-dev, in your Codewire account`, `https://github.com/login/device`,
      `Press c to copy the link`, `Enter this code:` with an 8-character device
      code, and the waiting line; Ctrl-C exited 1 with zero credentials saved
      (`cli_sign_in_ended=true`).
    - Shipped `cw v0.4.59` binary against a loopback h2c ConnectRPC server
      emitting `GithubDeviceChallenge` followed by `failed_precondition` with
      `google.rpc.ErrorInfo` (`reason=CREDENTIAL_GITHUB_INSTALLATION_REQUIRED`,
      `domain=codewire.sh`): rendered `x Save the sign-in in your Codewire
      account: the Codewire GitHub App is not installed on any account this
      GitHub login can use; install it, choose the accounts and repositories,
      then connect again: https://github.com/apps/codewire-sh/installations/new`
      for a valid `install_url`, and stripped the `: LINK` suffix when
      `install_url` was omitted or untrusted (`https://evil.example/...`),
      never printing `"acknowledgement is unknown"`. `cargo test -p codewire
      credentials::tests::github` passed 8/8 (including exhaustive
      classification of every `credential-service` mutation reason).
    - Not yet observed on live Dev: completing the real GitHub OAuth device
      approval on a human GitHub account that has no installation of the
      Codewire GitHub App (synthetic Dev accounts never connect a real outside
      GitHub account, and `codewire-e2e` already has the App installed).
- **Ctrl-C:** pressed after approving the device code and before the save,
  it saves nothing and says so ("canceled; no credential was changed").
  Not yet observed.
- **A slow approval:** in the cloud, approving the code five minutes after
  it is shown still connects, through the public gateway; the service's
  heartbeats keep the stream open (#6384). Before them, an approval after
  about two minutes ended "GitHub enrollment acknowledgement is unknown" with
  nothing saved. Not yet observed.
- **A service roll during the approval:** in the cloud, a credential-service
  roll that starts after the code is shown doesn't end the connect. The
  stopping service lets the approval finish for as long as its drain allows,
  and approving the code still connects (#6535). The drain is
  `CREDENTIAL_SHUTDOWN_DRAIN_SECONDS`: 270 s by default, and 930 s, the whole
  15-minute code, where the deployment also gives the Pod a 960 s grace.
  Before this, the roll ended it with "GitHub enrollment acknowledgement is
  unknown" and nothing saved. Partly observed on Dev, 2026-12-13 (source
  `8a2b0a1e95`, `cw v0.4.80`): a live `codewire-credential-service` rollout
  completed in 12 s while the draining Pod kept a pending `EnrollGithub` stream
  open across two rollouts (>4.5 min, holding 3→1 idle DB connections) and new
  RPCs routed to the new Ready Pods; deleting still-`Running` Pods by exact
  name with `--grace-period=1` before a security-release roll cut the pending
  enrollment in 2 s with `"GitHub enrollment acknowledgement is unknown"` and
  0 saved credentials. Approving the code on a real GitHub account across a
  roll not yet observed.
- **An unapproved code:** when the code expires before it is approved, the
  connect says "GitHub was not approved in time; no platform credential was
  stored; connect again for a new code" (#6535). Not yet observed.
- **Profile:** every profile includes the one GitHub connection; `set github`
  is refused. A profile with only GitHub is section 19 (#5480; not yet
  observed).
- **Use:** `git clone` of a private repository the connection can read, inside
  the environment, through the broker's GitHub route. Expect the clone to
  succeed, with no GitHub token in the environment or on its disk.
- **A failed check's log** (#5737): in the environment, for a repository with
  a failed workflow run, `gh run list -R OWNER/REPO` lists it and
  `gh run view RUN -R OWNER/REPO --log-failed` prints the failing job's log.
  Expect:
  - the log text, with no signed URL, `Location` header or GitHub token in
    the output, the environment or the broker's log;
  - the same under the `locked` network policy with GitHub allowed by rule,
    since the broker, not the guest, fetches the log;
  - `gh run rerun RUN` refused and never sent: `placeholder_outside_route`
    through the interception front door, `request_not_forwarded` on the
    loopback route. `gh` prints the refusal's message, so the code is read
    with `gh api -X POST repos/OWNER/REPO/actions/runs/RUN/rerun`;
  - before an installation's owner accepts the App's `actions`: read, GitHub's
    own 403 from `gh run list`, and every other GitHub command working.

  Walk it on a local VM and a hosted Sandbox with codewire-e2e's test
  repository. Observed 2026-11-24, with a workflow whose one step fails:
  - Linux local VM, a build of #6323 at b216d9758: the log, the `locked`
    line and the rerun's `placeholder_outside_route` (#5737 comment 139451).
  - Hosted Sandbox on Dev, source 694706e71: the log and the rerun's
    `placeholder_outside_route`, with no `github log redirect refused` in
    the credential service's log (#5737 comment 139909). Under the `locked`
    line's policy, `example.com` and the log host didn't resolve inside the
    Sandbox while the log still came back (#5737 comment 140296).
  - Mac local VM (M3), `cw` from main at 7a380f3f9: the log, the `locked`
    line, the 48-character `cwp1_` placeholder and the rerun's
    `placeholder_outside_route` (#5737 comment 140347).
  - Not walked: the state before an installation's owner accepts `actions`:
    read. The test installation has already accepted it.
- **Remove:**
  - In the cloud, deleting a connection made through the GitHub App asks
    GitHub to revoke its access token, and `cw` says whether GitHub confirmed
    it.
  - Locally, `cw` can't ask (it needs the GitHub App's secret).
  - Either way, GitHub keeps your authorization of Codewire until you revoke
    it at github.com/settings/apps/authorizations, and `cw` names that page.
  - In the dashboard, Settings › Credentials › **Disconnect GitHub** does the
    same: it revokes the connection first, which asks GitHub to revoke its
    access token, then removes it, and says whether GitHub confirmed. It says
    the Codewire app stays installed on GitHub and names
    github.com/settings/installations to uninstall it. If the revoke fails,
    nothing is removed. If the revoke succeeds but the removal fails, the
    dialog says GitHub is disconnected but Codewire couldn't remove its
    record, and to disconnect again to finish; until then the card reads
    Disconnected. Not yet observed.
- **Dashboard first-time GitHub App install chain (#6987):**
  - In Settings → Credentials, clicking **Continue to GitHub** on a GitHub
    account without the Codewire GitHub App installed automatically redirects
    from `/api/v1/github/oauth/callback` (`CREDENTIAL_GITHUB_INSTALLATION_REQUIRED`)
    to `https://github.com/apps/<slug>/installations/new` with a short-lived,
    session-bound `codewire_github_app_install` cookie (preserving any
    remembered organization and `creation_draft`). Clicking **Configure GitHub
    access** from the unconnected dialog sets the same cookie before redirecting
    to GitHub App installation.
  - When GitHub returns to `/settings/credentials/?setup_action=install` (or
    `update`) with that valid session-bound cookie, Codewire immediately
    consumes the cookie and chains into a fresh GitHub OAuth authorize redirect
    marked as a post-install attempt, then lands on `/settings/credentials/`
    with `"GitHub connected through the GitHub App."` (or on
    `/{slug}/onboarding/ai` when started from onboarding).
  - If `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` still occurs on that
    post-install attempt (or GitHub returns `setup_action=request` pending
    organization admin approval), Codewire stops instead of looping and opens
    `#connect-github` with the installation-required alert and **Install GitHub
    App** as the primary focused action. An external or uninitiated visit to
    `/settings/credentials/?setup_action=install` without the session-bound
    cookie never auto-redirects.
  - Not yet observed.
- **Dashboard connected state and org access (#6950):**
  - When GitHub is already connected, Settings › Credentials › **Add
    credential** keeps the GitHub action button and labels it
    `Connected as @<handle>` instead of `Connect GitHub`. Clicking it opens the
    **GitHub connection** dialog showing the connected handle, its status,
    **Configure GitHub access** (`https://github.com/apps/<slug>/installations/new`,
    opening in a new tab to add organizations or repositories), **Reconnect**,
    and **Disconnect**.
  - The connected GitHub row's `•••` menu also links directly to **Configure
    GitHub access** above **Reconnect** and **Disconnect GitHub**.
  - Not yet observed.
- **A running Sandbox while the connection changes** (#6093): disconnect
  GitHub, or let a refresh fail, while a hosted Sandbox that uses it runs.
  The Sandbox keeps its Pod: `cw info SANDBOX` shows no restart. Its next
  `git clone` or `gh` call is refused as needing a reconnect, and after
  `connect github` the same command works, still on the same Pod.
  - Observed on Dev, 2026-11-24, Dev source `deb79fc5e2` (#6129, #6093):
    with GitHub active in a running Sandbox (`git ls-remote` rc 0, `gh api
    user` reading the test login, `GH_TOKEN` a 48-character `cwp1_`
    placeholder), disconnecting GitHub (`cw credentials --cloud delete …`)
    revoked the access token at GitHub while the Sandbox kept the same Pod
    UID across probes with no restart; subsequent `git ls-remote` calls were
    refused with rc 128 (`remote: Codewire: the GitHub credential this
    environment uses needs reconnecting`). A fresh Sandbox created after
    reconnect received GitHub and kept it across stop/start. (Three refusal
    UX gaps were noted during the disconnect probe: `gh` failed to parse the
    plain-text refusal as JSON, one intermediate probe hit a TLS handshake
    EOF, and new processes saw `GH_TOKEN=codewire-managed`.)
  - Observed on Dev, 2026-11-29, Dev source `5f93780a58` (`codewire/deploy`
    `9440a6c790`, #6093): a Sandbox created with GitHub disconnected (`git
    ls-remote` rc 128, `gh api user` rc 4, `GH_TOKEN` empty) stayed on the
    same running Pod with no restart or recreate when GitHub was reconnected
    while it ran; stopping and starting the Sandbox applied the GitHub
    managed clients on the next start (`git ls-remote` rc 0, `gh api user`
    rc 0, `GH_TOKEN` 48-character `cwp1_` placeholder).
  - Not walked: a live `refresh_failed` state on Dev (covered by unit and
    database tests), and reconnecting while the same Pod that originally
    held GitHub before disconnect is still running.

## 2. `cred-codex-sign-in`: connect Codex with ChatGPT

- **Enrol:** `connect codex --name NAME`. "Enable device code authorization
  for Codex" in ChatGPT's Security settings first, then a device code,
  approved by a person. Expect the GitHub screen with
  `Connect Codex as NAME, …`, the link `https://auth.openai.com/codex/device`
  and its code, then `✓ Codex connected as ACCOUNT`.
- **Ctrl-C:** pressed after approving the device code and before the save,
  it saves nothing and says so ("canceled; no credential was changed").
  Not yet observed.
- **A slow approval:** as for GitHub (section 1), five minutes in the cloud
  still connects (#6384). Not yet observed.
- **A service roll during the approval:** as for GitHub (section 1), a
  credential-service roll after the code is shown still connects (#6535). Not
  yet observed.
- **Profile:** `set codex NAME`.
- **Stopped mid-refresh:** as for a Claude sign-in (section 6), #5177. Not
  yet observed.
- **Use:** `codex` in the environment. Expect Codex signed in with the
  ChatGPT plan (`/status`), a model answer through the broker, and Codex's
  `auth.json` holding no refresh token.
- **A 401 the broker returns:** where the broker serves Codex (the proxy
  route, with no delivered login, or interception), a provider 401 to a
  sign-in refreshed in the last ten minutes reaches Codex as the provider
  sent it, with no forced refresh (#4974, walked on Kind). What Codex then
  shows a person is not yet observed. In the Kind suite's session, which
  forces the proxy provider beside a delivered login, Codex waited on its own
  token refresh until the session timed out.
- **Remove:** in both placements, delete (and revoke) also asks OpenAI to
  revoke the sign-in, and `cw` says whether OpenAI confirmed it. Locally the
  authority asks through a confined one-shot executor, never itself. An older
  authority doesn't ask, and `cw` says the sign-in stays valid until it
  expires, and that you can sign out of all ChatGPT devices under Settings →
  Security.

## 3. `cred-openai-key`: add an OpenAI API key

- **Enrol:** `add openai --name NAME`, with a synthetic key from stdin.
- **Profile:** `set openai NAME`.
- **Use:** a Codex request on the API-key route in the environment. Expect the
  broker to forward it with the synthetic key and OpenAI to refuse it as
  invalid, with no key in the environment.
- **Remove:** `cw` says the key itself is revoked only in OpenAI's console.

## 4. `cred-anthropic-key`: add an Anthropic API key

- **Enrol:** `add anthropic --name NAME`, with a synthetic key from stdin.
- **Profile:** `set anthropic NAME`.
- **Use:** `claude -p "hi"` in the environment. Expect Claude Code in its
  API-key form, the broker forwarding the synthetic key and Anthropic
  refusing it, with no key in the environment.
- **Remove:** as for OpenAI, the console.

## 5. `cred-claude-setup-token`: connect a Claude setup token

Issues: #4945 (the command), #4714 (local).

- **Enrol:** `connect claude-token --name ci`. Expect:

  ```text
  Connect Claude (token) as ci, on this computer

    Run `claude setup-token`, then paste what it prints.
    Token > (hidden)
    Got it (108 characters).

  ✓ Claude (token) connected as ci · expires 15 Nov 2027
  ```

  with a synthetic `sk-ant-oat01-…` token at the prompt, or piped to stdin
  with no terminal (no prompt then). The date is one year from now, and
  `list` shows it with the kind `Claude (token)`. Locally, the store is
  checked before the prompt, as for every connect.
- **Replace:** `connect claude-token --name NAME` again asks once (or takes
  `--yes`), naming the token it replaces, and restarts the year. `rotate
  NAME` refuses and prints that `connect` as its `→` line.
- **Alias:** `add claude-subscription --name NAME` prints
  `→ cw credentials --local connect claude-token --name NAME` (or `--cloud`),
  then does the same.
- **Help:** `cw credentials connect --help` and the guided picker
  ("What do you want to connect?") list `Claude (sign-in)  your subscription;
  shows your plan and usage` and `Claude (token)  your subscription; uses
  claude setup-token`, after Codex and GitHub (step 15).
- **Profile:** `set anthropic NAME`.
- **Use:** `claude -p "hi"`. Expect Claude Code in its token form
  (`CLAUDE_CODE_OAUTH_TOKEN` set to Codewire's placeholder, no token on
  disk), the broker forwarding the synthetic token and Anthropic refusing
  it.
- **Remove:** after `Local credential "NAME" deleted.` (or `Cloud
  credential …`), `cw` says "That removed Codewire's copy only: the token
  keeps working at Anthropic until it expires, or until you revoke it in your
  Claude account."

## 6. `cred-claude-sign-in`: connect Claude by signing in

Issues: #4714 (local), #2559 (cloud).

- **Enrol:** `connect claude --name NAME`. Both placements show the same
  screen:

  ```text
  Connect Claude (sign-in) as NAME, on this computer

    Open this link to sign in:
    https://claude.com/cai/oauth/authorize?code=true&client_id=…&state=…

    Paste the code Claude shows after you sign in > (hidden)
    Got it (87 characters).

  ✓ Claude (sign-in) connected as ACCOUNT
  ```

  A person signs in with a Pro, Max, Team or Enterprise plan and pastes the
  `code#state` Claude shows. The copy key under the link comes with #4885.
  Locally, the store is checked before the link appears, as for every
  connect (see "Every setup's steps").
- **List:** KIND `Claude (sign-in)` in both placements, and
  `"authentication_kind": "claude_sign_in"` in both placements' JSON, with
  the Claude account's email as its `account_hint`.
- **Profile:** `set anthropic NAME`.
- **Use:** in the environment, `~/.claude/.credentials.json` holds
  `claudeAiOauth` with the plan's `subscriptionType`, exactly Claude Code's
  six scopes, and Codewire's placeholder refresh token. Then:
  - `claude -p "hi"` answers;
  - Claude Code's `/status` names the plan;
  - `/usage` shows the subscription's usage.
- **States:** a reconnect of the same name asks first (or takes `--yes`); a
  value that isn't `code#state` gets one retry, then a refusal; an expired
  sign-in says to start again; Ctrl-C after pasting the code and before the
  save saves nothing and says so ("canceled; no credential was changed"),
  not yet observed.
- **Store check after a `cw` update** (#4826), locally, with a store the
  earlier `cw` left running, which can't check itself first:
  - with a local VM running, piped or declined: before the link, `cw`
    prints `! Your local VMs NAME still run on the cw you updated from, and
    so does your local credential store, so it can't be checked before you
    sign in. Restarting them on this cw moves it here.` and
    `→ cw upgrade --vms`; the store
    stays, and the connect goes on without the check. After the VM is moved,
    `cw credentials --local list` still shows the credential;
  - with a local VM running, at a terminal: `cw` offers the restart; on yes
    the VM restarts on this cw, the store is replaced, the check runs and
    the same connect goes on to the link (`docs/dev/LINUX-LOCAL-VMS.md`,
    "Credentials after an upgrade", #5238);
  - with no local VM running: the store is replaced before the link, and the
    check runs; with the login keychain locked, the connect stops there,
    saying the keychain is locked and how to unlock it, before any link.

  Observed on a Linux host, 2026-11-19 (#5238), #5461 at e2a402b342 against
  VMs left on released v0.4.22, in the credentials smoke's private HOME and
  Secret Service: piped, the notice and `→ cw upgrade --vms` came before the
  link and the VM kept running; at a terminal, declined, the same; accepted,
  `old-run` stopped, started on this cw, and the connect went on to the
  link, where Ctrl-C saved nothing; `credentials --local list` still showed
  the earlier key; a second connect, once the store was this cw's, printed
  no notice. Not yet observed: a store the earlier `cw` left with no VM
  running, the locked keychain, and a Mac.
- **Stopped mid-refresh:** a local store whose authority stopped during the
  sign-in's refresh (killed, a crash or a power loss) still opens, and
  `cw credentials --local list` shows the sign-in refreshed, as it was, or
  `refresh_failed`, with `cw create` and `cw start` saying it "needs
  reconnecting" (#5177). Observed 2026-11-21 on a Linux local VM, main at
  a7b8429ab5, with the featured build's synthetic sign-in: the authority killed
  with the refresh started, the store reopened listing `refresh_failed`, a
  guest call refused `credential_needs_reconnect`, and the VM stopped and
  started.
- **Rate-limited refresh** (#4975): a refresh the provider answers 429 keeps
  the sign-in, `cw credentials list` shows it as before, and the next refresh
  waits for the provider's `Retry-After`; a refusal after that wait reads
  **Reconnect needed**. The same for Codex and a GitHub App login. Observed
  through the broker's `refresh_rate_limited` log lines and the outcome after
  the wait on Dev and Production, never by provoking a 429. Not yet observed.
- **Provider refuses the connection on refresh** (#5290): with a due sign-in
  whose provider token host resolves but refuses the TCP connection (or fails
  the TLS handshake before any request byte is written), the request fails with
  `upstream_failed` (502), the refresh attempt is recorded as not sent rather
  than failed, `cw credentials list` still shows the sign-in active (not
  `refresh_failed`), and once the provider accepts connections again a later
  request refreshes the sign-in and succeeds. A failure after request bytes are
  written still ends the sign-in as `refresh_failed`. The same for Codex,
  Claude, Antigravity and GitHub App sign-ins. Not yet observed.
- **Remove:** `cw` says the sign-in keeps working at Claude until it expires,
  or until you sign out of other sessions in Claude's settings.
- **Dashboard:** Settings → Credentials → Add credential lists "Connect
  Claude" before "Claude (token)", with no description under it. Its dialog,
  "Connect Claude", asks only for a name. Press Continue; expect **Open Claude
  to sign in**, a `https://claude.com/cai/oauth/authorize?` link that opens in
  a new tab, and the one sentence "Sign in to Claude with the account whose
  plan you want to use. Claude then shows a code: copy it and paste it here."
  Sign in, copy the `code#state` Claude shows, paste it into the code field
  (nothing shows) and press **Connect Claude**. Expect a row reading
  "Claude" with the Claude account's email, offering
  **Reconnect**, and no "(sign-in)" or "Claude sign-in" anywhere on the page.
- **Dashboard states:** a paste that isn't `code#state` reopens the dialog
  with the name kept and the field empty, ready for another paste; a refused
  code, or a sign-in started 15 minutes ago or more, says to start again;
  **Reconnect** repeats the dialog for that credential and keeps its profiles.
- **Gotchas:** after a `cw` update, the first local `connect claude` may
  replace the credential store the previous `cw` left running (starting the
  local VM supervisor, as a VM command does); with a local VM running, it
  offers to restart the VMs on this `cw` first, as above.
- **Observed:**
  - Linux local VM, #4798 at f5657302c, 2026-11-15, isolated HOME and Secret
    Service:
    - steps 1–4: the owner's sign-in, listed as `claude_sign_in` with a
      hint; a VM with `--no-network` got the login file (subscription `max`,
      the six scopes, the placeholder refresh) and only `ANTHROPIC_BASE_URL`;
      `claude -p` answered through the broker with no API key in the store;
    - against a store a v0.4.18 `cw` had left running, the check replaced it
      before the browser step (at 5781cec6e the same run had completed the
      sign-in and been refused);
    - `/status` and `/usage`: not yet observed.
  - Mac local VM (M3, cw-dogfood), 2026-11-15:
    - at 0d133e2e0 (#4868 before its fix, with a diagnostic guest): stored,
      but Claude Code reported "Not logged in". The store admitted every
      login lease, yet the guest got "unavailable" for each, because the
      broker's Seatbelt profile denied the `/usr/bin/id` that #4868's
      keychain lookup ran; those denials were the only ones for `cw`;
    - at b4541bf05 (the store opened before Seatbelt), after the authority
      restarted: the guest wrote the login (`delivered`, `checked: Written`,
      then `Current`), and `~/.claude/.credentials.json` (0600) held
      `claudeAiOauth` in a diagnostic VM and in one on the shipped guest; no
      Seatbelt denials;
    - `claude -p`, `/status` and `/usage`: not yet observed; the guest had
      no network (#4948).
  - Mac local VM (M3), cw v0.4.24 from the published installer, macOS
    27.2.1, 2026-11-19, a scratch HOME and a throwaway keychain, a real
    sign-in, with the front door on (#3999 comment 117487): the login
    file's `accessToken` is a `cwp1_` placeholder and no `ANTHROPIC_*`
    variable is set; `claude -p` answered `ok`; `/status` showed "Login
    method: Claude Ultra account"; `/usage`
    showed the plan's weekly usage per model, with reset times.

## 7. `cred-ssh-key`: generate or import an SSH key

- **Enrol:** `generate ssh --name NAME`, or `add ssh --name NAME --key-file
  FILE` with a synthetic key. Expect the public key and fingerprint, and the
  GitHub hint.
- **Profile:** `set ssh NAME`.
- **Use:** `ssh -T git@github.com` in the environment after the public key is
  added to a test account, or `ssh-add -l` showing the key through the
  broker's agent route. Expect no private key in the environment.
- **Remove:** `rotate` is refused (enrol a new key instead). Delete removes
  it; the public key stays wherever it was added.

## 8. `cred-sign-in-screen`: the sign-in link, the copy key and the wait

Issues: #4850, #4717 (C2). The screens are the approved screens 3 and 4.

- **Entry points:** every browser sign-in, in both placements: `connect
  claude`, `connect codex` and `connect github`, and `cw login`.
- **States to exercise:** at a terminal; piped (`| cat` on stdout and
  stderr); `TERM=dumb`; `--output json`; over SSH; a code pasted at Claude's
  prompt that starts with `c`; one Ctrl-C and then a second one while a
  Codex or GitHub login waits; Esc at Claude's prompt.
- **Driving it:**
  1. At a terminal, `connect claude --name NAME`. Under "Open this link to
     sign in:" the link is clickable, and `Press c to copy the link` is
     under it. Press `c` before pasting: `✓ Copied`, and the link is on the
     clipboard. Over SSH it lands on the clipboard of the computer you type
     on. A pasted code that starts with `c` is taken as the code.
  2. `connect codex --name NAME`, then `connect github`. The same link and
     hint, "Enter this code:" with the code alone on the next line, then
     `◐ Waiting for you to approve in the browser… 0:14 · Ctrl-C to cancel`,
     counting. `c` copies the link. One Ctrl-C cancels and saves nothing; a
     second one ends `cw` at once (exit 130) with the terminal as it was.
  3. `cw login` at a terminal: its three stdout lines are unchanged, the
     link is clickable, and the hint and the waiting line are on stderr.
     The server's sign-in page must be an `https://` link, or `http://` to
     `127.0.0.1` or `[::1]` as written (a local Kind cluster); any other,
     an `http://` LAN address or a look-alike such as
     `http://127.0.0.1.example.com/` included, stops `cw login` with `the
     server sent a sign-in page that isn't a plain https link; nothing was
     opened`, and nothing is opened (#5422; not yet observed against Kind).
  4. Each again piped and with `TERM=dumb`: the plain URL, no hint, no
     waiting line, no escape sequences, and keys aren't read.
- **Proof:** pty output with escapes shown holds the OSC 8 hyperlink around
  the URL, and, after `c`, the OSC 52 sequence whose base64 payload is the
  URL, then `✓ Copied`. Piped output holds no ESC byte.
- **Gotchas:** `c` copies only before anything is typed; a code typed by
  hand that starts with `c` loses its first letter, but codes are pasted. A
  terminal that ignores OSC 52 shows `✓ Copied` without copying; on the
  desktop `pbcopy`, `wl-copy` or `xclip` copies as well. The link is no
  longer copied when the screen appears.
- **Observed:**
  - Linux local VM, #4885 at aea6abdb8 (built `cw`), 2026-11-16, a
    pseudo-terminal with `TERM=xterm-kitty` and a throwaway HOME and state;
    no sign-in was completed and nothing was saved:
    - step 1, `--local connect claude --name walk`: screen 4 as approved,
      with the OSC 8 link alone on its line and the hint under it. `c` at
      the empty prompt sent one OSC 52 and printed `✓ Copied`, then redrew
      the prompt. Bracketed paste was on while the prompt read and off after
      it. Esc cancelled with exit 1;
    - step 2, `--local connect codex --name walk`: screen 3 as approved, with
      the first-time note and its settings link under the title, the link
      and hint, the code alone under "Enter this code:", and the waiting
      line counting. `c` printed `✓ Copied` above the waiting line. One
      Ctrl-C printed `✗ Login cancelled; no credential was changed` and
      exited 1 at once, so a second Ctrl-C found `cw` already gone. The 130
      exit applies only while a cancel is slow, and that is not yet observed;
    - no OSC 52 was sent before `c`, in either walk.
  - GitHub, `cw login`, piped, `TERM=dumb`, over SSH, the cloud placement and
    the Mac: not yet observed.

## 9. `profile-revisions`: a profile's revisions, listed

- **Entry points:** `cw credentials --local --profile NAME revisions` and
  `cw credentials --cloud --profile NAME revisions`, each with `--output
  json`.
- **States to exercise:**
  - a profile with one revision;
  - a profile changed twice, so three revisions;
  - a profile name that does not exist, which exits non-zero in both.
- **Driving it:** with a throwaway `HOME` and a synthetic credential named
  `parity-revisions`, for each placement:

  ```sh
  cw credentials --PLACEMENT --profile parity-revisions set codex parity-revisions
  cw credentials --PLACEMENT --profile parity-revisions unset codex
  cw credentials --PLACEMENT --profile parity-revisions set codex parity-revisions
  cw credentials --PLACEMENT --profile parity-revisions revisions
  cw credentials --PLACEMENT --profile parity-revisions revisions --output json
  cw credentials --PLACEMENT --profile parity-missing revisions
  ```

  Then delete the profile and the credential.
- **Proof:** both placements print revisions 1, 2 and 3 oldest first, in
  the columns REVISION and CREDENTIALS, what each held by kind and name.
  Revisions 1 and 3 hold "Codex: parity-revisions". Revision 2 holds "none
  yet" locally, and in the cloud only "GitHub: account connection", which
  every cloud profile includes. IDs appear only in `--output json`, whose
  rows have the same fields in both, except that a cloud row has
  `github_connection` and no `owner`. One revision is shown with `--profile
  parity-revisions get --revision 2`.
- **Gotchas:**
  - The cloud walk needs a `cw login` session, not an organization API key.
    Profiles are personal, and the service refuses organization keys.
  - A cloud build from before #4887 refuses `revisions` with "cloud
    profiles have no revision list yet" ("platform history listing is not
    supported" before #5183). Check the CLI and Dev's source.
- **Observed:** not yet observed.

## 10. `profile-default`: the default profile a create uses

- **Entry points:** `cw credentials --local profiles default NAME` and
  `cw credentials --cloud profiles default NAME`; `cw credentials
  --PLACEMENT profiles list`; `cw create --local` and `cw create --cloud`
  with no `--profile` (and with `--no-profile` / `--no-credentials`);
  dashboard Settings → Credentials profile list and Create Sandbox profile
  picker.
- **States to exercise:**
  - a store with no profiles: create says nothing about a profile; dashboard
    Create Sandbox selects "No provider credentials";
  - the store's first profile: it becomes the default;
  - a second profile made the default: lists show it first (API, CLI,
    Settings → Credentials and Create Sandbox picker), CLI create uses it,
    dashboard Create Sandbox pre-selects it, and `--no-profile` /
    `--no-credentials` or choosing "No provider credentials" selects none;
  - deleting the default: refused;
  - local only, a store from before defaults (schema 5) with profiles: no
    default, so create uses no profile and says so, and a profile added
    afterwards does not become the default (#4717).
- **Driving it:** with a throwaway `HOME` and synthetic credentials named
  `parity-default-*`, for each placement:

  ```sh
  cw credentials --PLACEMENT --profile parity-default-a set codex parity-default-a
  cw credentials --PLACEMENT profiles list
  cw credentials --PLACEMENT --profile parity-default-b set codex parity-default-b
  cw credentials --PLACEMENT profiles default parity-default-b
  cw credentials --PLACEMENT --profile parity-default-b delete
  cw --PLACEMENT create --name parity-default-env
  cw --PLACEMENT create --name parity-default-bare --no-profile
  ```

  A bare word after `create` is read as a repository, so the name takes
  `--name`. Because the profile comes from the user's standing default (not a
  file), `create` needs no confirmation or `--yes` (#6291). Then delete the
  environments, make `parity-default-a` the default, and
  delete both profiles' credentials and `parity-default-b`.
- **Proof:**
  - `profiles list` lists `parity-default-a` first, marked default.
  - After `profiles default`, both placements print `Default profile:
    "parity-default-b".` with their own placement word.
  - The delete exits non-zero with `"parity-default-b" is your default
    profile and can't be deleted; make another profile the default first:
    cw credentials --PLACEMENT profiles default NAME`.
  - The first create prints `Credential profile: parity-default-b (your
    default; --no-profile creates without one)`, and its environment
    selects that profile. The second selects none.
  - On an upgraded local store with profiles, create prints `Credential
    profile: none (no default; set one with cw credentials --local
    profiles default NAME)` and selects none.
- **Gotchas:**
  - The local default needs authority protocol 18. A `cw` update while a
    local VM runs keeps the older authority, which has no default: stop
    the VMs and run the command again.
  - A cloud profile cannot be deleted while it is the default either. The
    walk's last profile stays until another is made the default.
- **Observed:** not yet observed.

## 11. `cred-delivery-diagnosis`: see why a credential didn't reach a local VM

Issue: #4882. The rules are in `docs/dev/SECRETS-AND-CREDENTIALS.md`,
"Diagnosing delivery in a local VM". Local VMs only: a hosted Sandbox's daemon
lines are in its Pod log.

- **Entry points:** `cw --local daemon logs ENV`.
- **States to exercise:**
  - a running VM whose profile holds a Claude sign-in: the writer's outcome
    and the admitted lease are both shown;
  - a running VM whose profile holds a synthetic Claude token: no login is
    written, and the lease for the model request is shown;
  - a running VM with no profile: the guest daemon part has lines, and the
    leases part says none are recorded;
  - a stopped VM: the guest daemon part says the VM is not running, and the
    leases recorded while it ran are still listed;
  - a VM still running on the guest it was started with before the `cw`
    update that brought this command: the guest daemon part says the guest is
    older and that a restart brings the lines. Drive it as
    [local-vm-upgrade.md](local-vm-upgrade.md) does: start the VM on v0.4.22
    or earlier, update `cw` without `--vms`, then run the command;
  - no credential authority running: the leases part says so, and the command
    starts none. No command stops an authority while a VM runs, so a test
    holds this state and the walk skips it.
- **Driving it:** with the throwaway `HOME` and store of
  [Before the walk](#before-the-walk), a synthetic token named
  `diag-token`, and environments named `diag-*`. The token is made in a
  shell variable and piped in, so it is never typed, echoed or recorded:

  ```sh
  DIAG_TOKEN="sk-ant-oat01-$(head -c 96 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 95)"
  printf '%s' "$DIAG_TOKEN" | cw credentials --local connect claude-token --name diag-token
  cw credentials --local --profile diag-profile set anthropic diag-token
  cw --local create --name diag-env --profile local:diag-profile --yes
  cw --local exec --in diag-env -- claude -p hi
  cw --local daemon logs diag-env
  cw --local create --name diag-bare --no-profile
  cw --local daemon logs diag-bare
  cw --local stop diag-env
  cw --local daemon logs diag-env
  ```

  A create that selects a profile shows its sources in the environment card;
  when the profile came from `--profile` or the user's default it proceeds
  without prompting, while a profile chosen by a configuration file asks
  `Create it? [y/N]` (answered with `--yes` off a terminal; #6291). In a fresh
  store `diag-profile` becomes the default profile
  (`profile-default`), so `diag-bare` needs its `--no-profile`. The sign-in
  state uses the profile from `cred-claude-sign-in` in place of
  `diag-profile`. Afterwards remove `diag-env`, `diag-bare`, `diag-profile`
  and `diag-token`, and unset `DIAG_TOKEN`.
- **Proof:**
  - The output has three heading lines, in this order: operations, guest
    daemon, credential leases. Every guest daemon line starts with `guest: `.
  - With the sign-in, the guest daemon part holds a line with
    `claude_login=Written` (or `Current` on a later check), and the leases
    part a line with the `claude-login` operation and route and the decision
    `admitted`.
  - With the synthetic token, the leases part holds a line for the model
    request with the decision `admitted`, at the environment's current
    generation, after Anthropic refused the token.
  - `diag-bare` lists no lease, and none of `diag-env`'s.
  - The three `daemon logs` outputs hold no part of the synthetic token, no
    credential name and no credential id: `grep -c -F -e diag-token -e
    "${DIAG_TOKEN:13:12}"` over them prints 0. Record the count, never the
    token. `cw`'s own connect and profile lines name `diag-token`; no output
    of any step holds the token.
  - The stopped VM's output says the VM is not running where the guest
    daemon lines were, and still lists `diag-env`'s leases.
- **Gotchas:**
  - Guest daemon lines live in the VM's memory: a stop or restart clears
    them, so read them before stopping a VM that failed.
  - Lease decisions live in the authority's memory: after it restarts the
    part is empty until the VM asks again.
  - A VM started before the update keeps its older guest until it restarts.
- **Observed:**
  - Linux local VM, #5237 at a8c2d9625, 2026-11-17, a `cw` and a runtime
    built from that commit, a throwaway `HOME` and Secret Service, both VMs
    with `--cpu 2 --memory 4GB`; the outputs are on #5237:
    - the token: `claude -p hi` exited 1 with Anthropic's "401 OAuth access
      token is invalid"; `daemon logs` showed the three headings, six
      `guest: ` lines (the logins cleared, onboarding prepared) and four
      lease lines, `slot=anthropic operation=messages route=anthropic-api
      decision=admitted credential=selected` at generation 1;
    - no profile: six `guest: ` lines, and "no lease decisions recorded for
      this environment since the credential authority started";
    - stopped: "guest daemon log unavailable: the VM is not running", with
      the same four lease lines;
    - the count over the three `daemon logs` outputs was 0, and no step's
      output held the token;
    - not yet observed: the sign-in state (`claude_login=Written` beside a
      `claude-login` lease), and a VM on the guest from before the update.

## 12. `cred-provider-unresolved`: a provider's name doesn't resolve when a local VM starts

Issue: #5286. The rules are in `docs/dev/SECRETS-AND-CREDENTIALS.md`, "A
provider that can't be looked up when a local VM starts". Local VMs only: a
hosted Sandbox's broker is the platform's.

- **Entry points:** `cw create --local --profile`, `cw --local start`, and
  the agent's requests in the VM.
- **States to exercise:**
  - a profile with one API key whose provider's name does not resolve on the
    host: create, and start after a stop;
  - a profile with two providers, one resolving and one not, and an SSH key;
  - the name resolving again while the VM runs;
  - the name resolving only to an address Codewire will not dial (a private
    one);
  - the host offline altogether.
- **Driving it:** with the throwaway `HOME` and private store of
  [Before the walk](#before-the-walk), synthetic keys, and the name made
  unresolvable for the host's `cw` (a resolver that does not answer for it).
  `scripts/ci/verify/smoke-local-credentials.sh` runs the core of it as
  `smoke-provider-unresolved`
  ([local-vm-credentials-smoke.md](local-vm-credentials-smoke.md)): steps 1,
  2 and 5, the refusals of step 3, and the broker's recovery of step 4. By
  hand:
  1. `cw credentials --local add anthropic --name unres-anthropic` and
     `add openai --name unres-openai`, keys from stdin; `set` both in
     profile `unres`, with an SSH key.
  2. `cw create --local --name unres-env --no-file --profile local:unres
     --yes`, with one provider's name unresolvable.
  3. In the VM, a request on each provider's route, and `ssh -T` through the
     profile's key.
  4. Make the name resolvable, wait a minute and a half, and repeat the
     request.
  5. `cw --local stop unres-env`, `cw --local start unres-env` with the name
     unresolvable again; then remove the VM, the profile and the keys.
- **Proof:**
  - step 2 succeeds, in the time a create with `--no-profile` takes plus at
    most five seconds;
  - the resolving provider's request reaches it (a synthetic key gets the
    provider's own 401), SSH signs, and the other provider's request gets
    502 with `Codewire: PROVIDER couldn't be reached; try again.`;
  - the credential service's `brokers.log` has `broker_ready` with
    `unresolved=` naming exactly the unresolvable host;
  - after step 4 the request reaches the provider with no restart, and the
    log has a later `broker_ready` without that host;
  - with a sign-in in the profile and its token host unresolvable, the
    sign-in is still usable once the name resolves: no refresh was begun
    while it did not.
- **Gotchas:**
  - A host firewall that filters by process may answer the broker's lookup
    and not another `cw` process's, or the other way round: the lookup that
    counts is the broker's own (`cw __local-credential-broker`).
  - A `cw` built against the system C library uses its resolver, whose
    timeout may be longer than five seconds.
- **Observed:**
  - Linux, released v0.4.22, 2026-11-18: failure observed, the symptom #5286
    fixes. In the smoke library's private store, with a synthetic Anthropic
    key in the profile and the broker's lookup of `api.anthropic.com`
    dropped by the host's firewall, `cw create --local --profile` failed
    twice with `create_failed` and "the local VM runtime gave no cause";
    each broker ended `CW_BROKER_EXIT stage=provider.resolve kind=other`
    5.02 s after its start, and `brokers.log` read `broker_not_ready
    reason=lease_closed_before_ready … error=-`. With the lookup answered,
    the same create started and `broker_ready` came after 0.2 s.
  - Linux, a static `cw` built from #5295 at bdcb89c00, 2026-11-18, in the
    smoke library's private store with made-up keys, the host's firewall
    dropping this `cw`'s broker lookups of `api.anthropic.com` and
    `api.openai.com`. Step 2 succeeded; `broker_ready` came after 5.07 s
    with `unresolved=api.anthropic.com/api.openai.com`. Both routes answered
    502 `Codewire: PROVIDER couldn't be reached; try again.`, and `ssh-add
    -l` in the VM listed the profile's key. With `api.openai.com` answered
    again, the regular replacement 510 seconds after the broker's start came
    up with `unresolved=api.anthropic.com`, and OpenAI answered the made-up
    key itself (401) with no restart. Step 5: the start took 15 s, with the
    same `unresolved=` and the same two answers. With every name answered,
    the same `cw` had `unresolved=-` after 0.3 s and both providers' own
    401s.
  - Linux, the early replacements (bdcb89c00 plus their change), 2026-11-18,
    same setup with
    only `api.anthropic.com` dropped. Early brokers started 5, 10, 20 and
    40 seconds apart (`broker_spawned`), each ending after its 5-second
    lookup while the name stayed dropped. The name was answered again 13
    seconds before the fourth, which came up in 0.08 s with `unresolved=-`:
    Anthropic then answered the made-up key itself (401), with no restart.
  - Linux, `main` at 4cae0f601 (a static `cw` and the runtime from that
    commit), 2026-11-18, through `smoke-provider-unresolved`: with both
    names unanswered for the credential service inside the smoke's own
    namespace, the create succeeded, both routes answered 502 in Codewire's
    words, a stop and start came back running, and a broker served both
    providers again within two minutes of the names resolving. Released
    v0.4.22 fails the same step at the create.
  - macOS 27.2.1, a development build of main's tree at 57b68c6be (#5295
    with #5312's compile fix), 2026-11-18, by cw-mac, in a scratch `HOME`
    with a throwaway keychain (`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`),
    synthetic Anthropic and OpenAI keys and a generated SSH key in profile
    `unres`, and `api.openai.com` pointed at `10.255.255.1` and `fd00::1`
    in `/etc/hosts`. One IPv4 line was not enough: DNS still gave the name
    public IPv6 addresses. The create took 57.9 s, against 59.3 s with
    `--no-profile`. In the VM, Anthropic answered the synthetic key with its
    own 401, OpenAI's route got 502 `Codewire: OpenAI couldn't be reached;
    try again.`, and the agent offered the profile's SSH key. `brokers.log`
    read `broker_ready … elapsed_ms=447 unresolved=api.openai.com`. With the
    lines removed, the route got OpenAI's 401 at 423 s, with no restart, and
    a later `broker_ready … unresolved=-`: the regular replacement, since
    the early ones are not in that tree. A stop, then a start with the name
    unreachable again, started in 6.2 s with `unresolved=api.openai.com`.
    Commands and outputs: #5286.
  - Not walked on Linux: a name that resolves only to an address Codewire
    will not dial (walked on the Mac above), and on both, a sign-in whose
    token host is unresolvable. Unit tests cover
    both (`resolution_for_a_start_leaves_a_failed_host_unresolved_and_serves_the_rest`,
    `a_forced_refresh_is_not_begun_toward_a_provider_with_no_address`,
    `a_github_app_refresh_is_not_begun_toward_an_endpoint_with_no_address`).

## 13. `cred-file-store`: a Linux root that keeps its credentials inside itself

The spec is
[Linux file store](../dev/SECRETS-AND-CREDENTIALS.md#linux-file-store-5255).

- **Entry points:** `local_credential_store = "file"` in the root's
  `config.toml`, and `cw credentials --local list`.
- **States to exercise:**
  - a new root with `file` set: credentials go to `ROOT/protected-v1` and
    nowhere else;
  - a second root with nothing set, from a released or a development
    build: Secret Service, and the one-line keyring warning before each
    write;
  - an existing Secret Service root after the update, setting unset: it
    stays on Secret Service;
  - a `protected-v1` file or directory with the wrong mode or owner:
    refused, not repaired;
  - a local VM started from a `file` root: its broker serves a lease from
    the file store;
  - a sign-in due for refresh in a VM from a `file` root (#5539): the
    broker only reads `protected-v1`, so it sends the refreshed bundle in
    Commit and the authority stages it. A due Claude or Codex sign-in's
    request goes through with the refreshed login, and a due GitHub login
    renews before `git` runs.
- **Driving it:** Linux only, with a throwaway `HOME`, synthetic credentials
  named `parity-file-*`, and no session bus for the `file` states (unset
  `DBUS_SESSION_BUS_ADDRESS`). The Secret Service states run only in the
  private keyring of [Before the walk](#before-the-walk).

  ```sh
  (umask 077 && printf 'local_credential_store = "file"\n' >> "$HOME/.codewire/config.toml")
  chmod 600 "$HOME/.codewire/config.toml"
  printf '%s' "$SYNTHETIC_KEY" | cw credentials --local add anthropic --name parity-file-key
  cw credentials --local list
  ls -l "$HOME/.codewire/credentials-v1/protected-v1"
  ```
- **Proof:**
  - `list` says on stderr `Store: files in ROOT/protected-v1, not
    encrypted by cw (protected by file permissions and your disk
    encryption)`, and `list --output json` gives each credential
    `"protected_store": "file"`.
  - `protected-v1` is 0700 and each entry 0600, all owned by the user.
  - With no session bus, the add succeeds and nothing asks for a keyring.
  - The upgraded Secret Service root lists the same store before and after
    the update.
  - A `chmod 0644` entry makes the next read fail with the store's refusal,
    and the mode stays 0644.
  - Removing the throwaway `HOME` leaves no Codewire entry in the private
    keyring.
  - The due sign-in's request succeeds, `brokers.log` shows no broker
    ending, the credential is at material generation 2, and the journal has
    no refresh row left: the authority staged and promoted the bundle.
- **Gotchas:**
  - entries are plaintext: never walk it with a real credential;
  - `config.toml` must be the user's alone (0600): a file the default umask
    makes 0644, or one a reused `HOME` already had, is refused before
    anything runs;
  - `cw credentials` commands read only metadata, so a `chmod 0644` entry is
    refused at the next read of its material, a VM's lease, not by `list`.
- **Observed:** partly, on a Linux local VM (x86_64, KVM), 2026-11-20, with
  `cw` from main 22bcc705e (#5552) and the guest runtime of main 8f3a2d502,
  a throwaway `HOME` with no session bus and one synthetic Anthropic API key.
  `list` printed the file-store line, and a local VM from the `file` root
  was served a lease: with interception on, the placeholder request reached
  Anthropic with the stored key swapped in (Anthropic's own 401 for an
  invalid key), and with it off, the loopback route did the same. On main
  before #5552 both routes answered `CredentialUnavailable` within
  milliseconds.

  On 2026-11-21, with `cw` from main 8880d56e7 (plus #5817, which changes
  orchestration only) in the local smoke isolation (a private `HOME`, D-Bus
  and Secret Service, inside a mount namespace) and synthetic Anthropic keys:
  - a new `file` root put the key in `protected-v1` and nowhere else (the
    directory 0700, the entry 0600, both the user's); `list` printed the
    file-store line and `--output json` gave `"protected_store": "file"`;
    the private keyring held no item before, after or at the end;
  - a root with nothing set printed the one-line Secret Service warning
    before the write, listed `"protected_store": "secret-service"` with no
    material under its `credentials-v1`, held one item in the private
    keyring, and a delete left none;
  - an existing Secret Service root created by released `cw v0.4.26` (with
    nothing set, warning printed, `"protected_store": "secret-service"`, 1
    item in the private keyring) kept `"protected_store": "secret-service"`
    and the same 1 item when read by `cw` built from main `8880d56e7` (plus
    #5837, error-formatting only), and `delete` left 0 items.

  On 2026-12-06, with `cw` built from main `224d1a029f` (#5255) in an isolated
  `HOME` with `DBUS_SESSION_BUS_ADDRESS` unset and `local_credential_store =
  "file"`:
  - `cw credentials --local add anthropic --name parity-file-key` wrote only to
    `$HOME/.codewire/credentials-v1/protected-v1` (`0700` directory, `0600`
    entry), `list` printed the file-store notice on stderr, and `list --output
    json` reported `"protected_store": "file"`;
  - `cw doctor` reported `local credential store ok accepts a test write (file,
    not encrypted by cw)`;
  - a `0644` `config.toml` was refused before running with remediation naming
    `chmod 600`;
  - `cw secrets --local --user set` in an isolated `file` root wrote and listed
    the synthetic secret cleanly without touching D-Bus.

  On 2026-12-07, on Linux x86_64 (KVM) with `cw` built from `origin/main`
  `7d265ac37f` (and the matching `seed=14;cw_catalog=1;net=2` guest initramfs)
  in fresh isolated `file` roots (`local_credential_store = "file"`, `0600`
  `config.toml`, `DBUS_SESSION_BUS_ADDRESS` unset):
  - **`chmod 0644` material-entry refusal through a local VM lease:** with
    `parity-file-key` (`65fd76b3-c90e-43ec-9156-a94898a56316`) stored at
    `protected-v1/local+credentials+65fd76b3-c90e-43ec-9156-a94898a56316+material-v1`
    (mode `0600` inside `0700` `protected-v1`) and local VM `walk-5255-0644`
    running with `--profile local:parity-file`, a baseline request carrying the
    projected `$ANTHROPIC_AUTH_TOKEN` placeholder reached Anthropic with the
    synthetic key swapped in (`HTTP/2 401`, `"invalid x-api-key"`,
    `codewire-request-id: 5fc0750c-37c1-45a2-98d3-6ebb92393b0a`). After
    `chmod 0644` on that entry, `cw credentials --local list --output json`
    still succeeded (`status=active`, `store=file`, metadata only), while the
    next VM request through the lease was refused by the broker with
    `HTTP/2 503`, `codewire-refusal: credential_unavailable`,
    `codewire-request-id: 3f266449-9502-4011-85e6-edad19d5f31d`, body
    `Codewire: the Anthropic credential can't be used right now; try again.`,
    and `stat` confirmed the entry mode remained `0644` (refused, not
    repaired).
  - **Due sign-in refresh in a local VM from a `file` root (#5539):** with
    `cw-local-credential-broker-smoke` built from `7d265ac37f`
    (`--features local-broker-synthetic-smoke`), enrolled synthetic Codex
    sign-in `parity-file-codex-2` (`06969e1c-2343-4af6-8c5f-28ace100bd76`,
    initial lifetime 301 s) at `material_generation = 1` (`material-v1`, mode
    `0600`). After waiting 3 s into the 5-minute refresh margin and booting
    local VM `walk-5255-refresh` with `--profile local:parity-refresh-2`, a
    guest `POST https://chatgpt.com/backend-api/codex/responses` carrying the
    48-character `cwp1_` placeholder from `$CODEX_HOME/auth.json` succeeded
    with `HTTP/2 200` (`codewire-request-id: 55334140-2eaf-4cb6-bfba-f40fccebf254`,
    `CWCODEX149 broker [REDACTED]`, `x-request-id: [REDACTED]`). On the host
    afterwards, `credentials.db` recorded `material_generation = 2` and
    `protected_entry_id = local/credentials/06969e1c-2343-4af6-8c5f-28ace100bd76/material-v2`,
    `protected-v1` held `material-v2` at mode `0600` (with `material-v1`
    removed), `protected_entry_journal` and `workload_secret_journal` had `0`
    rows left, and `logs/brokers.log` recorded `broker_spawned` and
    `broker_ready` (`elapsed_ms=136`) with no broker ending. Both scratch VMs,
    processes and roots were removed afterwards.

## 14. `cred-same-name`: one name for a credential of each provider

Issue: #4928. The rules are in `docs/dev/SECRETS-AND-CREDENTIALS.md`,
"Credential names". The owner labels credentials by account: a Claude
sign-in and a Codex sign-in both named after their email address.

- **Entry points:** `cw credentials --local|--cloud connect`, `add`, `get`,
  `rename`, `delete` and `--profile P set`, and the dashboard's credential
  list and add form.
- **States to exercise:**
  - the same name under two providers, in each placement;
  - a bare name that matches more than one credential;
  - `PROVIDER/NAME` acting on the named one only;
  - a name already taken in the same provider (a Claude sign-in and a Claude
    token);
  - a store made before the change, holding a credential literally named
    `github/work` beside a GitHub credential named `work`;
  - in the cloud, an organization's credential looked up by someone who
    isn't a member.
- **Driving it:** the throwaway `HOME` and private store of
  [Before the walk](#before-the-walk). The owner's own steps use real
  sign-ins, removed at the end; the rest use synthetic keys from stdin.
  1. `cw credentials --local connect claude --name walk`, then
     `cw credentials --local connect codex --name walk`.
  2. `cw credentials --local list`, and `get walk`.
  3. `get openai/walk`, then `rename openai/walk walk-codex` and back.
  4. `cw credentials --local connect claude-token --name walk`.
  5. `--profile same set anthropic walk` and `--profile same set codex walk`,
     then `cw create --local --profile local:same` and a request on each
     provider's route in the VM.
  6. `delete openai/walk` while the profile selects it, then
     `--profile same unset openai` and `delete openai/walk` while the VM from
     step 5 still holds the earlier revision, then
     `cw update VM --profile local:same`, `delete openai/walk` and `list`.
  7. Steps 1 to 6 again with `--cloud` on Dev, and the dashboard's list.
  8. On Dev, a second account that isn't a member of the organization runs
     `get NAME` for a name two of the organization's credentials share.
- **Proof:**
  - step 1: both connects succeed; neither says the name is in use;
  - step 2: `list` shows both, each with its provider; `get walk` changes
    nothing and answers `"walk" names more than one credential (anthropic,
    openai); name one, for example anthropic/walk`;
  - step 3: only the Codex credential is shown and renamed;
  - step 4: refused, naming the Claude sign-in that holds `walk` and
    suggesting a free name;
  - step 5: each slot takes its own provider's `walk`, and each request
    reaches its provider;
  - step 6: the first delete is refused, naming profile `same` and the
    `unset` that frees it; the second is refused before any revoke, naming the
    VM and the `cw update` that frees it, and `list` still shows the
    credential active (#6128); after the update, only the Codex credential is
    gone;
  - step 7: the same in the cloud, and the dashboard shows the provider
    beside each name;
  - step 8: `not found`, exactly as for a name that doesn't exist, with no
    provider listed.
- **Observed** on Linux, released v0.4.26, 2026-11-21, in the isolation of
  `scripts/ci/verify/lib/local-smoke-isolation.sh`, with made-up API keys:
  - steps 1 and 2: `add anthropic --name walk` and `add openai --name walk`
    both succeeded; `list` showed `walk` as an Anthropic API key and as an
    OpenAI API key; `get walk` answered `✗ "walk" names more than one
    credential (anthropic, openai); name one, for example anthropic/walk`
    and the next `list` was unchanged;
  - step 3: `get openai/walk` showed only the OpenAI key, and the rename
    there and back moved only it;
  - step 4: `connect claude-token --name walk`, and `add anthropic --name
    WALK`, each answered `✗ "walk" is in use in anthropic by an Anthropic
    API key; choose another name, for example walk-2`; `add anthropic --name
    github/x` was refused as reading as a provider;
  - step 5: profile `same` held `Anthropic API key: walk, OpenAI API key:
    walk`; in the VM, `$ANTHROPIC_BASE_URL/v1/models` and
    `$OPENAI_BASE_URL/models` each answered 401 from the provider itself
    for the made-up key;
  - step 6: as the proof above.

  Step 6 again on Linux, `main` at 569a5c7a53, 2026-11-25 (#6128). The
  `cw` was the featured synthetic-sign-in build, run in a scratch `HOME`
  with the file store. A Claude and a Codex sign-in, both `walk`, were in
  profile `same`, and VM `w6123`, made with it, was running. The first
  delete was refused with `✗ Local credential "walk" is selected by profile
  "same"; free it with cw credentials --local --profile same unset codex`.
  After that `unset` the delete was refused again, before any revoke:
  `✗ Local credential "walk" is still used by local VM w6123, made with an
  earlier version of profile "same"; move it to the profile as it is now
  with cw update w6123 --profile local:same, or remove it with cw rm
  w6123`. `list` still showed `walk  Codex  active`. After `cw --local
  update w6123 --profile local:same --yes` the delete went through, and
  only the Claude sign-in was left.

  Step 6 on macOS (Apple silicon), `main` at 3e020c3405, 2026-11-25
  (#6128), with the featured build, a scratch `HOME` and a throwaway
  keychain. Both refusals matched the Linux text word for word, apart from
  the names, `list` kept the Codex sign-in `active`, and after `cw --local
  update` the delete went through. As on Linux, the delete of the synthetic
  ChatGPT sign-in also printed `OpenAI didn't confirm revoking the ChatGPT
  sign-in: OpenAI couldn't be reached. …`, because the featured build never
  reaches the provider.

  Steps 1 to 6 on macOS (Apple silicon, macOS 27.2.1), released `cw` v0.4.43
  (runtime `5905b31b7a35`), 2026-11-28, in a throwaway `HOME` and throwaway
  keychain (`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`), with synthetic Anthropic
  and OpenAI API keys (every scratch VM, credential and keychain removed
  afterwards):
  - steps 1 and 2: `add anthropic --name walk-4928` and `add openai --name
    walk-4928` both succeeded; `list` showed `walk-4928` as `Anthropic API
    key` and as `OpenAI API key`; `get walk-4928` answered `✗ "walk-4928"
    names more than one credential (anthropic, openai); name one, for example
    anthropic/walk-4928` and left `list` unchanged;
  - step 3: `get openai/walk-4928` showed only the OpenAI key, and `rename
    openai/walk-4928 walk-4928-codex` and back moved only it;
  - step 4: `connect claude-token --name walk-4928 --yes` and `add anthropic
    --name WALK-4928` each answered `✗ "walk-4928" is in use in anthropic by
    an Anthropic API key; choose another name, for example walk-4928-2`;
    `add anthropic --name github/x` was refused as starting with `github/`,
    which reads as a provider;
  - step 5: profile `same-4928` held `Anthropic API key: walk-4928, OpenAI
    API key: walk-4928`; in local VM `same-4928` (`placeholders only`),
    `https://api.anthropic.com/v1/models` with the 48-character `cwp1_`
    `ANTHROPIC_AUTH_TOKEN` placeholder through the front door and
    `$OPENAI_BASE_URL/models` each answered HTTP 401 from the provider itself
    for the synthetic key;
  - step 6: the first `delete openai/walk-4928 --yes` was refused naming
    profile `same-4928` and `cw credentials --local --profile same-4928 unset
    openai`; after that `unset`, the second delete was refused before any
    revoke naming local VM `same-4928` and `cw update same-4928 --profile
    local:same-4928`, keeping `walk-4928  OpenAI API key  active` in `list`;
    after `cw --local update same-4928 --profile local:same-4928 --yes`,
    `delete openai/walk-4928 --yes` removed only the OpenAI key.
  - Not walked: a store holding a literal `github/work`.

  Step 7 on Dev, 2026-11-28, Dev source `af17223b15` with released `cw`
  v0.4.43, as the synthetic personal-walk identity
  (`scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1`),
  with synthetic Anthropic and OpenAI API keys (Sandbox, profile and both
  credentials removed by exact name afterwards):
  - steps 1 to 4 with `--cloud`: both `walk-4928` keys added; `list` showed
    both kinds; `get walk-4928` refused naming `(anthropic, openai)` and
    suggesting `anthropic/walk-4928`; `get` and `rename` of
    `openai/walk-4928` acted only on OpenAI; `connect claude-token --name
    walk-4928 --yes` and `add anthropic --name WALK-4928` each refused naming
    the Anthropic API key and suggesting `walk-4928-2`; `add anthropic --name
    github/x` was refused as starting with `github/`, which reads as a
    provider;
  - step 5 and dashboard: profile `same-4928` held both `walk-4928` keys; in
    Sandbox `same-4928`, `https://api.anthropic.com/v1/models` with the
    48-character `cwp1_` `ANTHROPIC_AUTH_TOKEN` placeholder and
    `$OPENAI_BASE_URL/models` each answered HTTP 401 from the provider
    itself; the Dev dashboard at `/settings/credentials/` answered HTTP 200
    and showed `walk-4928` twice with `OpenAI API key` and `Anthropic API
    key` beside each name, and profile `same-4928` listing `Anthropic:
    walk-4928` and `OpenAI API: walk-4928`;
  - step 6: `delete openai/walk-4928 --yes` was refused naming profile
    `same-4928` and `cw credentials --cloud --profile same-4928 unset
    openai`; after that `unset`, the second delete was refused naming Sandbox
    `same-4928` and `cw update same-4928 --profile platform:same-4928` while
    keeping `walk-4928  OpenAI API key  active` in `list`; after `cw --cloud
    update same-4928 --profile same-4928 --yes`, `delete openai/walk-4928
    --yes` removed only the OpenAI key.
  - Not walked: step 8 (non-member lookup of an organization's shared-name
    credentials, covered by `crates/codewire-orchestration/tests/credentials.rs`)
    and a store holding a literal `github/work`.
- **Gotchas:**
  - A `cw` older than the change, talking to a store that already holds the
    same name twice, is refused by the store rather than given one of them.
  - Names are case-insensitive: `Walk` and `walk` are the same name in one
    provider.

## 15. `cred-wording`: the words every step shows

Issue: #4938. The words are in `docs/GLOSSARY.md`, "Words users see:
credentials", from the approved credentials screens; cw-web walks the
dashboard's half.

- **Entry points:** every step above, CLI and dashboard; `cw credentials
  --help` and each subcommand's `--help`.
- **States to exercise:** each refusal C4 lists, a cancelled prompt, nothing
  entered, a profile slot given the wrong kind, and `--expires-at` with a
  date.
- **Driving it:** walk steps 1 to 9 again in both placements, reading every
  line for wording rather than behaviour; run
  `python3 scripts/checks/repo_checks.py credential-words`.
- **Proof:** no line on screen uses a word from the glossary's "Never on
  screen" column; the check passes; every option's `--help` line says what
  it takes; a cancelled prompt reads "Cancelled; nothing was changed."
- **Gotchas:** the check reads only the files its contract lists
  (`scripts/checks/contracts/credential-words.json`) and skips the
  exceptions it names; a word outside those files is caught only by the
  walk.
- **Observed:**
  - Linux local CLI, 2026-12-06 (#4938, #7156 at `074f2d6141`), with a built
    `cw` in a throwaway `HOME` (`local_credential_store = "file"`, no host
    keyring): `cw --help`, `cw credentials --help`, `cw credentials add --help`,
    first-run empty state, signed-out `--cloud list`, empty stdin
    (`Nothing was entered; nothing was saved`), invalid and valid `--expires-at`
    dates (`2027-11-15`), duplicate name, wrong kind for a profile slot,
    not-found credential and profile, piped unconfirmed `delete`, `delete
    --yes`, and interactive PTY prompt cancel (`x Cancelled; nothing was
    changed.`, exit 1) all matched the glossary wording, and
    `python3 scripts/checks/repo_checks.py credential-words` passed across 54
    files (1,825 shown texts, zero exceptions).
  - Dev (`--cloud` CLI + dashboard), 2026-12-06, Dev source `3d628e0000`
    (`codewire/deploy` `55e8aa74`, `promote-dev` #98100, containing #7156
    `074f2d6141` and #7177 `df51677c39`), via
    `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` with
    synthetic canary `walk4938-openai`:
    - `--cloud` CLI: baseline `list`/`profiles`, empty stdin refusal
      (`Nothing was entered; nothing was saved`), invalid `--expires-at
      tomorrow` and valid `--expires-at 2027-11-15`, duplicate name refusal,
      wrong kind for profile slot (`anthropic` given an OpenAI API key),
      not-found credential and profile, piped unconfirmed `delete` refusal, and
      `delete --yes` cleanup (verified absent afterwards) all matched the
      glossary wording.
    - Dashboard `/settings/credentials/` (headless Chromium, zero
      traces/screenshots, zero console/page errors): verified page description,
      Profiles description (`A profile is the set of credentials a Sandbox may
      use. Select a profile when creating a Sandbox.`), Git commit identity
      description and muted note (`Leave a field empty to use your account's
      name or email. Connecting GitHub does not overwrite your Codewire
      email.`), canary row (`Expires Nov 15, 2027`, menu `Rename, Rotate API
      key, Revoke`), Revoke dialog (`Codewire stops using this credential at
      once, in every Sandbox.`), Add OpenAI key dialog (`Codewire stores the
      key and never shows it again.`, `Expiry date (UTC)`,
      `placeholder="Up to 256 characters"`), profile row menu (`Rename, Edit
      credentials, Delete`), Create profile name help, and an in-memory
      `credential-words` scan over the live rendered SSR HTML (168 shown texts,
      0 failures). Both the CLI sign-in and browser session ended cleanly
      (`cli_sign_in_ended=true`, `browser_sessions_ended=1`).
  - macOS local CLI, 2026-12-17 (#4938, released `cw v0.4.85` at `9176f6c5fc`,
    macOS 27.2.1, Apple silicon), in a throwaway `0700` `HOME` and throwaway
    keychain (`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`), with synthetic canary
    `walk4938-openai` (keychain and temp dir removed afterwards): `cw --help`,
    `cw credentials --help`, `cw credentials add --help`, `cw credentials
    connect --help`, `cw credentials profiles --help`, first-run empty list
    and profiles, signed-out `--cloud list`, empty stdin (`Nothing was
    entered; nothing was saved`), invalid `--expires-at tomorrow` and valid
    `--expires-at 2027-11-15`, duplicate name, wrong kind for profile slot
    (`anthropic` given an OpenAI API key), not-found credential and profile,
    piped unconfirmed `delete` refusal, `delete --yes`, and interactive PTY
    Ctrl-C cancel (`✗ Cancelled; nothing was changed.`, exit 1) all matched
    the glossary wording with 0 banned-word hits across all captured output,
    and `python3 scripts/checks/repo_checks.py credential-words` passed on
    `main` across 57 files (2,015 shown texts, zero exceptions).

## 16. `cred-pickers`: what each guided picker offers

Issues: #6286 (one picker for `add` and `connect`, approved by the owner),
#5446 (the rule and its test), #4717 (the approved credentials screens).

- **Entry points:** `cw credentials --local|--cloud connect` and `add` with
  no type, and `cw credentials --local|--cloud --profile P set` with no
  slot, at a terminal. The placement may also follow the subcommand
  (`cw credentials connect --local`).
- **States to exercise:** each placement; no credentials yet and some
  already saved (the pickers hide nothing); Esc at a picker, which changes
  nothing.
- **Driving it:**
  - `add` or `connect` with no type. Expect the same picker from both, in
    both placements: "Which credential?", with the nine offered rows from
    `codewire_access::CREDENTIAL_TYPES` (hiding native `Claude (sign-in)` per
    #6929 while keeping explicit `claude` accepted, and adding `Container
    registry` per #7052), label then detail, in this order:

    ```text
    Codex               sign in with your ChatGPT account
    GitHub              sign in with your GitHub account
    Claude (token)      your subscription; uses claude setup-token
    Anthropic API key   paste a key from console.anthropic.com
    OpenAI API key      paste a key from platform.openai.com
    Gemini API key      paste a key from aistudio.google.com
    Antigravity         sign in with Google for Antigravity
    SSH key             generate one, or import an OpenSSH key file
    Container registry  Docker Hub, GHCR, or a private OCI registry
    ```

  - Each row runs its own flow, whichever verb was typed: `GitHub` from
    `add` signs in, as step 1 shows, and `Anthropic API key` from `connect`
    asks for the key, as step 4 shows. `add claude-subscription`, the alias
    of `connect claude-token` (#4945), is not a row.
  - `SSH key` asks "SSH key": `Generate a new key` (Codewire makes an
    Ed25519 key and prints its public key) or `Import a key file` (an
    OpenSSH private-key file on this computer), which asks for the file, as
    step 7 shows.
  - `cw credentials add codex` and `cw credentials connect anthropic` do the
    same without the picker.
  - `--key-file` with `codex` is refused: `--key-file doesn't apply to
    Codex`. `-y` with an API key is refused the same way.
  - `connect ssh --name NAME` piped, with no `--key-file`: `SSH key needs a
    key file without a terminal`, then a `→` line naming
    `cw credentials generate ssh --name NAME` and `--key-file PATH`.
  - `--profile P set` with no slot. Expect "Which provider should this
    profile use?" with `codex`, `openai`, `anthropic` (showing `Claude (token)
    or Anthropic API key` so typing `claude` matches it), `gemini`,
    `antigravity`, `ssh`, and `registry`: every slot but GitHub's, which every
    profile includes.
  - `--profile P set claude NAME` and `--profile P unset claude` (both
    `--local` and `--cloud`) accept `claude` case-insensitively as an alias for
    the canonical `anthropic` slot; stored and wire entries stay `anthropic`
    (#6820).
- **Proof:** each picker shows exactly the rows above, in that order, in
  both placements, and each choice runs its own flow whichever verb was
  typed. `cargo test -p codewire-cli credential_input::types` holds both
  verbs to every type and the picker to the approved rows,
  `cargo test -p codewire-access credential_types` fails when a type is
  added in one place only, and `cargo test -p codewire-cli picker` holds
  `set`'s rows to the slots it accepts.
- **Gotchas:**
  - Record `cw --version`: a `cw` without #6348 shows the older pickers,
    "What do you want to connect?" with four sign-in rows and "Which
    provider?" with the keys.
  - Locally, walk only against a private keyring, as "Before the walk" says.
  - On Dev, walk as an account sign-in (`with-dev-personal-walk.sh`). An
    organization API key, such as the smoke identity's, is refused every
    credential step: "organization-scoped API key cannot perform
    account-global operations".
- **Observed:**
  - Linux, `cw` built from main at 569a5c7a53, 2026-11-25, at a terminal, in
    the local-smoke isolation (#6286): `add` and `connect` each showed
    "Which credential?" with the seven rows above; Esc printed "Canceled;
    nothing selected". From `add`, `SSH key` then `Import a key file` asked
    for "OpenSSH private-key file" and the passphrase and saved an `SSH key`,
    printing its public key and fingerprint. From `connect`, `Anthropic API
    key` asked for the key, and a synthetic key was saved as `Anthropic API
    key`. From `add`, `GitHub` showed "Connect GitHub as NAME, on this
    computer" with the device link and code; Ctrl+C printed "Login cancelled;
    no credential was changed".
  - Dev, the same build and date, as the personal-walk identity (#6286): the
    same picker, SSH import and paste; `GitHub` showed "…, in your Codewire
    account" with the device link and code, and Ctrl+C printed "Enrollment
    cancelled; inspect the credential by name before retrying because
    storage acknowledgement may be unknown".
  - Linux, released `cw v0.4.59` (`551ffbdcce`), 2026-12-06, at a PTY in an
    isolated `local_credential_store = "file"` root (#5446, #6286, #6929,
    #7052): `--local connect`, `connect --local`, and `--local add` each showed
    the exact 9-row `"Which credential?"` picker above (`Codex`, `GitHub`,
    `Claude (token)`, `Anthropic API key`, `OpenAI API key`, `Gemini API key`,
    `Antigravity`, `SSH key`, `Container registry`); `--local --profile
    walk5446 set` showed the exact 7-row `"Which provider should this profile
    use?"` picker (`codex`, `openai`, `anthropic` with detail `Claude (token)
    or Anthropic API key`, `gemini`, `antigravity`, `ssh`, `registry`); Esc
    printed `✗ Canceled; nothing selected` (exit 1); explicit `--local connect
    claude --name walk-5446-local` stayed accepted and rendered the Claude
    sign-in link and paste prompt.
  - Dev, released `cw v0.4.59` (`551ffbdcce`), 2026-12-06, against Dev source
    `eb8ae62169` (`codewire/deploy` `3a8f9c12`, `promote-dev` #98131) via
    `with-dev-personal-walk.sh` (account already holding two saved API keys):
    `connect --cloud`, `--cloud connect`, and `--cloud add` each showed the
    identical 9-row `"Which credential?"` picker with nothing hidden; `--cloud
    --profile personal-walk-default set` showed the identical 7-row `set`
    picker; Esc printed `✗ Canceled; nothing selected` (exit 1) without
    mutating saved credentials; explicit `--cloud connect claude --name
    walk-5446-claude` rendered the Claude sign-in link and paste prompt
    (`cli_sign_in_ended=true`).
  - Not yet observed: a completed sign-in through the picker and a Mac.

## 17. `cred-github-notice`: GitHub's pending permissions, on the dashboard's Credentials page

The dashboard's Credentials page tells a person whose GitHub connection has not
yet accepted Codewire's updated permissions (#2712). The notice used to be part
of the page, so every render of the page waited on a live call to GitHub: on
Production 574 to 648 ms, and 2 s when the call hit its bound (#5206). It now
appears after the page has loaded.

- **Entry points:** the dashboard at `/settings/credentials/`, signed in. Only
  the dashboard shows it; `cw credentials` is not part of this step.
- **States to exercise:**
  - no GitHub connection: no notice, and no request for it;
  - a GitHub connection that has accepted the permissions: the page loads, and
    no notice appears;
  - a connection with an update pending: the page loads first, then the notice
    "GitHub is waiting for you to accept Codewire's updated permissions on
    ACCOUNT", with its "Review on GitHub" link, appears in place within 2 s,
    in a polite live region, without moving focus or closing a dialog that a
    `?dialog=` link opened;
  - the check is slow or fails: no notice, and never GitHub's error text, a
    token fragment or a scope the person cannot already see; the page's trace
    has a `github_pending_permissions` span whose `outcome` says why (`ok`,
    the Connect code, or `timed_out`);
  - a session the page turns away (no two-factor, a second session cookie, an
    `Authorization` header): an empty answer, and no call to GitHub;
  - reloads within 45 s: the page does not ask GitHub again, and the notice
    shows what the same person's last check found, or nothing. A GitHub
    connect or reconnect that completes ends that person's window, so the
    notice reflects the new connection on the next load;
  - a load another site started, and a request without `Sec-Fetch-Site:
    same-origin` or without the fragment header: refused, and no call to GitHub;
  - JavaScript off: the page works and the notice never shows. It is advisory.
- **Driving it:** on Dev, as a person whose GitHub App connection lacks the
  current permissions. Load `/settings/credentials/` in a browser, read the
  `Server-Timing` header of the page (#5217), then watch the notice appear;
  reload ten times in a row; and request the fragment from another origin.
- **Proof:**
  - the page's `Server-Timing` total is under 500 ms, and has no `github`
    phase;
  - the notice appears within 2 s of the load, in the page's own markup;
  - the credential service logged at most one `ListGithubPendingPermissions`
    call for that person in each 45 s, however many times the page loaded;
  - the cross-site and header-less requests answer 403 and add no
    `ListGithubPendingPermissions` line;
  - the edge's p95 for `/settings/credentials/` on Dev is under 500 ms.
- **Gotchas:** a pending update needs a GitHub App installation that lacks the
  new permission, which only the owner's GitHub account can set up, so a walk
  without one can prove everything but the notice itself. The fragment is a GET
  that can cause GitHub to renew a token, which is acceptable only because of
  the same-origin refusal.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `3d628e0000`
  (`#7175`, `promote-dev #98100` `55e8aa74`), as `personal-walk`:
  - `GET /settings/credentials/` returned 200 in 16.7–26.2 ms `no-org` (med
    19.7 ms) and 24.9–44.0 ms `with-org` (med 28.8 ms; `shell` 7.1–12.7 ms,
    `reads` 14.4–34.1 ms), well under 500 ms with no `github` phase in
    `Server-Timing`.
  - Cross-site (`Sec-Fetch-Site: cross-site`), header-less, and
    `Sec-Fetch-Site: same-origin` without `HX-Request` requests to
    `/settings/credentials/_fragments/github-permissions` all returned 403.
  - Earlier observations: Production `v0.4.26` (2026-11-21) served
    `GET /settings/credentials/` in 54 ms at the edge (42.5 ms root span), and
    Dev (2026-11-22) observed the deferred fragment running outside the page
    request (`github_pending_permissions` 406–524 ms, `outcome=ok`).
  - Not yet observed: the pending-permission notice itself ("GitHub is waiting
    for you to accept Codewire's updated permissions on ACCOUNT"), which needs
    a real GitHub App installation lacking required permissions.

## 17. `profile-edit-live`: a profile edit reaches a running agent

Live hot-sync of personal profile and secret edits shipped in #6736 / #6745
(`f883f3a943`), with follow-up fixes in #6774 (`5f93780a58`), #6781
(`04e7529b3c`: slot-only `cwp1_` placeholders so already-running `claude` /
`codex` / `agy` / `gh` processes keep working across in-place credential swaps
without restarting, plus atomic launch-epoch digest binding and immediate relay
wakeup), #6787 (`7f5f85da80`: signed `pod-runtime` pin bump), #6798 (monotonic
lifetime interception on live unset), and #6339 (edit reach counts,
direct-delivery confirmation in CLI and dashboard, and profile + per-Sandbox
audit logging).

- **Entry points:** `cw credentials --local --profile NAME set|unset SLOT`
  and `cw credentials --cloud --profile NAME set|unset SLOT`; the
  dashboard's profile editor and secret editor; opening a new terminal tab or
  starting a new Agent Chat session in a running Sandbox; starting a stopped
  Sandbox.
- **States to exercise:**
  - a running Sandbox bound to a personal profile when a newly connected
    provider (Antigravity, Claude, Codex, SSH, or API key) is added to or
    changed in that profile, followed by opening a new terminal tab or starting
    a new Agent Chat session without restarting or manually re-picking revision
    `N+1`;
  - a plain application secret edited in a bound secret source, followed by
    opening a new terminal tab or Agent Chat session without restarting;
  - a running environment whose agent is mid-session when its profile's
    Anthropic API key is switched to another;
  - the same profile then cleared of Anthropic (`unset`), verifying managed
    login files / env vars are cleared on new launches;
  - a profile selected by two running environments and one stopped one, then
    starting the stopped one and confirming it boots on the latest revision;
  - an edit that starts a direct delivery (the Anthropic API key replaced by
    a Claude sign-in) on a profile one of whose environments another
    organization member can open;
  - an environment bound before this change, across the release that ships
    it;
  - an organization profile selected by a running environment of another
    member, edited while that environment runs (cloud only).
- **Driving it:** with a throwaway `HOME` and two synthetic, canary-marked
  Anthropic API keys named `parity-live-a` and `parity-live-b`, for each
  placement:

  ```sh
  cw credentials --PLACEMENT --profile parity-live set anthropic parity-live-a
  cw --PLACEMENT create --name parity-live-env --profile parity-live --yes
  # in the environment: one request every 0.5 s with the placeholder,
  # logging status and the refusal header, as the interception gate does
  cw credentials --PLACEMENT --profile parity-live set anthropic parity-live-b
  cw credentials --PLACEMENT --profile parity-live unset anthropic
  ```

  Then delete the environment, the profile and both credentials by id.
- **Proof:**
  - The edit prints where it applied ("Applied to N running …"). The
    owner's final wording is checked here.
  - Requests before the switch reach the provider with `parity-live-a`'s
    swap, and those after it with `parity-live-b`'s. Each provider refusal
    names its key's last four characters where the provider echoes them.
    No process restarts and the placeholder in the environment doesn't
    change.
  - From the first request after the unset, every request is 403
    `no_credential_selected`, and none reaches the provider.
  - Both edits are in the audit log with the profile, slot, credential ids
    before and after, and the count of running environments reached.
  - The stopped environment, started afterwards, uses the profile's current
    revision.
  - The direct-delivery edit names every environment it reaches, marks the
    one another member can open, and asks for confirmation; declined, it
    changes nothing and delivers nothing, and with `--yes` it commits. An
    edit in the same form behind the front door asks nothing.
  - The same edit in the dashboard's profile editor opens a dialog with the
    same question and list. Cancel changes nothing; Continue commits, and the
    page then says where it applied. An environment added to the profile
    while the dialog is open makes Continue show the dialog again with it
    listed.
  - The environment bound before the release keeps working on its old
    placeholder and its pinned revision. The edit counts it as "at next
    restart", not "applied", and the credential its revision selects can't
    be deleted. After its restart it follows the profile's current
    revision.
  - An organization profile edit requires organization `owner` or `admin`
    role (regular members receive `PERMISSION_DENIED`; non-members receive
    `NOT_FOUND`). When one or more environments select the profile, an
    unconfirmed edit is refused with `FAILED_PRECONDITION`
    (`ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED`), naming how many
    running Sandboxes it reaches and whose they are; declined or non-TTY
    without `--yes` changes nothing. Confirmed (or `--yes`), it atomically
    advances every selecting environment's binding, hot-syncs the other
    member's running Sandbox on its next request without restart, writes one
    `org.access_profile.updated` organization audit row (naming editor,
    profile, slots, reached environments, and affected members), and records
    per-Sandbox `sandbox_audit_events` (`detached`/`attached`) on each
    reached running Sandbox (#6354; not yet observed on Dev).
- **Gotchas:** an Anthropic API key replaced by a Claude sign-in changes the
  form, so it reaches each process only at its next launch. Walk that
  separately.
- **Observed:**
  - Hosted Sandbox on Dev, 2026-11-29, Dev source `8c68d9ecd4` (includes
    `#6745` `f883f3a943`), `cw` v0.4.26, with a temporary scratch Sandbox,
    scratch non-default personal profiles, and two synthetic canary-marked
    Anthropic API keys (all scratch objects deleted by exact id afterwards;
    recorded on #6197):
    - **Failure on live personal profile edit (`set anthropic` while bound to
      a running Sandbox):** `cw credentials --cloud --profile id:… set
      anthropic id:…` failed with `Access profile service unavailable`
      (`AccessProfileService.UpdateAccessProfile`, HTTP 503). Dev's PostgreSQL
      log recorded `SQLSTATE 23514` (`"workspace binding is immutable except
      its release"`, `public.codewire_workspace_binding_immutable()`) rejecting
      `sync_live_workspace_binding`'s `UPDATE sandbox_workspace_bindings SET
      managed_credential_clients = $2, projection_selection_sha256 = $3 …`,
      rolling back the entire profile edit transaction.
    - **Reselect via `cw --cloud update` and mid-run revoke still held:**
      moving the scratch Sandbox onto a second scratch profile selecting key B
      via `cw --cloud update … --profile platform:id:… --yes` (managed
      restart) caused A's kept placeholder to be refused `403
      selected_credential_only` (`provider_requests=0`) and a new process's
      distinct 48-character `cwp1_` placeholder to swap to key B (Anthropic's
      `401`, `provider_requests=1`), via both `curl` and Claude Code
      `2.1.332`. Revoking key B mid-run then answered `403 credential_revoked`
      (`cache=bypass`, `provider_requests=0`) via both `curl` and Claude Code.
    - Not yet observed: live hot-sync succeeding without restart, plain secret
      edits, `unset`, stopped-Sandbox advance, direct-delivery confirmation,
      organization profiles, and local VMs.
  - Hosted Sandbox on Dev, 2026-11-29, Dev source `5f93780a58` (includes `#6774`
    migration `0072_workspace_binding_live_hotsync.sql`, `codewire/deploy`
    `9440a6c790`), `cw` v0.4.26, with a temporary scratch Sandbox
    (`walk6774-20261129`), scratch personal profile (`walk6774-profile`), and
    two synthetic Anthropic API keys (`walk6774-key-a`, `walk6774-key-b`; all
    scratch objects deleted by exact id afterwards; recorded on #6736):
    - **Trigger 503 fixed:** `cw credentials --cloud --profile id:… set
      anthropic id:…` succeeded (`exit 0`, no HTTP 503) while the bound
      Sandbox was running; `cw --cloud info --output json` confirmed
      `state: running`, `operation_generation: 1`, and
      `source_selection.profile_revision` advanced `1→2` with no restart.
    - **New failure after live edit (`environment launch denied or expired`):**
      immediately after the live edit (and still 8+ minutes later with no
      restart), every `cw --cloud exec` and `cw --cloud run` into that running
      Sandbox failed with `environment launch denied or expired` (`exit 1`).
    - **Stop/start recovery and second reproduction:** running `cw --cloud stop`
      then `cw --cloud start` on the same Sandbox restored `cw --cloud exec`
      immediately (fresh Pod bound to revision 2, projecting `ANTHROPIC_AUTH_TOKEN`
      with a 48-character `cwp1_` placeholder). A second live edit
      (`set anthropic` back to key A, advancing `profile_revision` `2→3`)
      succeeded (`exit 0`) and immediately reproduced
      `environment launch denied or expired` on `cw --cloud exec`.
  - Hosted Sandbox on Dev, 2026-11-29, Dev source `7f5f85da80` (`#6781` +
    `#6787`, `codewire/deploy` `cec03f42`, `pod-runtime`
    `sha256:dd2325c65cd7666fd89356127db343a43cba05d239763717af3bfcf5f2d8e966`),
    with a temporary scratch Sandbox (`walk-6736-env`, `egress_enforcement:
    enforcing`), scratch personal profile (`walk-6736-live`), two synthetic
    Anthropic API keys (`walk-6736-key-a`, `walk-6736-key-b`), and two active
    connected Claude sign-ins in the personal Dev account (all scratch objects
    deleted by exact id afterwards; recorded on #6736):
    - **Live API-key swap (`rev 1 → rev 2`) + post-hotsync `exec`/`run`:**
      bound `walk-6736-key-a` projected `ANTHROPIC_AUTH_TOKEN` as a 48-char
      `cwp1_` placeholder (`sha256[:12]=11200137213b`, `ANTHROPIC_API_KEY`
      empty). A persistent background worker (`PID 75`) holding that rev-1
      placeholder received Anthropic `HTTP 401 invalid x-api-key` (confirming
      broker swap to `x-api-key`). Live-swapping to `walk-6736-key-b` while
      running succeeded (`exit 0`); immediately afterwards `cw --cloud exec`
      and `cw --cloud run` both succeeded (`RUN_OK_REV2`, no `environment
      launch denied or expired`), `ANTHROPIC_AUTH_TOKEN` kept the exact same
      slot placeholder (`sha256[:12]=11200137213b`), and `PID 75` continued
      reaching Anthropic (`HTTP 401 invalid x-api-key`) without restarting.
    - **Live `unset anthropic` (`rev 2 → rev 3`):** live `unset` succeeded
      (`exit 0`); immediately afterwards `cw --cloud exec` saw
      `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_API_KEY` both cleared (len 0) and
      `cw --cloud run` succeeded (`RUN_OK_REV3`). On `PID 75`'s next request
      with the stale placeholder, the broker immediately stopped rewriting it
      to `x-api-key` (Anthropic replied `401 Invalid bearer token` rather than
      `invalid x-api-key`; note that under `unset` the broker did not return
      `403 no_credential_selected`).
    - **Live add Claude sign-in (`rev 3 → rev 4`) and live in-place `claude`
      swap (`rev 4 → rev 5`):** live-setting the first connected Claude sign-in
      populated `~/.claude/.credentials.json` with the same 48-char slot
      placeholder (`sha256[:12]=11200137213b`, `ANTHROPIC_AUTH_TOKEN` unset)
      without restarting the Sandbox; `claude -p "reply with REV4OK and nothing
      else"` returned `REV4OK` (`exit 0`). A single persistent `claude --print
      --input-format stream-json --output-format stream-json --verbose` process
      (`PID 159`) completed Turn 1 on rev 4 (`stop_reason: end_turn`), stayed
      alive across the live swap to the second connected Claude sign-in (rev 5,
      placeholder unchanged `sha256[:12]=11200137213b`, post-swap `cw --cloud
      run` `RUN_OK_REV5`), and completed Turn 2 (`stop_reason: end_turn`) in
      the same session and same PID with zero restarts.
    - **Stopped Sandbox restart (`rev 5 → rev 6`):** stopping the Sandbox,
      running `unset anthropic` while stopped, and starting it again booted
      cleanly with `~/.claude/.credentials.json` absent and
      `ANTHROPIC_AUTH_TOKEN` unset.
    - **Not yet observed (on 2026-11-29):** plain secret edits, edit-impact /
      direct-delivery prompts (#6339), organization profiles (#6354), and local
      VMs.
  - Hosted Sandbox on Dev, 2026-12-06, `codewire/deploy` `d8b19e86`, `cw`
    built from `3dc841f282`, via `with-dev-personal-walk.sh --browser-sessions 1`
    as synthetic `personal-walk`, with one running Sandbox
    (`walk6339-20261206t100326z-652fb4-run`, `--user-secrets platform`), one
    stopped Sandbox (`walk6339-20261206t100326z-652fb4-stop`), a scratch
    non-default personal profile, two synthetic canary Anthropic API keys
    (`key-a`, `key-b`), and scratch plain user secrets (all scratch Sandboxes,
    profile, credentials, and secrets deleted by exact id/key afterwards and
    verified empty; recorded on #6339):
    - **Plain secret live edits (`--user-secrets platform`, zero restart):**
      on the running Sandbox (`operation_generation=1`, `boot_id` and PID 1
      unchanged throughout, slot-only `cwp1_` placeholder `sha256[:12]=af9d26b2d969`
      unchanged): initial secret `A` (v1), live add `B`, live update `A`
      (v1→v2), live rename `B`→`B2`, and live delete `A` and `B2` all took
      effect immediately on the very next `cw --cloud exec` (verified by
      SHA-256 inside the Sandbox without printing raw values).
    - **Edit-impact reach copy on CLI (`set` and `unset`) + `#6798` monotonic
      `403 no_credential_selected`:** with 1 running and 1 stopped Sandbox
      bound to the profile:
      - `cw credentials --cloud --profile id:… set anthropic id:…` (rev 1→2,
        `key-a`→`key-b`) printed:
        `+ <key-b> is now in profile "<profile>"` followed by
        `Applied to 1 running environment. 1 stopped one gets it when it starts.`
        (`profile_revision=2`, `operation_generation=1`, placeholder unchanged,
        persistent worker PID 160 kept reaching Anthropic with `401 invalid
        x-api-key`).
      - `cw credentials --cloud --profile id:… unset anthropic` (rev 2→3)
        printed:
        `+ Profile "<profile>" no longer has a credential for anthropic`
        followed by
        `Applied to 1 running environment. 1 stopped one gets it when it starts.`
        (`profile_revision=3`, `operation_generation=1`, next `cw --cloud exec`
        saw `ANTHROPIC_AUTH_TOKEN` cleared len 0, and PID 160's next request
        with the stale rev-1 placeholder received **`HTTP 403`** with
        `codewire-refusal: no_credential_selected`, confirming `#6798`
        monotonic lifetime interception live on Dev).
    - **Dashboard live profile edit & status banner:** submitting
      `POST /settings/credentials/_actions/profiles/update` (rev 3→4, restoring
      `key-a`) returned `303 /settings/credentials/?message=profile-updated-1-0-1`
      and rendered `role="status"`:
      `Profile updated. Applied to 1 running environment. 1 stopped one gets it when it starts.`;
      the running Sandbox advanced to `profile_revision=4` (`operation_generation=1`,
      same `boot_id`/PID 1) and re-projected the same 48-char `cwp1_`
      placeholder (`sha256[:12]=af9d26b2d969`).
    - **Per-Sandbox audit log (`sandbox_audit_events`):**
      `cw --cloud audit <RUN_ENV_ID> --kind credentials` (text and `--output
      json`) recorded all 4 live events in exact order (`detached` `key-a` +
      `attached` `key-b` for CLI `set`, `detached` `key-b` for CLI `unset`,
      `attached` `key-a` for dashboard `set`, with actor email/id/role,
      provider `anthropic`, exact display names, and zero secret material).
      The stopped Sandbox recorded `"events": []`.
    - **Copy notes flagged on #6339:** shipped CLI and dashboard use the
      uniform `edit_reach` wording from `docs/dev/SECRETS-AND-CREDENTIALS.md`
      (`"environments"`, same reach line for `set` and `unset`) rather than
      #6339's initial draft (`"Sandboxes"` / separate `unset` warning /
      per-Sandbox last-changed timestamp), and
      `crates/codewire-dashboard-web/templates/environment-source-fields.html`
      still carries pre-hot-sync help text (`"Existing Sandboxes keep their
      bound revision until updated."`).
    - **Not yet observed:** live Dev direct-delivery confirmation prompt
      (`DIRECT_DELIVERY_CONFIRMATION_REQUIRED`, which requires a real
      `claude_sign_in` or Codex `oauth` credential prohibited on synthetic
      `personal-walk`; verified in `codewire-orchestration`, `codewire-cli`,
      and `codewire-dashboard-web` unit tests plus SSR fixture
      `settings-credentials-profile-sign-in.html`), live admin query of
      `audit_logs` (`access_profile.updated`, verified in
      `access_profiles_edits`), organization profiles (#6354), and Linux/Mac
      local VMs.

## 18. `cred-creator-departed`: a Sandbox whose creator left, was removed or was disabled

Approved, not yet shipped (#6406). Written first. The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"A departed or disabled creator". Hosted Sandboxes only: a local VM's
credentials are its creator's own computer's.

- **Entry points:** `cw org member rm USER --org ORG` and the dashboard's
  Members page, as an owner; `cw org leave`, as the creator; Admin → Account
  Access, as an administrator, for a disable.
- **States to exercise:**
  - a running Sandbox whose creator selected a personal profile with an
    Anthropic API key and a Claude sign-in, with the sign-in delivered; the
    creator is removed while an owner's terminal in it sends a request with
    the Anthropic placeholder every second;
  - the same with the creator leaving;
  - the same with the creator's account disabled while they stay a member;
  - the creator invited back, and the disabled account enabled again;
  - a stopped Sandbox of a departed creator, started by an owner.
- **Driving it:** a walk organization owned by one test account, with a
  second test account as a member that creates the Sandbox and selects its
  own personal profile. The owner opens the terminal, logs each request's
  status and `Codewire-Refusal` header with a timestamp, and checks every
  10 s whether `~/.claude/.credentials.json` still holds `claudeAiOauth`.
  Delete the Sandbox, the organization and the profile by exact name or id
  afterwards.
- **Proof:**
  - Within 60 seconds of the removal, the leave or the disable, every
    request is 403 with `credential_owner_departed`, or
    `credential_owner_disabled` for the disable, and the body's one
    sentence. None reaches the provider. That holds after the Sandbox's
    epoch ends, within 10 minutes, through the front door (once cw-egress's
    pinned image carries #6443) and the Sandbox's own loopback alike.
  - Within 2 minutes, `claudeAiOauth` is gone from the file, and the
    daemon's log records the login cleared after a denial.
  - The owner's terminal stays open throughout.
  - After the re-invite or the enable, requests are served again within 10
    minutes, at the Sandbox's next credential epoch (before it, a plain 403
    `denied`), and the login is delivered again at the next check after it.
  - The stopped Sandbox, started by the owner, never has the login written,
    and its requests get the named 403.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f`
  (`codewire/deploy` `acfb4936`, `promote-dev` `99548`, built `cw` from
  `224d1a029f`, `#6406`), using the Dev smoke organization (`codewire-dev-smoke`)
  and synthetic invitee identity (`with-dev-personal-walk.sh --identity invitee`)
  with a synthetic Anthropic API key and personal profile:
  - **Owner removes creator (`cw org member rm`):** before removal, the owner's
    open `cw --cloud exec` probe received `HTTP 401` (`Codewire-Refusal: none`,
    Anthropic `authentication_error`); 56 s after removal, the same open session
    received `HTTP 403` with `Codewire-Refusal: credential_owner_departed` and
    body `Codewire: this Sandbox's creator is no longer in its organization, so
    its credentials aren't used.` while staying open (`session_still_open=yes`).
    A fresh `cw --cloud exec` refused launch projection (`environment launch
    denied or expired`), and `cw --cloud start` by the smoke organization API
    key after `cw --cloud stop` returned `access denied`.
  - **Creator leaves (`cw org leave`):** before leaving, the owner's open probe
    received `HTTP 401` (`Codewire-Refusal: none`); 57 s after the invitee ran
    `cw org leave codewire-dev-smoke --yes`, the same open session received
    `HTTP 403` with `Codewire-Refusal: credential_owner_departed` and the same
    body while staying open (`session_still_open=yes`).
  - **Cleanup:** both scratch Sandboxes, the synthetic profile and credential,
    and the invitee's org membership were removed cleanly.
  - **Remaining synthetic Dev legs (2026-12-08, Dev source `77066b9dfb`,
    `codewire/deploy` `edf9feea`, `cw 0.1.0`, `#6406`):** walked in disposable
    scratch organization `w3586-wauth261208` with disposable synthetic accounts
    (`admin`, `owner`, `member1`, `member2`) and synthetic Anthropic API keys
    bound to personal profiles (`w6406-m1-prof`, `w6406-m2-prof`):
    - **Admin account-disable (`credential_owner_disabled`):** disabling
      `member1` via Admin → Accounts (`11:22:04.660Z` on `w6406-dis2`,
      `76808895-8a72-4de9-ac43-9e8ea53a952b`, and verbatim header check at
      `11:37:59.524Z` on `w6406-hdr`) transitioned the owner's open `cw --cloud
      exec` loop from `HTTP 401` (`Codewire-Refusal: none`) to `HTTP 403`
      `Codewire-Refusal: credential_owner_disabled` with body `Codewire: this
      Sandbox's creator's account is disabled, so its credentials aren't used.`
      in 29.6 s (`11:22:34.280Z`) and 57.9 s (`11:38:57.444Z`), while keeping
      the owner session open (`session_open=yes`).
    - **Re-enable and re-invite next-epoch recovery:** after admin re-enabled
      `member1` at `11:23:25.447Z`, `w6406-dis2`'s open owner exec loop
      automatically recovered to `HTTP 401` (`Codewire-Refusal: none`,
      Anthropic `authentication_error`) at the next credential epoch in 84.7 s
      (`11:24:50.122Z`); on `w6406-reinv2`
      (`be34807e-d49d-43a8-81bd-00254b62f734`), removing `member2` at
      `11:23:26.379Z` transitioned the open loop to `HTTP 403`
      (`Codewire: this Sandbox's creator is no longer in its organization, so
      its credentials aren't used.`) in 3.6 s (`11:23:29.958Z`), and after
      re-invite (`11:24:47.556Z`) passed through intermediate plain `HTTP 403`
      (`Codewire: this request was refused.`) and automatically recovered back
      to `HTTP 401` (`Codewire-Refusal: none`) at the next credential epoch in
      385.7 s (`11:31:13.206Z`, < 10 min) while the owner session stayed open.
    - **User-token owner restart of a stopped Sandbox:** after `member2`
      stopped `w6406-stop2` (`c0b24974-28ab-40c6-b1f2-5364c0e9623c`), granted
      `owner` `operator` on the private Sandbox (org owners hold implicit
      `viewer` only on private Sandboxes), and ran `cw org leave`, calling
      `StartEnvironment` with an owner user token (`cw auth token --expires 1`)
      returned `HTTP 200` (`START_OUTCOME_STARTED`) and booted the Sandbox to
      `state=running`, while both `cw --cloud exec` and OpenSSH
      (`cw-cloud-w6406-stop2`) failed closed with `environment launch denied or
      expired` (no launch credential projection or login delivered).
    - **Cleanup:** all scratch Sandboxes, synthetic credentials and profiles,
      the scratch organization, and all disposable synthetic accounts were
      removed with 0 leftovers verified in Dev Postgres.
  - **Not yet observed:** real Claude OAuth sign-in
    `~/.claude/.credentials.json` clearance and daemon log check (real provider
    accounts are forbidden on synthetic Dev accounts; covered by broker/daemon
    tests), and Production.

## 19. `cred-gemini-key`: add a Gemini API key

Shipped (#6555: #6557, #6566, #6665). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Gemini API key (`gemini`)".

- **Entry points:** `cw credentials --local|--cloud add gemini --name NAME`,
  `cw credentials --local|--cloud connect gemini --name NAME`, the guided
  "Which credential?" picker, `cw credentials --local|--cloud --profile P set
  gemini NAME`, `rotate`, `revoke`, `delete`, and the dashboard's Settings →
  Credentials → Add credential → **Gemini API key**.
- **States to exercise:**
  - enrolling a synthetic `AIzaSy…` canary key from stdin and through the
    hidden prompt, in both placements and on the dashboard;
  - listing (`list` and `list --output json`) and binding to profile slot
    `gemini`;
  - making a Gemini API request inside a Linux local VM, a Mac local VM, and a
    hosted Sandbox on Dev through `agy --settings '{"modelProvider":"gemini"}'
    -p "hi"`, `gemini`, and `curl https://generativelanguage.googleapis.com/…`
    with `-H "x-goog-api-key: $GEMINI_API_KEY"`;
  - a real Gemini API key request (owner-walked or synthetic refusal check)
    followed by `scan-token-shapes.py` proving no `AIza…` key exists at rest;
  - failure/refusal states:
    - a `cwp1_` placeholder sent in a URL query parameter (both raw
      `?key=$GEMINI_API_KEY` and percent-encoded `?key=cwp1%5F…`) refused `400`
      and never sent upstream;
    - a `cwp1_` placeholder sent in a disallowed credential header
      (`Authorization: Bearer $GEMINI_API_KEY` or `x-api-key: $GEMINI_API_KEY`)
      refused `400` and never forwarded;
    - a `cwp1_` placeholder in `x-goog-api-key` beside a second credential
      header or a `key=` / `access_token=` query parameter refused `400`
      (`credential_conflict`);
    - a request with no `cwp1_` placeholder refused `403
      selected_credential_only` in a hosted Sandbox (and forwarded locally only
      when the network policy allows `generativelanguage.googleapis.com:443`);
    - a non-intercepted boot/placement projects no `GEMINI_API_KEY` and refuses
      any loopback attempt before a lease;
    - under the `locked` network policy, `generativelanguage.googleapis.com`
      denied by egress policy (with no loopback bypass);
    - a revoked key refused without reaching Google;
  - rotating the key (`rotate NAME`) and deleting it (`delete NAME`).
- **Proof:**
  - `list` shows provider `google` and kind `Gemini API key`; the guided picker
    lists `Gemini API key  paste a key from aistudio.google.com` in both
    placements;
  - inside an intercepted environment, `GEMINI_API_KEY` holds a `cwp1_`
    placeholder (never the stored key), `GOOGLE_API_KEY` and
    `GOOGLE_GEMINI_BASE_URL` are unset, and `SSL_CERT_DIR` and
    `NODE_EXTRA_CA_CERTS` name the front door's CA;
  - requests with `x-goog-api-key: $GEMINI_API_KEY` reach
    `generativelanguage.googleapis.com` over TLS with the stored key swapped in
    (synthetic canary gets Google's 400/401 invalid-key answer; real key gets a
    model answer), and `agy` succeeds over HTTPS with no TLS error;
  - raw or percent-encoded `?key=$GEMINI_API_KEY` and disallowed-header
    placeholder requests are refused `400` by Codewire and never reach Google;
  - in a hosted Sandbox, a request with no placeholder answers `403
    selected_credential_only`; without interception, `GEMINI_API_KEY` is absent
    and no loopback route exists;
  - `scan-token-shapes.py` finds only `cwp1_` placeholders and zero
    `google-api-key` (`AIza…`) bytes at rest in the environment;
  - `delete` removes Codewire's copy and says the key itself is revoked only in
    Google AI Studio;
  - in the dashboard, Settings → Credentials → Add credential shows **Gemini API
    key** with the Gemini mark, opens its add dialog, stores the key, displays
    the saved row with the Gemini mark, and offers a **Gemini** selector in the
    Create profile and Edit profile dialogs.
- **Observed:** partly observed across Linux local VM and Dev (#6555):
  - **Linux local VM** (2026-11-26, main `82978587f9`, Cloud Hypervisor VM,
    isolated via `local-smoke-isolation.sh`):
    - `cw credentials --local add gemini` (synthetic `AIzaSy…` canary via
      stdin), `list` (text + JSON: `provider=google`,
      `authentication_kind=api_key`, `status=active`), `--profile` `set gemini`,
      and `cw create --local --profile local:…` succeeded.
    - Inside guest VM: `GEMINI_API_KEY` held a 48-byte `cwp1_` placeholder,
      `GOOGLE_API_KEY` was unset, and `curl
      https://generativelanguage.googleapis.com/v1beta/models -H
      "x-goog-api-key: $GEMINI_API_KEY"` swapped through the front door and
      returned Google's `400 API_KEY_INVALID` (0 canary bytes leaked).
    - All five broker refusals verified: raw `?key=$GEMINI_API_KEY` (`403
      denied`), percent-encoded `?key=cwp1%5F…` (`403 denied`), disallowed
      `Authorization: Bearer $GEMINI_API_KEY` (`403 denied`), header + query
      conflict (`400 credential_conflict`), and cross-provider
      `api.openai.com` (`403 denied`).
    - Under `--policy locked`, `generativelanguage.googleapis.com` stayed
      reachable (`400 API_KEY_INVALID`) while `example.com` and Antigravity
      hosts were denied; `scan-token-shapes.py` exited 0 (`placeholder cwp1 1`,
      0 real shapes); `rotate`, bound-delete refusal, `unset`, and `delete --yes`
      (printing `https://aistudio.google.com/apikey`) all succeeded.
  - **Hosted Sandbox (Dev) CLI & proxy** (2026-11-26, Dev source `78401cfc72`,
    `codewire/deploy` `7c92e1ca`, `promote-dev` #82343, via
    `with-dev-personal-walk.sh`):
    - `cw credentials --cloud` `add gemini`, `list`, `--profile … set gemini`,
      `rotate`, and teardown (`delete` printing
      `https://aistudio.google.com/apikey`) succeeded.
    - Inside a scratch Hosted Sandbox (`--no-network --profile …`):
      `CA_CERTS=1`, `GEMINI_API_KEY` was a 48-byte `cwp1_` placeholder,
      `GOOGLE_API_KEY` was unset, and `x-goog-api-key: $GEMINI_API_KEY` reached
      Google (`400 INVALID_ARGUMENT` / `API_KEY_INVALID`, 0 canary bytes).
    - Boundary checks passed: no-placeholder (`403 selected_credential_only`),
      raw and percent-encoded `?key=` (`403 denied`), disallowed `Authorization`
      (`403 denied`), header + query conflict (`400 credential_conflict`),
      cross-provider `api.openai.com` (unswapped `401`, 0 real-key leak), and
      `scan-token-shapes.py` clean (`placeholder cwp1 1`, 0 real shapes).
  - **Dev Dashboard UI** (2026-12-07, Dev source `7a8a7e1d55`, `codewire/deploy`
    `c6c29a55`, headless Chromium `156.0.8078.79` at `1440×900` via
    `with-dev-personal-walk.sh --browser-sessions 1`, `cw 0.1.0`):
    - **Add credential** chooser rendered `#icon-github`, `#icon-antigravity`,
      `#icon-codex`, `#icon-claude`, `#icon-openai`, and `#icon-gemini`;
      **Add Gemini key** opened **Add Gemini API key** (`provider=google`),
      stored a synthetic `AIzaSy…` canary, and displayed the saved row with
      `#icon-gemini` and `Gemini API key` (0 canary bytes leaked).
    - **Create profile** and **Edit profile** dialogs showed both **Gemini** and
      **Antigravity** selectors and bound the synthetic key into a scratch
      profile.
    - Row `•••` menu walked **Rotate API key**, **Revoke** (row transitioned to
      `Revoked`), and one-step **Delete** (confirmation dialog named the bound
      scratch profile, detached it, and removed the row) with 0 console, page,
      or 5xx errors and clean scratch teardown.
  - **Not yet observed:** real Gemini API key model turn (`agy --settings
    '{"modelProvider":"gemini"}' -p "hi"` / `gemini`) on Linux local VM and Dev,
    and Mac local VM walk.

## 20. `cred-antigravity-sign-in`: connect Antigravity by signing in

Shipped (#6555: #6557, #6576, #6580, #6665, #6728, #6791). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Antigravity sign-in (`antigravity`)".

- **Entry points:** `cw credentials --local|--cloud connect antigravity --name
  NAME`, `add antigravity --name NAME`, the guided "Which credential?" picker,
  `cw credentials --local|--cloud --profile P set antigravity NAME`, `revoke`,
  `delete`, and the dashboard's Settings → Credentials → Add credential →
  **Connect Antigravity**.
- **States to exercise:**
  - browser sign-in with PKCE and manual code paste (the link screen with copy
    key `c`, retry on malformed paste, expiry refusal, Ctrl-C cancelling
    without saving, and reconnect confirmation on an existing name);
  - organization ownership refusal (Antigravity sign-in is personal only);
  - listing (`list` and `list --output json` showing kind `Antigravity` and
    the Google account email as `account_hint`) and binding to profile slot
    `antigravity`;
  - using `agy -p "hi"` inside a Linux local VM, a Mac local VM, and a hosted
    Sandbox on Dev with no D-Bus keyring and no real token on disk;
  - token refresh: an access token inside the 5-minute refresh window refreshes
    outside the environment before the request; a managed refresh sent by `agy`
    to `POST https://oauth2.googleapis.com/token` with
    `codewire-managed-no-refresh-token` is answered locally with the `cwp1_`
    placeholder and never reaches Google;
  - failure/boundary states:
    - a `cwp1_` placeholder sent to a non-`/v1internal:` path, a non-`POST`
      method (`GET /v1internal:loadCodeAssist`), an empty method
      (`POST /v1internal:`), or a multi-segment / percent-encoded path
      (`POST /v1internal:foo/bar`, `POST /v1internal:foo%2fbar`) on
      `daily-cloudcode-pa.googleapis.com` or `cloudcode-pa.googleapis.com` is
      refused (`placeholder_outside_route`, `403`);
    - a `cwp1_` placeholder in a raw or percent-encoded query parameter is
      refused (`400`), and a placeholder beside `key=` / `access_token=` or a
      second credential header is refused (`400 credential_conflict`);
    - a Codewire placeholder or managed marker sent to
      `oauth2.googleapis.com/revoke` or `/tokeninfo` is refused (`400
      invalid_request`);
    - a request with no placeholder to `daily-cloudcode-pa.googleapis.com`,
      `cloudcode-pa.googleapis.com`, or `oauth2.googleapis.com` in a hosted
      Sandbox is refused (`403 selected_credential_only`);
    - under the `locked` network policy, `daily-cloudcode-pa.googleapis.com`,
      `cloudcode-pa.googleapis.com`, and `oauth2.googleapis.com` are denied by
      egress policy (with no loopback bypass);
    - a non-intercepted boot/placement writes no `antigravity-oauth-token` and
      refuses any loopback attempt before a lease;
    - a 401 within 10 minutes of refresh does not force another refresh
      (#4974); a revoked sign-in makes `agy`'s next call fail with Codewire's
      named refusal and removes Codewire's managed
      `~/.gemini/antigravity-cli/antigravity-oauth-token` within 2 minutes;
  - `scan-token-shapes.py` across the environment after a real `agy` turn.
- **Proof:**
  - `~/.gemini/antigravity-cli/antigravity-oauth-token` (mode `0600`) holds
    `token.access_token` as a `cwp1_` placeholder, `token.refresh_token` as
    `codewire-managed-no-refresh-token`, `auth_method: "consumer"`, and
    `id_token_email` — never a `ya29.` access token, `1//0` refresh token, or
    signed Google ID token;
  - `agy -p "hi"` succeeds through the front door on
    `daily-cloudcode-pa.googleapis.com` with `SSL_CERT_DIR` trusting the front
    door's CA and no browser login prompt;
  - under `locked` egress policy, calls to `daily-cloudcode-pa.googleapis.com`
    and `oauth2.googleapis.com` are denied; in a hosted Sandbox, calls without
    a placeholder answer `403 selected_credential_only`; without interception,
    no login file is written and no loopback route exists;
  - `scan-token-shapes.py` finds only `cwp1_` placeholders and zero
    `google-oauth` (`ya29.`), `jwt-google`, or Google refresh-token (`1//0…`)
    bytes at rest in the environment;
  - `rotate` is refused and points to `connect antigravity`;
  - `delete` revokes in Codewire, reports whether Google confirmed revoking the
    token at `POST oauth2.googleapis.com/revoke` (body-only, no query, no
    `client_secret`), and names Google Account third-party access settings;
  - in the dashboard, Settings → Credentials → Add credential shows **Connect
    Antigravity** with the Antigravity mark, opens its two-step sign-in dialog
    (credential name → Google sign-in link + callback URL or `code#state`
    paste), stores the connection with the Google account email hint, shows
    **Reconnect** on the row, displays real brand marks for every provider
    (GitHub, Codex, Claude, Antigravity, Gemini, OpenAI, Anthropic, SSH), and
    offers an **Antigravity** selector in Create profile and Edit profile.
- **Observed:** partly observed on Dev, 2026-11-29, Dev source `04e7529b3c`
  (`codewire/deploy` `8ab966b4`, #6555), using a real connected Antigravity
  OAuth sign-in in the personal Dev account:
  - **Passed:**
    - `cw credentials --cloud list --output json` lists the connected
      Antigravity sign-in (`provider: google`, `authentication_kind: oauth`,
      `status: active`, with the connected Google account email as
      `account_hint`).
    - `cw credentials --cloud rotate` refuses with exit 1 (`This credential
      comes from a provider sign-in, so it isn't pasted; reconnect it with cw
      credentials connect and its --name`).
    - Inside a scratch Dev Sandbox bound to a temporary profile holding the
      `antigravity` slot (`egress_enforcement: enforced`),
      `~/.gemini/antigravity-cli/antigravity-oauth-token` (mode `0600`) held
      only `auth_method: "consumer"`, `id_token_email`, a 48-char `cwp1_`
      `token.access_token`, and `token.refresh_token:
      "codewire-managed-no-refresh-token"` (no `ya29.` or `1//0` token).
    - `daily-cloudcode-pa.googleapis.com:443` and `www.googleapis.com:443`
      presented leaf certificates signed by `Codewire hosted egress CA`.
    - `GET https://www.googleapis.com/oauth2/v2/userinfo` with the `cwp1_`
      placeholder returned `HTTP 200` locally from the broker with
      `{"email": ..., "verified_email": true}`.
    - Boundary checks on `daily-cloudcode-pa.googleapis.com` refused both
      `GET /v1internal:loadCodeAssist` with the placeholder (`HTTP 403`) and
      `POST /v1internal:loadCodeAssist` without a placeholder (`HTTP 403`).
    - A real `agy -p "reply with WALKOK and nothing else"` (`agy` 1.5.18)
      succeeded through the hosted front door with no login prompt (`WALKOK`,
      exit 0).
    - `scripts/ci/verify/scan-token-shapes.py /home/codewire/.gemini
      /workspace` after the real `agy` turn exited 0 with `placeholder cwp1 1`
      and zero real Google token shapes at rest.
  - **Failed on `04e7529b3c` (two bugs diagnosed):**
    - `cw credentials --cloud --profile <name> set antigravity <cred>` failed
      in the shipped `04e7529b3c` CLI (`slot_provider` and
      `supported_profile_slot` in `crates/codewire-cli/src/commands/credential_input.rs`
      omitted `"antigravity"`); the profile binding step above ran with a
      local two-line CLI patch.
    - `POST https://oauth2.googleapis.com/token` managed refresh failed at TLS
      handshake (`SSL: UNEXPECTED_EOF_WHILE_READING`, no leaf certificate)
      because `RouteHost::of_route("antigravity", "antigravity-api")` in
      `crates/codewire-credential-broker/src/network.rs` omitted
      `RouteHost::AntigravityOAuth`, leaving `oauth2.googleapis.com` out of the
      signed interception leaf SANs.
  - **Linux local VM pre-browser & isolation** (2026-11-26, main `82978587f9`,
    Cloud Hypervisor VM):
    - `cw credentials --local connect antigravity --name …` printed the Google
      OAuth authorize URL (`https://accounts.google.com/o/oauth2/auth` with 6
      scopes, PKCE S256, and `redirect_uri=https://antigravity.google/oauth-callback`)
      and exited non-zero on EOF with nothing saved.
    - `~/.gemini/antigravity-cli/antigravity-oauth-token` was absent when
      unbound, and all Antigravity hosts were denied under `--policy locked`.
  - **Follow-up Dev verification after #6791** (2026-12-05, Dev source
    `064e1acb9d`, built `cw` at `7160711274`, `personal-walk`):
    - `cw credentials --cloud --profile … set antigravity …` passed slot
      acceptance (resolving bug 1 above: reached Dev for nonexistent names and
      returned the expected auth-kind mismatch error against a synthetic Gemini
      API key, cleaned up by exact name).
    - Confirmed `RouteHost::AntigravityOAuth` (`oauth2.googleapis.com`) is live
      in Dev's deployed `codewire-credential-broker` (resolving bug 2 in code;
      covered by unit tests, awaiting owner Google OAuth probe).
  - **Dev Dashboard UI** (2026-12-07, Dev source `7a8a7e1d55`, `codewire/deploy`
    `c6c29a55`, headless Chromium `156.0.8078.79` at `1440×900` via
    `with-dev-personal-walk.sh --browser-sessions 1`, `cw 0.1.0`):
    - **Add credential** chooser rendered `#icon-antigravity` alongside real
      brand marks for GitHub, Codex, Claude, OpenAI, and Gemini.
    - **Connect Antigravity** two-step dialog accepted a scratch name on Step 1
      and rendered Step 2 with Google's OAuth authorize link
      (`accounts.google.com/o/oauth2/auth`, `redirect_uri=https://antigravity.google/oauth-callback`,
      PKCE `S256`, 6 scopes including `cloud-platform`) and the `code` paste
      input; cancelled cleanly with nothing created.
    - **Create profile** and **Edit profile** dialogs rendered the **Antigravity**
      selector with 0 console, page, or 5xx errors.
  - **Not yet observed:** owner-side `POST https://oauth2.googleapis.com/token`
    managed refresh probe inside a Dev Sandbox with a connected Antigravity
    sign-in, interactive Google OAuth browser sign-in / reconnect / delete
    revocation confirmation, `locked` egress policy on Dev, real `agy -p` turn on
    Linux local VM, and Mac local VM walk.

## 21. `cred-first-run`: first run, empty lists and signed-out choices

Issue: #4937. Approved screens: `private-docs: designs/2026-11-15-credentials-screens.html`
(`d8f4279`), screen 1 (first run), screen 2 (store line), and screen 7 (signed-out line).

- **Entry points:** `cw credentials`, `cw credentials list`, `cw credentials --cloud list`,
  `cw credentials profiles`, `cw credentials --local profiles --output json`,
  `cw credentials connect` / `add` / `generate` / `set` / `unset` / `profiles default`.
- **States to exercise:** fresh `HOME` signed out; signed in with nothing stored;
  after storing a credential and setting a profile; piped, `NO_COLOR=1`, and `TERM=dumb`.
- **Driving it:**
  1. In a fresh `HOME` (signed out), run `cw credentials`. Expect:
     `No credentials yet.`, two lines explaining credentials and profiles
     (`A credential is a sign-in or a key for a provider.` /
     `A profile is the set of credentials a sandbox or VM may use.`), and
     `→ cw credentials connect` (exit 0).
  2. Run `cw credentials list` and `cw credentials profiles`. Expect empty-state
     messages naming the command that fills each list (`→ cw credentials connect`,
     `→ cw credentials --profile NAME set PROVIDER CREDENTIAL`) and `Not signed in` /
     `→ cw login` under `In your Codewire account` (exit 0).
  3. Run `cw credentials --cloud list`, `cw credentials --cloud profiles`, and
     `cw credentials --cloud get work` signed out. Expect `Not signed in` and
     `→ cw login`, exit 0 (and `[]`, exit 0 with `--output json`). Run a signed-out
     cloud write (`cw credentials --cloud delete work --yes`); expect `✗ Not signed in`
     and `→ cw login`, exit 1.
  4. Run `cw credentials --local profiles --output json`; expect `[]` (exit 0).
  5. At a terminal while signed out, run `cw credentials connect`; expect
     `✓ On this computer  for local VMs on this machine` without offering the signed-out
     account store. While signed in, expect the store picker to describe both stores in
     one line each (`for local VMs on this machine` /
     `for cloud sandboxes, and local VMs when signed in`).
  6. Save a credential (`add` / `connect` / `generate`) and edit a profile (`set` /
     `unset` / `profiles default`); expect one `→` next-step line after each text
     command (put it in a profile; create an environment with it), and no `→` line in
     `--output json`.
  7. Run `cw credentials` again once a credential is stored; expect the listing rather
     than the first-run message. Repeat piped, with `NO_COLOR=1`, and with `TERM=dumb`;
     expect zero ANSI escape sequences in piped, `NO_COLOR=1`, and `TERM=dumb` output.
- **Proof:** each screen matches the approved wording, signed-out reads exit 0 with
  `Not signed in` / `→ cw login`, piped output has no escapes, and `profiles --output json`
  returns valid JSON.
- **Observed:**
  - Linux (signed out and isolated local `file` store), `cw` built from `main` at
    `1b6dcccbf7` (includes #7150 `d2b77ca471`), 2026-12-06 (#4937), in a fresh
    scratch `HOME` inside a systemd user scope with no host keyring access:
    - steps 1–4: bare `cw credentials` and `cw credentials --local` printed the
      approved two-line explanation and `→ cw credentials connect` (exit 0);
      `cw credentials list` and `cw credentials profiles` showed empty-state
      commands (`→ cw credentials connect` and
      `→ cw credentials --profile NAME set PROVIDER CREDENTIAL`) under
      `On this computer` and `Not signed in` / `→ cw login` under
      `In your Codewire account` (exit 0); signed-out `cw credentials --cloud
      list`, `--cloud profiles`, and `--cloud get work` printed `Not signed in`
      and `→ cw login` (exit 0) and `[]` with `--output json` (exit 0);
      `cw credentials --cloud delete work --yes` exited 1 with `✗ Not signed in`
      and `→ cw login`; `cw credentials --local profiles --output json` and
      `--local list --output json` returned `[]` (exit 0);
    - step 5 (PTY): signed-out `cw credentials connect` printed
      `✓ On this computer  for local VMs on this machine` without offering the
      signed-out account store and went straight to `Which credential?` (Esc
      cancelled cleanly);
    - step 6: local `add anthropic`, `connect claude-token`, and `generate ssh`
      each printed one `→ cw credentials --local --profile PROFILE set …` line,
      and `connect claude-token --output json` returned a JSON array on stdout
      with no `→` line; `--profile set`, `--profile unset`, and `profiles
      default` each printed one `→ cw create --local …` line; `--local profiles`
      listed the profiles and `--local profiles --output json` returned valid
      JSON;
    - step 7: once credentials were stored, bare `cw credentials` showed the
      listing under `On this computer` and `Not signed in` / `→ cw login` under
      `In your Codewire account`; piped, `NO_COLOR=1` (piped and PTY), and
      `TERM=dumb` (piped and PTY, ASCII `->`) produced zero ANSI escape
      sequences.
  - Dev (signed in), `cw` built from `main` at `1b6dcccbf7` (includes #7150
    `d2b77ca471`), 2026-12-06 (#4937), in a fresh scratch `HOME` via
    `scripts/runtime/dev/with-dev-personal-walk.sh`:
    - empty cloud (`--identity invitee`): bare `cw credentials` and
      `cw credentials --cloud` printed the first-run two-line explanation and
      `→ cw credentials connect` (exit 0); `list` and `profiles` showed the
      empty-state commands under both stores (exit 0); `--cloud list --output
      json` and `--cloud profiles --output json` returned `[]` (exit 0);
    - populated cloud (`personal-walk` identity; every synthetic scratch
      credential and profile deleted and default profile restored afterward):
      `cw credentials connect` at a PTY showed the store picker with both
      one-line descriptions (`On this computer  for local VMs on this machine`
      and `In your Codewire account  for cloud sandboxes, and local VMs when
      signed in`, Esc cancelled cleanly); cloud `add anthropic`, `connect
      claude-token` (text and `--output json` with no `→` line), `generate ssh`,
      `--profile set`, `--profile unset`, and `profiles default` printed the
      expected `→` next-step lines; `--cloud profiles` and `--cloud profiles
      --output json` listed profiles in text and valid JSON; bare
      `cw credentials` showed the listing with zero ANSI escape sequences piped,
      under `NO_COLOR=1` (piped and PTY), and under `TERM=dumb` (piped and PTY).
  - Automated tests on `1b6dcccbf7`:
    `cargo test -p codewire-cli-bin --test credentials_first_run` (3 passed) and
    `cargo test -p codewire-cli first_run::tests` (6 passed).
  - Not yet observed: macOS local VM.

## 22. `cred-host-bound-header`: add a host-bound header credential and swap it at the front door

Hosted (#7159, #7166, #7230, #7251) and local (#7270, #7294) paths shipped
(#5043). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Host-bound credentials: generic bearer and basic (#5043)".

- **Entry points:** `cw credentials --local|--cloud add bound --name NAME
  --host FIXTURE [--header HEADER] [--scheme SCHEME] [--prefix PREFIX]`,
  profile selection `cw credentials --local|--cloud --profile NAME set bound
  id:<id>`, `cw credentials --local|--cloud list`, `rotate`, `revoke`, and
  `delete`.
- **States to exercise:**
  - enrolling a synthetic canary token via stdin and via the hidden prompt in
    both `--local` and `--cloud`, covering:
    - default `Authorization: Bearer` (vendor API token);
    - explicit `--header Authorization --scheme token` (Forgejo / Gitea API
      token);
    - custom header with no scheme, `--header X-Api-Key --scheme none`;
  - enrollment and profile-save refusals:
    - wildcard host (`*.example.com`), IP address (`1.1.1.1`), non-443 port
      (`api.example.com:8443`), single-label or internal host (`api.local`),
      built-in provider host (`api.anthropic.com`), deployment-owned reserved
      host (`bound_host_reserved`), and refused header (`Cookie`, `Host`,
      `X-Forwarded-For`, `Codewire-Refusal`);
    - attempting to change hosts, header, or scheme without creating a new
      credential (fixed-binding / re-entry rule);
    - selecting two `header` credentials naming the same host in one profile
      (`bound_host_conflict`);
    - organization ownership gate: a plain organization member is refused
      creating or rotating an organization `bound` credential; an organization
      admin succeeds, a member selects it through a profile, and the swap audit
      records the member's user ID;
  - using the credential inside a Linux local VM, a Mac local VM, and a hosted
    Sandbox on Dev against `FIXTURE` (the Dev HTTPS echo fixture described in
    [`docs/journeys/host-bound-secrets.md`](host-bound-secrets.md) that
    records SHA-256 digests of received headers without logging values), a
    second bound host `FIXTURE_B`, and an unbound host `OTHER`;
  - response redaction: `https://FIXTURE/echo` returns the response with the
    canary redacted in raw, JSON-escaped, percent-encoded, and base64 forms;
  - fail-closed runtime refusals:
    - sending `$VAR` to unbound host `OTHER` delivers only the `cwp1_`
      placeholder and never the canary;
    - replaying `$VAR` to another bound host `FIXTURE_B` returns `403` with
      `Codewire-Refusal: credential_not_bound_to_host` and is never forwarded;
    - sending `$VAR` to `FIXTURE` in another header (`X-Other-Header`), with a
      wrong scheme (`Basic` instead of `Bearer`), in the query string
      (`?token=$VAR` or percent-encoded), or in the request body returns `403`
      with `Codewire-Refusal: placeholder_outside_binding` and is never
      forwarded;
    - sending `$VAR` beside a second credential header or a duplicated bound
      header returns `400` with `Codewire-Refusal: credential_conflict` and is
      never forwarded;
    - in a hosted Sandbox, sending a plain application secret or non-Codewire
      token to `FIXTURE` returns `403` with
      `Codewire-Refusal: selected_credential_only`;
    - under the `locked` network policy without an allow rule for
      `FIXTURE:443`, the request is denied by egress policy;
    - rotating the token (`rotate NAME`) swaps in the new canary on the next
      request without changing the binding; revoking (`revoke NAME`) makes the
      next request fail closed (`403 credential_revoked`) without reaching
      `FIXTURE`; deleting (`delete NAME`) removes the credential once unset
      from profiles.
- **Driving it:**
  1. Enrol the synthetic canary bound to `FIXTURE` (`add bound`, no command
     yet; #5043), select it in a scratch profile, and create a Linux local VM
     and a Dev hosted Sandbox with that profile and a network policy allowing
     `FIXTURE`, `FIXTURE_B`, and `OTHER` on port 443.
  2. Inside the environment, inspect the projected environment variable, send
     `curl -H "Authorization: Bearer $VAR" https://FIXTURE/`, repeat to
     `https://FIXTURE/echo`, and send the same header to `https://OTHER/` and
     `https://FIXTURE_B/`.
  3. Exercise each wrong-header, wrong-scheme, query, body, duplicate-header,
     plain-secret (hosted), `locked` policy, rotate, and revoke case above,
     then run `scripts/ci/verify/scan-token-shapes.py` and grep the
     environment for the canary.
- **Proof:**
  - inside the environment, the projected variable holds a `cwp1_` placeholder
    (`<prefix>cwp1_` + 43 base64url characters), never the canary; a second
    environment selecting the same profile receives a distinct placeholder;
  - `FIXTURE` records the SHA-256 digest of `<scheme> <canary>` (matching
    `Bearer`, `token`, and `none` cases); `FIXTURE/echo` contains no raw,
    JSON-escaped, percent-encoded, or base64 canary;
  - `OTHER` records only the placeholder digest, never the canary; `FIXTURE_B`
    and every wrong-header, wrong-scheme, query, body, and conflict probe
    return the expected `403`/`400` `Codewire-Refusal` header and never reach
    the upstream host;
  - `scripts/ci/verify/scan-token-shapes.py` and a canary scan across
    `/proc/*/environ`, workspace files, and logs find zero canary bytes;
  - audit records one closed line per swap and refusal naming credential ID,
    acting user ID, canonical host, presentation `header`, and outcome, with
    no token, placeholder, path, or header value.
- **Gotchas:** compare SHA-256 digests only; never print the canary. Changing a
  profile's bound hosts takes effect on a restart locally or a replacement Pod
  hosted, never by mutating a live front door.
- **Observed:** observed on Dev, 2026-12-06, Dev source `fd382e303a`
  (`codewire/deploy` `8354a0024a`, `promote-dev` #99237, carrying #7166, #7230,
  and #7251; `cw 0.1.0` from `d527f7bb68`), via
  `scripts/runtime/dev/with-dev-personal-walk.sh` (run
  `walk5043-20261206165348-0a35b6`, cleaned up with `leftover creds=0
  profiles=0 envs=0` and `cli_sign_in_ended=true`):
  - **Passed end-to-end on `fd382e303a`:**
    - enrollment refused wildcard host (`*.vendor.example.com`), reserved
      provider host (`api.anthropic.com`), deployment origin host
      (`codewire-dev.sh`), reserved header (`Host`), and `--basic --env-var`;
    - `cw credentials --cloud add bound` enrolled synthetic `header` Bearer
      (`echo-walk.codewire-dev.sh`, `--prefix vt_`,
      `--env-var WALK_VENDOR_TOKEN`) and `X-Api-Key` / `--scheme none`
      (`example.com`) credentials without printing canary bytes;
      `list --output json` returned canonical `bound_binding` metadata with
      zero canary bytes;
    - `cw credentials --cloud --profile <name> set bound` accepted the forge
      pair (`header` + `basic` on `echo-walk.codewire-dev.sh`) and a second
      bound host (`example.com`), and refused a conflicting second `header`
      credential on `echo-walk.codewire-dev.sh`;
    - `cw --cloud create --profile id:<profile>` succeeded in `1.2s` (earlier
      `dc4bf30ba9` failed 2/2 with `sandbox claim missing during creating`;
      fixed by #7230 and confirmed absent on `429f2131c3` and `fd382e303a`);
    - guest projection held `WALK_VENDOR_TOKEN` (`vt_cwp1_`, 51 chars),
      `WALK_SECOND_TOKEN` (`cwp1_`, 48 chars), and
      `SSL_CERT_DIR=/etc/ssl/certs:/codewire/run/egress-trust/ca.d`; front-door
      TLS leaf presented `issuer=CN = Codewire hosted egress CA`,
      `subject=CN = echo-walk.codewire-dev.sh`;
    - header Bearer swap succeeded on `echo-walk.codewire-dev.sh`
      (`request_id=40070ade097f438cae39e3a2c0b8e82b`, received header SHA-256
      matched `Bearer <canary>`) and `/echo` redacted raw and base64 canary
      forms (`request_id=cec39ab1764243bea139e5867edb13aa`);
    - unbound host (`httpbin.org`) received only the `vt_cwp1_` placeholder and
      zero canary bytes;
    - all 10 runtime refusals passed: cross-host header & basic replay to
      `example.com` (`403 credential_not_bound_to_host`), wrong header
      `X-Other-Header`, wrong scheme (`Basic`), cross-presentation `basic` as
      `Bearer` and `header` inside `Basic`, query string, and request body
      (`403 placeholder_outside_binding`), second credential header
      (`400 credential_conflict`), and non-Codewire token on bound host
      (`403 selected_credential_only`);
    - in-place `cw credentials --cloud rotate` swapped the new canary with the
      same placeholder (`request_id=1871bf3e7de542b39859819730069e5a`);
      `cw credentials --cloud revoke` returned `403 Codewire-Refusal:
      credential_revoked` on the next request;
    - zero-canary scan across `/proc/*/environ`, `$HOME`, and `/workspace`
      returned `canary_hits=0`.
  - **Passed on Linux local KVM VM (`main` `7d265ac37f` #7270 and `58b0645b63` #7294, 2026-12-07):**
    - ran in an isolated `systemd-run --user --scope` with a disposable `HOME`,
      `local_credential_store = "file"`, Cloud Hypervisor v54, Linux
      `6.18.48-codewire5`, and a fresh `seed=14;cw_catalog=1;net=2` initramfs
      (`sha256=194b2334d593a56a`) and `cw` built from `58b0645b63`;
    - `#7270` (`7d265ac37f`) verified enrollment refusals (wildcard host,
      `api.anthropic.com`, `.internal`/`.local`, `Host`, `--basic --env-var`),
      duplicate `header` refusal, delete-in-use gate while referenced by a
      profile or running VM, and guest zero-canary scan (`canary_hits=0`);
    - `#7294` (`58b0645b63`) verified bound-only VM boot (`walk5043-live`) with
      guest projection (`WALK_VENDOR_TOKEN` 51-char `vt_cwp1_`,
      `WALK_SECOND_TOKEN` 48-char `cwp1_`,
      `SSL_CERT_DIR=/etc/ssl/certs:/run/codewire-host/egress-ca.d`,
      `/run/codewire-host/ca-certificates.crt`), front-door leaf cert
      (`subject=CN = echo-walk.codewire-dev.sh`, `issuer=CN = Codewire
      environment egress CA`), header Bearer swap
      (`request_id=f9c7f694956c49cd99079e6f1c6bfc44`) + `/echo` redaction
      (`7e9248f7a136459a8bdf05a31999f231`), second-host `X-Api-Key`/`none` swap
      + redaction (`httpbin.org`, `200`, 0 canary bytes), cross-host and
      wrong-header refusals (`403 credential_not_bound_to_host`,
      `403 placeholder_outside_binding`), unbound `example.com` passthrough
      (`200`), in-place rotation (`b5e0730b157548f2a5074296fb1b75c9`), live
      revocation (`403 credential_revoked`), and clean teardown (`envs=[]`,
      `creds=[]`, `0 loaded units`).
  - **Dev overlay note resolved (`codewire/deploy#514`):**
    `CODEWIRE_BOUND_HOST_RESERVED_NAMES` is now patched onto
    `Deployment/codewire-credential-service` in both Dev and Production overlays
    alongside `Deployment/codewire-orchestration`.
  - **Not yet observed:** `locked` network policy refusal, organization-admin
    ownership gate, and macOS local VM.

## 23. `cred-host-bound-basic-git`: clone a private repository from a non-GitHub forge over HTTPS through the front door

Hosted (#7159, #7166, #7230, #7251) and local (#7270, #7294) paths shipped
(#5043). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Host-bound credentials: generic bearer and basic (#5043)".

- **Entry points:** `cw credentials --local|--cloud add bound --name NAME
  --host FORGE_HOST --basic [--username USER]`, profile selection
  `cw credentials --local|--cloud --profile NAME set bound id:<id>`, and
  `git clone https://FORGE_HOST/OWNER/PRIVATE_REPO.git` inside the environment.
- **States to exercise:**
  - enrolling a `basic` bound credential for a non-GitHub forge host
    (`FORGE_HOST`) with a scoped private-repository token and non-secret
    username;
  - selecting that `basic` credential in the same profile alongside a `header`
    bound credential (for example `Authorization: token`) on `FORGE_HOST`,
    proving one profile serves both the forge's REST API and Git over HTTPS on
    the same host without `bound_host_conflict` (while two `basic` credentials
    or an `Authorization: Basic` `header` credential beside `basic` on
    `FORGE_HOST` are refused `bound_host_conflict`);
  - cloning a private repository from `https://FORGE_HOST/OWNER/PRIVATE_REPO.git`
    over HTTPS inside a Linux local VM, a Mac local VM, and a hosted Sandbox on
    Dev;
  - verifying Git's configuration inside the environment has a credential
    helper for `https://FORGE_HOST` and `http.https://FORGE_HOST/.sslCAInfo`,
    and **no** `url.*.insteadOf` rewrite for `FORGE_HOST`;
  - fail-closed checks:
    - sending the `basic` placeholder to an unbound host `OTHER` delivers only
      the placeholder and never the forge token;
    - sending the `basic` placeholder to another intercepted host `FIXTURE_B`
      returns `403` (`credential_not_bound_to_host`) and is never forwarded;
    - sending the `basic` placeholder in `Authorization: Bearer <placeholder>`
      or another header, query string, or body on `FORGE_HOST` returns `403`
      (`placeholder_outside_binding`), and sending the paired forge API
      `header` placeholder inside `Authorization: Basic` on `FORGE_HOST` also
      returns `403` (`placeholder_outside_binding`);
    - revoking the `basic` credential makes the next `git ls-remote` fail
      closed (`403 credential_revoked`) without reaching `FORGE_HOST`.
- **Driving it:**
  1. Enrol the `basic` credential for `FORGE_HOST` (and a paired `header`
     credential for `FORGE_HOST`'s API; no command yet; #5043), select both in
     one profile, and start a Linux local VM and a Dev hosted Sandbox.
  2. Inside the environment, inspect `git config --list` and invoke the
     configured Git credential helper for `https://FORGE_HOST` and for
     `https://OTHER`.
  3. Run `git clone https://FORGE_HOST/OWNER/PRIVATE_REPO.git`, run a paired
     forge API request with the `header` credential's placeholder variable,
     and run the cross-host, cross-presentation, and post-revoke probes above.
- **Proof:**
  - `git clone https://FORGE_HOST/OWNER/PRIVATE_REPO.git` succeeds through the
    front door, and the paired API request on `FORGE_HOST` succeeds with its
    own distinct `cwp1_` placeholder;
  - Git's credential helper returns the configured non-secret username and a
    `cwp1_` placeholder for `https://FORGE_HOST` and returns nothing for
    `https://OTHER`; `git config --list` contains no `insteadOf` rewrite for
    `FORGE_HOST`;
  - neither the forge Git token nor the forge API token appears in the
    environment's variables, `.git/config`, `~/.git-credentials`,
    `/proc/*/environ`, or logs (`scripts/ci/verify/scan-token-shapes.py` and
    canary scan clean);
  - every cross-host, cross-presentation, and post-revoke probe fails closed
    with the expected `403` refusal and never forwards the real token.
- **Gotchas:** SSH to a non-GitHub forge uses the SSH signer and
  `codewire.yaml` `known_hosts` pins, not this credential. Use a short-lived,
  scoped test repository token for the walk and revoke and delete it
  immediately afterwards.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `fd382e303a`
  (`codewire/deploy` `8354a0024a`, `promote-dev` #99237, carrying #7166, #7230,
  and #7251; `cw 0.1.0` from `d527f7bb68`), via
  `scripts/runtime/dev/with-dev-personal-walk.sh` (run
  `walk5043-20261206165348-0a35b6`, cleaned up with `leftover creds=0
  profiles=0 envs=0`):
  - **Passed on `fd382e303a`:**
    - `cw credentials --cloud add bound --host echo-walk.codewire-dev.sh
      --basic --username walk-git-bot`, `list --output json` canonical
      `bound_binding` metadata, and same-host forge pair selection alongside a
      `header` credential without `bound_host_conflict`;
    - inside the Sandbox, `git config --list` held
      `credential.https://echo-walk.codewire-dev.sh.helper=` and
      `http.https://echo-walk.codewire-dev.sh/.sslcainfo=` with no `insteadOf`
      rewrite; `git credential fill` returned `username=walk-git-bot` and a
      48-char `cwp1_` placeholder for `echo-walk.codewire-dev.sh` and nothing
      for unbound `httpbin.org`;
    - Basic swap succeeded on `echo-walk.codewire-dev.sh`
      (`request_id=fc5b1d546ebd401cab8a5cf7f22fe6c9`, received header SHA-256
      matched `Basic base64(walk-git-bot:<canary>)`) and `/echo` redacted raw,
      base64, and `Basic` base64 canary forms
      (`request_id=0e4b45f6767b4aa5aae4e66d4d2f3ad9`);
    - cross-host replay to `example.com` returned `403
      credential_not_bound_to_host`; cross-presentation probes (`basic` as
      `Bearer` and `header` inside `Basic` on `echo-walk.codewire-dev.sh`)
      returned `403 placeholder_outside_binding`;
    - revoking the `basic` credential (after revoking the paired `header`
      credential, leaving zero active bound credentials on
      `echo-walk.codewire-dev.sh`) returned `403 Codewire-Refusal:
      credential_revoked` immediately and again after sleeping 4s past
      `EgressService` `WATCH_INTERVAL` (2s) — confirming absence of the
      `429f2131c3` symptom where `cw-egress` dropped interception and returned
      `HTTP 200` (#7251);
    - zero-canary scan across `/proc/*/environ`, `$HOME`, and `/workspace`
      returned `canary_hits=0`.
  - **Passed on Linux local KVM VM (`main` `58b0645b63` #7294, 2026-12-07):**
    - `cw credentials --local add bound --host echo-walk.codewire-dev.sh --basic
      --username walk-git-bot` beside `walk-header` in `walk-5043`; inside
      `walk5043-live`, `git config --list` projected
      `http.https://echo-walk.codewire-dev.sh/.sslcainfo=/run/codewire-host/ca-certificates.crt`
      and `credential.https://echo-walk.codewire-dev.sh.helper` with no
      `insteadOf`, and `git credential fill` returned `username=walk-git-bot` +
      a 48-char `cwp1_` placeholder for `echo-walk.codewire-dev.sh` and empty
      for `httpbin.org`;
    - Basic swap succeeded on `echo-walk.codewire-dev.sh`
      (`request_id=f5b6d3d82fb04884b8bc6de0187c1f2f`, received header SHA-256
      matched `Basic base64(walk-git-bot:<canary>)`) and `/echo` redacted canary
      bytes (`request_id=546a01fde0d84641bb3c396852f5d717`);
    - cross-host replay to `httpbin.org` returned `403
      credential_not_bound_to_host`; cross-presentation replay (`basic` as
      `Bearer`) returned `403 placeholder_outside_binding`; revoking
      `walk-basic` (after `walk-header`, leaving zero active bound credentials
      on `echo-walk.codewire-dev.sh`) returned `403 Codewire-Refusal:
      credential_revoked`; cleaned up with `envs=[]`, `creds=[]`, `0 loaded
      units`.
  - **Not yet observed:** live `git clone` of a private repository against a
    non-GitHub forge over HTTPS and macOS local VM.

## 24. `cred-profile-choice`: choose the profiles that use a credential

Issues: #4929 and #4944. The rules are in
`docs/dev/SECRETS-AND-CREDENTIALS.md`, "Putting a credential in profiles";
the question is screen 6 of the approved credentials screens (owner,
2026-11-15). Written before the code; every step is not yet observed.

- **Entry points:** the question after `cw credentials --local|--cloud
  connect`, `add` and `generate` at a terminal; `cw credentials
  --PLACEMENT --profile P use NAME`; `--profile P set ENTRY NAME` where the
  entry holds another credential; `cw credentials use` with nothing else
  given; the configuration editor's "Set up a profile"; the dashboard's
  question after adding a credential, and its profile dialogs.
- **States to exercise:**
  - no profile, one (the default) and several;
  - "Create a new profile…" chosen;
  - a chosen profile whose entry holds another credential, answered yes,
    and answered no;
  - Esc, and Enter with nothing selected;
  - no terminal, `--yes` and `--output json`;
  - an OpenAI API key, which fits Codex and OpenAI API;
  - `use` on a missing profile, on a profile that already uses the
    credential, and replacing without a terminal, with and without
    `--replace`;
  - `set claude`;
  - a profile changed between the question and the write.
- **Driving it:** the throwaway `HOME` and private store of
  [Before the walk](#before-the-walk), synthetic API keys typed at the
  hidden prompt in a pty, and names starting `walk-profile-`. For each
  placement:
  1. `cw credentials --PLACEMENT add anthropic --name walk-profile-a` at a
     pty, in a store with no profile: choose "Create a new profile…" and
     name it `walk-profile-personal`.
  2. `cw credentials --PLACEMENT --profile walk-profile-work use
     walk-profile-a`.
  3. `add anthropic --name walk-profile-b` at a pty: select both profiles,
     answer `y` for `walk-profile-work` and `N` for
     `walk-profile-personal`.
  4. `--profile walk-profile-personal use walk-profile-b < /dev/null`, then
     the same with `--replace`.
  5. `--profile walk-profile-personal use walk-profile-b` again.
  6. `add openai --name walk-profile-k` at a pty; then `--profile
     walk-profile-work use walk-profile-k < /dev/null`.
  7. `--profile walk-profile-work set claude walk-profile-a < /dev/null`,
     then with `--replace`.
  8. `add anthropic --name walk-profile-c` with the key from stdin, and
     again at a pty with `--output json`; at a pty once more, pressing Esc.
  9. `cw credentials --PLACEMENT use` at a pty with nothing else given.
  10. `--profile walk-profile-work use walk-profile-a --output json`.
  11. In the dashboard, add a synthetic key and answer its question; open a
      profile's dialog.
- **Proof:**
  - step 1: the question reads as screen 6, with the one row "Create a new
    profile…" and none selected; the result is `✓ walk-profile-a is now in
    walk-profile-personal` and `→ cw create` (on this computer, `→ cw create
    --local`); `profiles list` shows
    `walk-profile-personal` as the default;
  - step 2: `✓ Created profile "walk-profile-work" with walk-profile-a`;
  - step 3: `walk-profile-personal (default)` starts selected and reads
    `Claude: walk-profile-a, will be replaced`; `walk-profile-work` reads
    `Claude: walk-profile-a` until selected; the replace question names
    each profile; the result names only `walk-profile-work`, and
    `--profile walk-profile-personal get` still shows `walk-profile-a`;
  - step 4: refused, naming `--replace`, and nothing changed; with it,
    `✓ walk-profile-b replaced walk-profile-a in profile
    "walk-profile-personal"`;
  - step 5: says the profile already uses it, exits 0, no new revision;
  - step 6: the which-entry question with one line each for Codex and
    OpenAI API; piped, refused, with `→ cw credentials --profile
    walk-profile-work set codex walk-profile-k`;
  - step 7: `claude` acts as `anthropic`: refused without `--replace`,
    replaced with it;
  - step 8: from stdin and with `--output json`, no question, no profile
    changed, and text output ends with `→ cw credentials --profile
    walk-profile-personal use walk-profile-c`; JSON stdout holds only the
    credential; Esc says it isn't in a profile yet, with the same `→` line;
  - step 9: the profile is asked first, then only the credentials that fit,
    with their kind and entry; GitHub isn't offered;
  - step 10: stdout is only the profile, in `--profile P get --output json`'s
    shape;
  - step 11: the dashboard question lists every profile with only the
    default checked, what each entry holds, and a confirmation before a
    replacement; the dialog names Claude Code, Codex, OpenAI API and SSH;
  - in every step, no line says only "updated to revision N", and the
    words are the glossary's.
- **Gotchas:**
  - a key piped on stdin means no terminal, so step 8's first half shows no
    question; the question needs a pty;
  - the question is on stderr and the result line on stdout: capture both;
  - a profile changed by another command between the question and the
    write is refused, never overwritten; drive it with a second
    `--replace` from another shell while the question is open;
  - restore the account's default profile afterwards, as
    [Before the walk](#before-the-walk) says.
- **Observed:** not yet observed.

## 25. `cred-github-only`: a profile with only GitHub

Issue: #5480. The rules are in `docs/dev/SECRETS-AND-CREDENTIALS.md`,
"Putting a credential in profiles" ("A profile with only GitHub"). Written
before the code; every step is not yet observed.

- **Entry points:** `cw credentials --local|--cloud connect github`;
  `--profile P use NAME` on the GitHub connection; the guided flow's
  `Only GitHub for now`; `--profile P set github NAME`; `cw create` from
  `git@github.com:OWNER/REPO` with that profile; the dashboard's Create
  profile.
- **States to exercise:**
  - no profile yet, at a terminal and without one;
  - a profile already in the store;
  - `use` on a missing profile and on an existing one;
  - `set github`, with a GitHub connection and without one;
  - a local VM whose network policy doesn't allow GitHub (#4926).
- **Driving it:** a store whose only credential is GitHub: locally, the
  throwaway `HOME` and private store of [Before the walk](#before-the-walk);
  in the cloud, an account on Dev holding only a GitHub connection, not the
  owner's, which holds more. The device code is approved by a person, once
  per placement. A private repository the connection can read. Names start
  `walk-gh-`.
  1. `cw credentials --PLACEMENT --profile walk-gh-x set github walk-gh`
     before connecting.
  2. `cw credentials --PLACEMENT connect github --name walk-gh` at a pty:
     choose "Create a new profile…", name it `walk-gh-only`.
  3. `cw credentials --PLACEMENT profiles list` and `--profile walk-gh-only
     get`.
  4. `cw create --PLACEMENT --profile walk-gh-only --name walk-gh-env
     git@github.com:OWNER/REPO` (locally, `--profile local:walk-gh-only`),
     then `git fetch` in the checkout inside the environment.
  5. `--profile walk-gh-two use walk-gh`, twice.
  6. `--profile walk-gh-two set github walk-gh`.
  7. `cw credentials --PLACEMENT connect github --name walk-gh --yes` (a
     reconnect) with a profile in the store.
  8. In a second throwaway `HOME`, `connect github` with stdout and stderr
     piped and no profile.
  9. In the dashboard, Create profile with no credential.
- **Proof:**
  - step 1: refused with `→ cw credentials connect github`;
  - step 2: the question has the one row "Create a new profile…"; the
    result is `✓ walk-gh is now in walk-gh-only` and `→ cw create` (on this
    computer, `→ cw create --local`);
  - step 3: `walk-gh-only` is the default and has no entries; `get` shows
    the GitHub connection included;
  - step 4: the private repository is cloned through the GitHub connection,
    and `fetch` works; no GitHub token is in the environment;
  - step 5: first `✓ Created profile "walk-gh-two" with walk-gh`, then that
    it already includes GitHub, exit 0, nothing changed;
  - step 6: refused, saying what to do when GitHub is all you have, with
    `→ cw credentials --profile walk-gh-two use walk-gh`;
  - step 7: no question; one line that every profile includes the GitHub
    connection;
  - step 8: no question, and the output ends with `→ cw credentials
    --profile PROFILE use walk-gh`;
  - step 9: the profile is made and says it includes GitHub;
  - in both placements, the same words.
- **Gotchas:**
  - a local VM's policy must allow `github.com` and `api.github.com`, or
    the GitHub route refuses with `network_policy_refuses_github`, which
    says nothing about the profile;
  - a hosted walk on the owner's account proves nothing here: it holds
    other credentials;
  - delete the walk's environment and profiles, and disconnect the GitHub
    connection only if the walk made it.
- **Observed:** not yet observed.

# CI configuration

The workflows, CI scripts and their tests name no site. Every forge,
registry and storage location comes from configuration. A site that runs
Codewire's CI on its own Forgejo sets the values below once; nothing in the
tree changes.

What a deployment itself configures, such as the registries its runtime
images come from, is in the [configuration reference](../CONFIGURATION.md).

## Supply-chain and published image scanning

Codewire runs two complementary supply-chain gates:

- **Source and dependency approval (`.gitea/workflows/source-approval.yml`):**
  Runs on `pull_request_target` and `main`/`mq/**` pushes from the protected
  base using the sealed `supplychain` scanner over candidate data only (source
  dependencies, workflow hardening, private-content mirror checks, and
  `.supplychain/source-policy.json`). Required for merge.
- **Published container OS-package vulnerability scanning (`#5402`):** Runs off
  the PR and `main` CI paths, by exact pushed digest, across all 11 published
  OS-package image families (`deploy-dev.yaml`, `support-images.yaml`), with
  reviewed expiring exceptions in `.supplychain/image-vulnerability-exceptions.json`
  and `dev.codewire.os-scan=pass` Cosign attestations enforced on promotion via
  `CODEWIRE_REQUIRE_OS_SCAN`. See
  [`IMAGE-VULNERABILITY-SCANNING.md`](IMAGE-VULNERABILITY-SCANNING.md) for the
  complete specification (scope, excluded `FROM scratch` and CLI binary release
  artifacts, scanner/DB freshness bounds, attestation format, and cross-repo
  daily rescan and runner-image scanning).

## GitHub-only OpenSSF publication and code scanning

`.github/workflows/scorecard.yml` runs the official OpenSSF Scorecard action on
the GitHub mirror's `main` branch, weekly and on manual dispatch for retries.
The job is skipped while the mirror is private. On a public mirror it publishes the signed result to the
OpenSSF API and viewer, and uploads the SARIF result to GitHub code scanning.
The workflow is not CI authority or a required status and holds no mirror
credential: its only capabilities are repository read, code-scanning upload
and GitHub OIDC for OpenSSF publication. The Zola OpenSSF page reads the public
API at build time; it does not read GitHub or OpenSSF credentials.

`.github/workflows/codeql.yml` runs GitHub CodeQL static analysis on the public
mirror daily and on manual dispatch, for Actions, Go, JavaScript and
TypeScript, Python and Rust, and shows the alerts in GitHub code scanning. It
is skipped while the mirror is private and, like Scorecard, is not CI
authority: its only capabilities are repository read and code-scanning upload.
It also satisfies Scorecard's SAST check, which looks for the CodeQL analyze
action.

`.github/workflows/fuzz.yml` runs the cargo-fuzz targets in `fuzz/` on the
public mirror daily and on manual dispatch, with read-only repository access;
[FUZZING.md](FUZZING.md) describes the targets and how to reproduce a crash.

## Forgejo server

- **Action resolution.** Workflows refer to actions by short references such
  as `noel/actions-checkout@<full SHA>`. Forgejo resolves a short reference
  against `[actions] DEFAULT_ACTIONS_URL`. Set it to `self`, so the reference
  resolves on your own instance:

  ```ini
  [actions]
  DEFAULT_ACTIONS_URL = self
  ```

- **Action mirrors.** Mirror each action the workflows use into a public,
  Actions-disabled repository under the `noel` owner on your instance, keeping
  at least the pinned commit: `actions-checkout`, `actions-upload-artifact`,
  `actions-download-artifact` and `setup-bun`. The exact commits
  are the `uses:` lines in `.gitea/workflows/`.

- **Forge URL.** Forgejo gives every job the base URL its runner reaches it
  by, as `${{ github.server_url }}` and the `GITHUB_SERVER_URL` environment
  variable. Scripts call the API through it. A runner may use an internal
  name, so nothing that is published (image provenance, release checks) takes
  the forge from it: those use `CODEWIRE_SOURCE_URL` below.

## Repository Actions variables

Set these as repository (or organization) Actions variables. The workflows
pass each to their jobs under the same name. They are configuration, not
secrets; credentials come from OpenBao.

| Variable | Value | Used by |
|---|---|---|
| `CODEWIRE_SOURCE_URL` | Canonical public clone URL of this repository, for example `https://forgejo.example.com/codewire/codewire.git` | image provenance (`vcs.source`), which deployment verifies; the release tag's canonical-server check. Never an internal URL |
| `CODEWIRE_IMAGE_REGISTRY` | Image registry host, with no scheme, for example `registry.example.com` | image build, publish, sign and verify scripts; Kind's approved images; Production publication; the policy drift check's Pods |
| `CODEWIRE_R2_CACHE_ENDPOINT` | `https://` S3 endpoint of the CI compiler and layer cache buckets | sccache and workspace layer cache selection |
| `CODEWIRE_CI_SCCACHE_BUCKET_PROTECTED` | The one CI compiler and layer cache bucket. Main pushes read and write it; pull requests read it with a read-only token | the cache selectors and the protected image builds. With the endpoint set and this unset, they stop |
| `CODEWIRE_R2_RELEASES_ENDPOINT` | `https://` S3 endpoint of the `cw` release bucket | `cw` release publication (`cli-release.yaml`) |
| `CODEWIRE_OPENBAO_ADDR` | OpenBao base URL | every OpenBao credential fetch |
| `CODEWIRE_RELEASE_TAGGER` | Login of the Forgejo account whose registered GPG key signs release tags, exactly as Forgejo spells it | the release tag check in `deploy-prod.yaml` and `cli-release.yaml`: a tag counts only when Forgejo verifies it against a key on this account. Unset, every release is refused |
| `CODEWIRE_FORGEJO_INTERNAL_URL` | Internal Forgejo URL that runners register against, if it differs from the public one | release tag and receipt checks |
| `ARM64_BUILDKIT_HOST` | Host of the native arm64 BuildKit builder | arm64 image builds |
| `CONFIDENTIAL_SNP_NODE` | Dev node that runs confidential (SNP) Sandboxes | confidential smoke |
| `CODEWIRE_POLICY_DRIFT_INFRA_REPOSITORY` | `OWNER/NAME` of the infrastructure repository whose clusters' sandbox Kyverno policies the drift check reads, on this forge | `policy-drift.yml` |
| `EXPECTED_TAILNET_DIRECT_UDP_TRANSPORT_ZONE` | Transport zone the Dev tailnet direct-UDP check expects | Dev transport smoke |
| `MIRROR_PRIVATE_CONTENT_PATTERNS` | Newline-separated patterns the public-mirror content scan refuses | `source-approval.yml`, `mirror-github.yaml` |
| `CODEWIRE_WARM_CACHE_EPOCH` | Optional; changing it starts a new warm Rust cache | warm cache selection |
| `CODEWIRE_IN_JOB_BUILD_SHA` | Optional; a commit whose image builds run in the job instead of trusted BuildKit | image build recovery |
| `CODEWIRE_CI_ARCHIVE_STORE_TRUSTED` | Optional; where a main push's build publishes its test archives and its test jobs fetch them. Unset, it is main's archive store service; on main's warm VM it is `file:///ci-handoff`, a directory both runners of the VM mount | build once on a main push |
| `CODEWIRE_REQUIRE_OS_SCAN` | Optional (`0` or `1`, default `0`); when `1`, Production promotion (`deploy-prod.yaml`) and egress pin proposals (`support-images.yaml`) require a valid `dev.codewire.os-scan=pass` Cosign signature on every verified digest (`#5402`) | `deploy-prod.yaml`, `support-images.yaml` (`propose-egress-image-pin`), `verify-runtime-image-signatures.sh` |

A script that needs one of these and does not get it stops with an error that
names the variable. It never falls back to a built-in site.

### Runner labels

Every job's `runs-on` names a repository variable, never a label. Each
variable holds the label of the runner pool for one role. Jobs that differ
between a main push and every other run select the trusted variable on a main
push and the untrusted one otherwise.

| Variable | Role | Jobs |
|---|---|---|
| `CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT` | Credential-free light work | selection, aggregation, the Dev delivery trigger, source approval, measures |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_HEAVY` | Heavy metal guests (13 GiB), for every run except a main push | `ci.yaml` Database verification, `test-archive-measure.yaml` |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM` | Ephemeral medium metal guests (12 GiB, Docker socket, warm Rust cache, archive store), for every run except a main push (infra#1534, infra#3309) | `ci.yaml` Standard (only when `web`, `docs`, or `ios` is selected), Tooling (only when `workspace_agents` or `security` is selected), and both service groups (`docker run` Postgres/NATS) |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_MEDIUM_PARALLEL` | Parallel untrusted medium warm VM (capacity 8, no job Docker socket, warm Rust seats at `/ci-warm`, archive store), for every run except a main push (infra#1534, infra#3309) | `ci.yaml` Policy, Contracts, Rust SDK package, Standard (when none of `web`, `docs`, or `ios` is selected), Tooling (when neither `workspace_agents` nor `security` is selected), Rust / transport packages (1/2 & 2/2), Rust / transport feature graphs, and Rust / transport verification |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_BUILD` | The pull request Rust build runner: one metal guest whose build disk keeps the build folder between jobs (infra#1632). It compiles once per run: it runs the build legs listed in `scripts/ci/setup/build-once.sh` and publishes each leg's test archive for the test jobs | `ci.yaml` Build test archives (every run except a main push), `build-runner-measure.yaml` |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_CHECKS` | The parallel Rust checks runner inside the pull request build VMs, with its own isolated `/ci-cache` and bounded jobserver so Rust checks runs beside Build test archives without contending for the build slot (infra#1534) | `ci.yaml` Rust checks (every run except a main push) |
| `CODEWIRE_CI_RUNNER_TRUSTED_HEAVY` | Heavy metal guests on a main push | Database verification on a main push |
| `CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM` | Medium metal guests on a main push | the medium groups on a main push |
| `CODEWIRE_CI_RUNNER_TRUSTED_BUILD` | The main Rust build runner: the same as the pull request build runner, for a main push only. It builds in its own build folder (`/ci-cache/build`) and publishes to the main archive store, which only main's guests reach (infra#1632) | `ci.yaml` Build test archives on a main push |
| `CODEWIRE_CI_RUNNER_TRUSTED_CHECKS` | The parallel Rust checks runner inside main's warm VM, with its own isolated `/ci-cache` and bounded jobserver so Rust checks runs beside Build test archives on main pushes without holding up downstream test jobs (infra#1534, #7423) | `ci.yaml` Rust checks on a main push |
| `CODEWIRE_CI_RUNNER_UNTRUSTED_KIND` | The Kind producers and Edge / Kind, for every run except a main push | `ci.yaml` Kind jobs |
| `CODEWIRE_CI_RUNNER_TRUSTED_KIND` | The same Kind jobs on a main push | `ci.yaml` Kind jobs on a main push |
| `CODEWIRE_CI_RUNNER_TRUSTED_LIGHT` | Protected publication, signing and release jobs, which hold OIDC roles and build on the trusted BuildKit builder | Dev and Production delivery, support images, release, mirror |
| `CODEWIRE_CI_RUNNER_MACOS` | Native macOS builds | the macOS `cw`, the VZ helper and the runtime pack |

Main's warm VM (infra#1534)
is one persistent Kata VM reserved for main pushes. It runs two stock Forgejo
runners: `ci-vm-main-build` takes the build job, one at a time, in its
persistent build folder, and `ci-vm-main` takes every other job of the run,
several at once on one Docker daemon. Moving main onto it is a variable flip:
`CODEWIRE_CI_RUNNER_TRUSTED_BUILD=ci-vm-main-build`,
`CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM=ci-vm-main`,
`CODEWIRE_CI_RUNNER_TRUSTED_HEAVY=ci-vm-main` and
`CODEWIRE_CI_ARCHIVE_STORE_TRUSTED=file:///ci-handoff`. Setting them back to
`ci-trusted-build`, `ci-trusted-medium`, `ci-trusted-heavy` and unset restores
the per-job guests, once their capacity is back (infra). On the VM, jobs that
keep a warm Rust cache take a seat named after the job
(`select-warm-rust-cache.sh`), and jobs sharing the Docker daemon name their
containers after their run and job.

A missing variable never selects another runner. The job waits on a label
named `unset-<variable>` that no runner advertises, so the queue shows which
variable to set. A main push never falls through to an untrusted runner.

## Local runs

Scripts read the same names outside CI. A workstation sets these in
`~/.config/codewire/env` (or an untracked `.envrc`; see `.envrc.example`):

```sh
export CODEWIRE_IMAGE_REGISTRY=registry.example.com
export GITHUB_SERVER_URL=https://forgejo.example.com
export CODEWIRE_FORGEJO_FIXTURE_REPOSITORY=example/supplychain
export CODEWIRE_CI_SCCACHE_BUCKET_UNTRUSTED=example-ci-cache-untrusted
```

- `CODEWIRE_CI_SCCACHE_BUCKET_UNTRUSTED` is the disposable cache bucket a
  local workspace build uses in `r2` mode without main or pull-request trust.
  CI never selects it, so it is not an Actions variable.

- `GITHUB_SERVER_URL` is the Forgejo base URL. The CI measures and the local
  VM journeys that clone a Forgejo-hosted source need it.
- `CODEWIRE_FORGEJO_FIXTURE_REPOSITORY` is the `owner/name` of that
  Forgejo-hosted source: a public repository on the same instance that holds
  the pinned commit the journeys check out. Mirror the public supply-chain
  scanner repository, `https://github.com/noeljackson/supplychain`, to get it.
  The Linux native smoke and the macOS local VM inputs journey need it.
- A release tag push needs no token. The pre-push hook checks only local facts:
  the tag is annotated and its signature verifies, it names a commit on the
  push remote's `main`, the workspace pin is current, and the support pair is
  published. Release selection in `deploy-prod` and `cli-release` reverifies
  the tag from main's code with the job's own token before anything is
  published.
- `CODEWIRE_IMAGE_REGISTRY` is needed by the Dev and confidential smokes and
  Kind's sealed CI inputs. A local Kind loop that builds its own images does
  not need it.
- `CODEWIRE_SOURCE_URL` is read only by the protected image builds and the
  release tag check, which run in CI.

## Tests

Tests use the reserved names `git.example.invalid`, `registry.example.invalid`
and other `*.example.invalid` endpoints, so they pass anywhere.
`python3 scripts/checks/repo_checks.py private-host-literals` (policy core)
refuses the live forge and registry host names and literal R2 account
endpoints everywhere except the Dev and Production deployment paths that move
to the deploy repository.

# Setup Codewire Cache (`actions/setup-cache`)

Reusable GitHub Actions and Forgejo Actions step that authenticates to **Codewire Cache** via short-lived OIDC tokens (zero static secrets) and configures remote build caching (`sccache` WebDAV).

## Prerequisites

Enable Codewire Cache for your organization and register OIDC trust rules for your repository:

```bash
# Enable build cache for your organization
cw cache config --enabled true

# Allow main branch pushes to read/write the protected `main` scope
# (prefer --repository-id over mutable --repository so renames/transfers cannot match)
cw cache oidc add \
  --name gh-main \
  --issuer https://token.actions.githubusercontent.com \
  --priority 10 \
  --repository-id <github-repository-id> \
  --ref refs/heads/main \
  --ref-type branch \
  --event-name push \
  --write-scope main \
  --read-scopes main

# Allow pull_request jobs to read [pr/<N>, main] and write only pr/<N>
# (the server automatically prepends the resolved pr/<N> write scope to read_scopes)
cw cache oidc add \
  --name gh-pr \
  --issuer https://token.actions.githubusercontent.com \
  --priority 20 \
  --repository-id <github-repository-id> \
  --event-name pull_request \
  --write-scope 'pr/${pr}' \
  --read-scopes main
```

## Usage

```yaml
permissions:
  contents: read
  id-token: write

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: codewiresh/codewire/actions/setup-cache@main
        with:
          org-id: ${{ vars.CODEWIRE_ORG_ID }}
          # Optional: override origin for self-hosted or non-production deployments
          # origin: https://cache.codewire.sh
          tools: sccache
      - run: cargo build --workspace
```

At job end, the built-in `post:` step automatically prints `sccache --show-stats` to the job summary (`$GITHUB_STEP_SUMMARY`) and stops the `sccache` server.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `org-id` | yes | — | Immutable Codewire organization UUID. |
| `origin` | no | `https://cache.codewire.sh` | Codewire Cache HTTPS origin. |
| `tools` | no | `sccache` | Comma-separated tool integrations (`sccache`). |
| `install-sccache` | no | `true` | Installs checksum-verified `sccache` `0.17.0` on Linux `x86_64`/`arm64` if missing or older. |
| `write-scope` | no | `""` | Optional write scope narrowing passed to `/v1/auth/oidc/exchange` (omit to use the OIDC rule default). |
| `read-only` | no | `false` | Request a read-only Cache Token (`write_scope: ""`). Cannot be combined with a non-empty `write-scope`. |
| `read-scopes` | no | `""` | Optional comma-separated read scopes narrowing passed to `/v1/auth/oidc/exchange`. |
| `fail-on-error` | no | `false` | Fail the step if cache setup fails. Default `false` degrades cleanly to a cold build. |

## Outputs

| Output | Description |
| --- | --- |
| `cache-enabled` | `"true"` when cache setup succeeded, otherwise `"false"`. |
| `write-scope` | Granted write scope (or empty for read-only sessions). |
| `read-scopes` | JSON array of granted read scopes. |

## Security Notes

- Zero third-party npm dependencies (pure Node 24 standard library).
- Enforces `https://` on `origin`, disables HTTP redirects on token/exchange requests, masks the exchanged Cache Token with `::add-mask::`, and verifies SHA-256 digests before installing `sccache`.
- Fails soft by default (`fail-on-error: false`) so transient cache errors never block CI builds.

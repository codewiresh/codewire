---
title: Application secrets
description: Store write-only values like DATABASE_URL at organization, project, or personal scope and inject them into selected environments.
updated: 2026-12-05
weight: 2
aliases: ["/guides/application-secrets"]
---

**Application secrets** are write-only environment variables (like `DATABASE_URL` or `SENTRY_DSN`) injected into every process inside environments that select them. For model API keys, GitHub, and SSH keys, use [Credentials](@/secrets/credentials.md) instead so the keys stay outside the VM.

```sh
# 1. Create a secret project and store a value (read from stdin or hidden prompt)
cw secrets --cloud projects create app
printf 'postgres://app@db.internal/app\n' | cw secrets --cloud --project app set DATABASE_URL

# 2. Select it when creating an environment
cw create --name my-app --image workspace --secrets app
cw exec --in my-app -- sh -c 'echo "$DATABASE_URL"'
```

## Scopes

Every `cw secrets` command names its store (`--cloud` or `--local`) and one scope before the subcommand. Lists show key names and timestamps only, never values.

| Scope | Store with | Select with |
| --- | --- | --- |
| **Project** *(named collection)* | `cw secrets --cloud --project NAME set KEY` | `--secrets NAME` |
| **Organization** *(owners/admins)* | `cw secrets --cloud --organization set KEY` | `--org-secrets` |
| **Personal** | `cw secrets --cloud --user set KEY` (or `--local --user`) | `--user-secrets platform` or `local` |

Keys must match `[A-Za-z_][A-Za-z0-9_]*`; values are UTF-8 up to 64 KiB. Manage keys with `list`, `rename OLD NEW`, and `delete KEY`.

## Select in CLI or `codewire.yaml`

```sh
cw create --name app --image workspace --secrets development --user-secrets platform --org-secrets
cw update app --secrets development
cw update app --clear-secrets
```

Or declare the selection in `codewire.yaml` (names only, never values) and preview which source supplies each key with `cw secrets --cloud preview --file codewire.yaml`:

```yaml
secrets:
  organization: true
  user: platform
  project: development
```

## Precedence and visibility

- **Precedence** (highest to lowest): environment's own `environment:` config → personal → project → organization.
- **Updates:** changed secret values apply on the next process launch; changing an environment's selected scopes restarts it after confirmation (keeping its disk).
- **Visibility:** every process and root inside the environment can read selected application secrets. Cloud sandboxes select platform sources only; local VMs can select local or platform sources.

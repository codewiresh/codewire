---
title: Secrets and credentials
description: cw secrets for application secrets and cw credentials for provider credentials and profiles.
updated: 2026-12-30
weight: 5
aliases: ["/cli/secrets-and-credentials"]
---

Use `--local` for protected storage on this computer (Linux and macOS), or
`--cloud` for storage in your Codewire account. At an interactive terminal,
omitting the store opens a menu. It names the actual local protection:
macOS Keychain, the Linux system keyring, or permission-restricted file storage
when configured. An unavailable local store is labeled with its reason; your
Codewire account remains selectable. Credential storage is separate from where
your environment runs.

For a guided addition, start with:

```sh
cw credentials add
cw credentials connect
cw credentials generate
cw credentials set
cw secrets set
cw secrets projects create
```

`cw` asks for missing choices and keeps supplied flags. Use arrows or type to
filter a menu, then Enter to select. Invalid names can be corrected in place.
Escape, Ctrl-C, or Ctrl-D cancels; secret values stay hidden, including when
correcting or cancelling them. Prompts and completed answers appear on stderr;
credential and secret values never appear in summaries or arguments.

Scripts and JSON commands never open menus. Supply the store and all required
metadata explicitly before piping a key or token. The full forms below work
for automation as well as interactive use.

## cw secrets

```sh
cw secrets --local|--cloud (--user | --organization | --project NAME) list        # alias: ls
cw secrets --local|--cloud (--user | --organization | --project NAME) set KEY
cw secrets --local|--cloud (--user | --organization | --project NAME) delete KEY
cw secrets --local|--cloud (--user | --organization | --project NAME) rename OLD NEW
cw secrets --cloud projects create NAME
cw secrets --cloud projects list
cw secrets --cloud projects delete NAME [--yes]
cw secrets --local|--cloud preview [--file codewire.yaml] [--output json]
```

| Scope flag | Meaning |
| --- | --- |
| `--user` | Your personal keys |
| `--organization` | The current organization's keys (platform only) |
| `--project NAME` | A named secret project, `local:NAME`, `platform:NAME` or `id:UUID` |

Key operations need one explicit scope; nothing is inferred from `cw use` or
`codewire.yaml`. Guided `set` offers the supported scopes, existing secret
projects, and creation of a project with its first key. It asks for the key
name and confirms replacement of an existing key before reading the new value.
Project creation and key storage are separate writes: if saving the first key
fails after project creation, the error identifies the retained project.

For scripts, pass exactly one scope flag. `set` reads the value from a hidden prompt or
stdin (one trailing newline removed); keys match `[A-Za-z_][A-Za-z0-9_]*` and
values are UTF-8 up to 64 KiB. A project name starts with a letter or digit
and has only letters, digits, `-`, `_` and `.`, up to 64 characters, in
both stores. `delete` of a key that isn't there says
nothing was deleted and exits 1, in both stores. `projects delete` removes
every key in the project and needs `--yes` when not interactive. `preview` shows which key
would come from which source for `codewire.yaml`, without values.

Example:

```sh
cw secrets --cloud projects create docs-demo
printf 'postgres://app@db.internal/app\n' | cw secrets --cloud --project docs-demo set DATABASE_URL
cw secrets --cloud --project docs-demo rename DATABASE_URL DB_URL
cw secrets --cloud projects delete docs-demo --yes
```

```text
Secret project "docs-demo" created. (id: 8b9c5a2d-ea91-402e-9cff-69b4961960aa)
Secret DATABASE_URL set in project "docs-demo".
Secret DATABASE_URL renamed to DB_URL in project "docs-demo".
Deleting platform secret project "docs-demo" (8b9c5a2d-ea91-402e-9cff-69b4961960aa) in organization ORG_ID and all its keys.
Secret project "docs-demo" deleted.
```

## cw credentials

```sh
cw credentials --local|--cloud [--profile NAME] SUBCOMMAND
```

### Add and connect

```sh
cw credentials --cloud add|connect codex|github|claude-token|antigravity --name NAME [-y]
cw credentials --cloud add|connect anthropic|openai|gemini --name NAME [--expires-at DATE]
cw credentials --cloud add|connect ssh --name NAME [--key-file PATH] [--expires-at DATE]
cw credentials --cloud generate ssh --name NAME [--expires-at DATE]
```

`add` and `connect` take every type below and run that type's own flow,
whichever you typed: `add codex` signs in, and `connect anthropic` asks for the
key. Without a type, at a terminal, both show one picker of the offered types
(native `claude` stays accepted when named explicitly, and hidden from pickers). `ssh`
without `--key-file` asks whether to generate a key or import a file; without a
terminal it needs `--key-file`. A flag the type doesn't take, such as
`--key-file` with `codex` or `-y` with an API key, is refused.

<!-- credential-types: generated from codewire_access::CREDENTIAL_TYPES; UPDATE_CREDENTIAL_TYPES_DOCS=1 cargo test -p codewire-access credential_types -->

| Provider | How |
| --- | --- |
| `codex` | ChatGPT device-code sign-in; enable device code authorization in ChatGPT's Security settings first |
| `github` | Device-code sign-in to the Codewire GitHub App; prints the installation link |
| `claude` | Claude (sign-in): your Claude subscription; browser sign-in, paste the code shown |
| `claude-token` | Claude (token): your Claude subscription; the token from `claude setup-token`, from a hidden prompt or stdin; one-year expiry recorded |
| `anthropic` | API key from stdin |
| `bedrock` | AWS Bedrock: commercial region and IAM access key pair from stdin |
| `bedrock-oidc` | AWS Bedrock OIDC: commercial region and IAM role ARN (no static keys) |
| `openai`, `gemini`, `amp`, `kimi`, `zai` | API key from stdin |
| `antigravity` | Antigravity: Google browser sign-in; paste the callback URL or code shown |
| `ssh` | an Ed25519 key `cw` generates (public key printed), or an imported OpenSSH key file |
| `registry` | Docker Hub, GHCR, or private registry host, username, and password or token from stdin |
| `bound` | Host-bound token: exact hosts, header/scheme or Basic username, and token from stdin |
| `gmail` | Gmail: Google sign-in; defaults to read and draft at the front door |
| `slack` | Slack: Slack sign-in |
| `notion` | Notion: Notion sign-in |
| `linq`, `blooio` | API key from stdin |
| `sendblue` | API key or 1-click pairing |

<!-- /credential-types -->

Guided `add`, `connect`, and `generate` ask for missing provider, name, and
SSH-file choices. Menus offer providers supported by the chosen store. After a
successful guided add or sign-in, `cw` offers optional profile assignment; choosing
or cancelling that later step keeps the saved credential. Assignment binds the
exact saved credential, even if its name changes while the menu is open.

Repeating `connect` with an existing name reconnects after confirmation (`-y`).
Declining the reconnect stops the walkthrough without changing a profile.

### Inspect and change

```sh
cw credentials --cloud list [--output json]            # alias: ls
cw credentials --cloud get NAME|id:UUID
cw credentials --cloud rename NAME NEW_NAME
cw credentials --cloud rotate NAME [--expires-at DATE]   # replace an API key or token; sets it Active
cw credentials --cloud revoke NAME [-y]               # asks first at a terminal
cw credentials --cloud delete NAME [-y]               # revokes an active credential first
```

`revoke` and `delete` name the credential and ask once; anything but `y`
keeps it. `-y` (`--yes`) goes ahead without asking. Without a terminal, or with
`--output json`, there is no one to ask, so they refuse unless `--yes` is
given: a script that revokes or deletes a credential passes `--yes`. A
credential a profile selects isn't deleted; `cw` prints the `unset` that frees
it. Nor is one a local VM still uses because it was made with an earlier
version of a profile: `cw` names the VM and the `cw update` that moves it to the
profile as it is now. A refused delete revokes nothing. Afterwards `cw` says what the provider still holds, and gives the link to
revoke it there where Codewire can't.

`--expires-at` takes a date, `YYYY-MM-DD` (the start of that day in UTC), or
Unix seconds.

### Profiles

```sh
cw credentials --cloud --profile NAME set codex|openai|anthropic|gemini|antigravity|ssh CREDENTIAL   # creates the profile on first set
cw credentials --cloud --profile NAME unset SLOT
cw credentials --cloud --profile NAME get [--revision N]
cw credentials --cloud --profile NAME list
cw credentials --cloud --profile NAME generate ssh --name NAME    # generate and set in one step
cw credentials --cloud --profile NAME delete [-y]         # asks first at a terminal
cw credentials --cloud --profile NAME revisions                   # every revision, oldest first
cw credentials --local --profile NAME revisions                   # the same for local storage
cw credentials --cloud profiles list                               # alias: ls; the default first
cw credentials --cloud profiles default NAME                       # make NAME your default
cw credentials --local profiles list                               # the same for local storage
cw credentials --local profiles default NAME                       # make NAME your local default
```

Guided `credentials set` offers an existing profile or a new name, then a
compatible active credential for the selected provider. If none exists, it
offers the supported sign-in, API-key, or SSH setup route and returns to the
profile selection. Cancelling before saving leaves the profile unchanged.

A profile names one credential per slot. The `codex` slot takes a Codex sign-in
or an OpenAI API key, `openai` an OpenAI API key, `anthropic` (alias `claude`)
an Anthropic API key, a Claude (token), or a Claude (sign-in), `gemini` a
Gemini API key, `amp` an Amp API key, `kimi` a Kimi API key, `zai` a Z.ai / GLM API key, `antigravity` an Antigravity sign-in, and `ssh` an SSH key.
There is no `github` slot: every profile includes your one GitHub connection.
Each change makes a new revision; environments keep the revision they selected.

Profiles are referenced from environments as `local:NAME` or `platform:NAME`
(`cw create --profile`, `cw update ENV --profile`).

Your first profile becomes your default, in the cloud and in local storage
alike. A `cw create` that names no profile, in a flag or in `codewire.yaml`,
uses the default of its placement; `--no-profile` creates without one. The
default cannot be deleted: make another profile the default first.

Local storage made before defaults existed has none, so a local `cw create`
there still creates without a profile, and says so, until you run
`cw credentials --local profiles default NAME`. A profile you add there later
does not become the default on its own.

## cw proxy

Run any command, interactive shell, or container on this computer behind Codewire's credential proxy without booting a VM. `cw proxy` uses the same profile, secret, and `codewire.yaml` selection rules as `cw create`:

```sh
cw proxy run [--local|--cloud] [--profile NAME|--no-profile] [--secrets PROJECT[/ENV]] [--env-file FILE] [-e KEY[=VALUE]] [--] COMMAND [ARG...]
cw proxy shell [--local|--cloud] [--profile NAME|--no-profile] [--secrets PROJECT[/ENV]] [--env-file FILE] [-e KEY[=VALUE]]
cw proxy serve [--local|--cloud] [--bind local|container] [--profile NAME|--no-profile] [--secrets PROJECT[/ENV]] [--env-file FILE] [-e KEY[=VALUE]] [--output text|json]
```

Every attached item arrives in one of two tiers:

- **Proxied (real keys stay outside the process):** `--profile` attaches credentials from `cw credentials` (tools receive per-session `cwp1_…` placeholders, isolated agent login directories, or a sign-only `SSH_AUTH_SOCK`, never touching `~/.claude`, `~/.codex`, or `~/.gitconfig`), and host-bound secrets (`cw secrets … set KEY --host HOST`) arrive under `KEY` as `cwp1_…` placeholders swapped only on HTTPS requests to `HOST`.
- **Plain (readable environment variables):** plain secrets (`--secrets`, `--user-secrets local|cloud`, `--org-secrets`), repeatable `--env-file FILE`, `-e / --env KEY[=VALUE]`, and `codewire.yaml` `environment:` enter under their original variable names. Precedence (highest to lowest): `-e/--env` → `--env-file` (later files win) → `codewire.yaml` → `--user-secrets` → `--secrets` → `--org-secrets`.

Pass `--dry-run` on `run`, `shell`, or `serve` to preview the resolved profile, proxied hosts/keys, and plain variable names without starting the proxy or exposing any values. Pass `--trace` to stream compact host/status events to stderr. `cw proxy run` keeps stdout clean so it drops directly into pipes and stdio MCP server configs.

# Secrets and credentials

How Codewire stores application secrets and provider credentials, how an
environment selects them, and how they reach a hosted Sandbox or a local VM.
This document describes shipped behaviour; where it and the code differ, the
code is right and this document is the bug.

## Product model

- **Application secrets** are named application values, such as `DATABASE_URL`.
  Selecting a source injects plain secrets into managed processes under their
  original names; those processes and environment root can read the values.
  When a user explicitly binds a secret to hosts (#4003), it is projected as a
  per-environment placeholder under its own name and swapped for the real value
  only at the TLS front door on those hosts.
- **Provider credentials** are named Codex/OpenAI, GitHub, Anthropic (API key,
  Claude subscription token or Claude sign-in), Google (Gemini API key or
  Antigravity sign-in) and SSH identities. Private material remains
  outside the sandbox behind a credential proxy, signer or repository executor,
  except where a [direct delivery exception](#direct-delivery-exceptions) is
  listed.
- **Credential profiles** select named provider identities only. They contain
  no application-secret mappings, exposure rules or stored-service entries.
- Storing a value or identity does not attach it to an environment. No selected
  sources means no application secrets; no profile means no provider access.
- A local environment may select local or platform sources/profiles. A platform
  environment rejects local selections. Origin is independent of execution
  placement. Never copy provider material between stores or silently fall back.

Plain application secrets are not proxied: there is no `cw secrets run`, no
exposure flag and no per-key mapping. A secret is proxied only when its user
explicitly binds it to hosts (#4003; enabled by default in the CLI and local
store, and per hosted deployment via `CODEWIRE_HOST_BOUND_SECRETS_ENABLED`,
on in Dev and off by default); see
[Host-bound application secrets](#host-bound-application-secrets-4003). macOS stores local values and its local
VMs consume local sources and profiles; see
[macOS local storage](#macos-local-storage). Docker and Compose inside
environments are supported.

## Invariants

These rules bind every change to secrets, credentials and their delivery. They
were the "Repository invariants" of `AGENTS.md` until 2026-10-29; this section
is now their one home, and `AGENTS.md` points here.

- A managed agent in a local VM qualifies and routes credentials exactly as in
  a hosted Sandbox, from a platform profile or a local one, with the same
  in-VM setup for every slot. When a VM lacks a placement's setup, port and
  share the hosted code; never narrow what the VM accepts below the platform
  (owner, 2026-10-15, cited on #2880).
- Application secrets and provider credentials are separate product concepts.
  Storing either does not attach it to an environment. Selecting an application
  secret source authorizes ordinary child-visible environment projection under
  the original names for plain secrets, and placeholder projection with
  front-door swapping on bound hosts for host-bound secrets (#4003); selecting a
  credential profile authorizes its typed proxy, signer, or executor, never raw
  provider material except the listed direct delivery exceptions. Never infer
  the category from a key name or value. Profiles contain provider identities
  only, not secret mappings or exposure policies. Reuse the owning environment
  operation identity; do not create a separate secret generation.
- Provider credential delivery keeps private material outside the sandbox. A
  sandbox may receive endpoints, public trust material, placeholders, and a
  bounded runtime capability, but not a provider credential or general
  secret-read API, except a listed direct delivery exception. Plain application
  secrets are intentionally visible to their receiving workload and root; do
  not promise secrecy from those processes. Keep resolved launch values out of
  durable configuration, control events and session metadata. Credential
  non-disclosure is not enforced egress mediation; claim the latter only where
  the placement proves direct provider bypass is denied.
- Direct delivery of provider material into a sandbox is retired (#4002): no
  real Claude, Codex, Antigravity, GitHub, API-key or SSH token enters a hosted
  Sandbox or a local VM. Every intercepted environment (local VMs by default,
  and intercepted hosted Sandboxes) receives placeholder login files only,
  swapped at the TLS front door outside the environment. Any epoch without a
  paired front door (a hosted Sandbox whose Pod is stored as not intercepted, a
  local VM broker started without a front door, or a local VM delegation that
  declared no front door) receives no agent login at all: the broker refuses
  every login
  before any lease, and the daemon removes any pre-cutover Codewire-owned login
  file within 2 minutes while leaving user-owned logins untouched. Refresh
  tokens, API keys, Claude setup tokens, Gemini API keys, Antigravity sign-ins,
  GitHub and SSH material and organization-owned credentials are never
  delivered. See [Direct delivery exceptions](#direct-delivery-exceptions) for
  the retired exception record and permanent cleanup rules.
- **TLS front-door interception** (owner, 2026-11-10 and 2026-11-15; Program
  #3997). Agents reach the real provider hosts through a TLS front door outside
  the environment, holding only placeholders. The base-URL routes for
  intercepted agents (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, Codex's managed
  provider) and the direct delivery exceptions above are retired whenever
  interception is on; retiring the base-URL routes is required, not optional,
  because an agent's plan display, `/usage` and account features depend on the
  agent talking to its real host with its own login.
  - **Local VMs (#3999, #4002):** unconditionally on for every local VM boot
    that can intercept
    (`crates/codewire-local-vmm/src/supervisor/egress_intercept.rs`); the
    temporary `egress-intercept` rollback file is retired.
  - **Hosted Sandboxes (#4000–#4002):** always on for every broker-mode
    Sandbox; the temporary `CODEWIRE_HOSTED_INTERCEPTION_ENABLED` and
    `CREDENTIAL_HOSTED_PLACEHOLDERS_ENABLED` rollout switches are retired.
    Pre-cutover Pods whose stored binding recorded `interception = false` stay
    not intercepted until they are replaced, and receive no agent logins.
  - **The agent's own token refresh** (#3999 plan change 7). When the
    environment's Anthropic slot holds a Claude sign-in, the front door also
    terminates Claude's token host, `platform.claude.com`. On it, only
    `POST /v1/oauth/token` carrying Codewire's managed refresh token is
    answered by Codewire. Every other request there that carries no Codewire
    value follows the network policy and is forwarded untouched. A refresh
    carrying Codewire's managed refresh token
    (`codewire-managed-no-refresh-token-` and 32 hex characters) never
    reaches the provider. The broker answers it with the environment's
    placeholder access token (the same one every time), a new managed
    refresh token, a far-future expiry and exactly the stored sign-in's
    granted scopes. Before answering, it refreshes the stored sign-in itself,
    outside the environment, through its usual refresh journal, if that
    sign-in is near expiry. A refresh token that isn't Codewire's (the
    user's own `claude /login`) carries no Codewire value, so it follows
    the network policy, as every such request on an intercepted host does
    (#3999; `agent-own-key`): it's forwarded untouched where the policy
    allows the host, and refused otherwise (#5555). A request carrying
    a placeholder or managed value anywhere else is refused, never
    forwarded. A sign-in that can't be used is answered `invalid_grant`,
    and a passing failure `temporarily_unavailable`, so a short outage
    doesn't make the agent drop its login.
  - **Codex's own token refresh** (#6197). When the environment's Codex
    slot is selected, the front door also terminates Codex's token host,
    `auth.openai.com`. On it, only `POST /oauth/token` with
    `grant_type=refresh_token`, in a JSON or form body, whose refresh token
    is Codewire's managed marker (`codewire-managed-no-refresh-token`, alone
    or followed by `-` and a 32-character nonce) is answered by Codewire, and
    it never reaches OpenAI. The answer holds exactly what the pinned Codex
    reads: the environment's placeholder access token, the login file's
    unsigned placeholder ID token (the same allow-listed claims), and the
    bare marker again as the refresh token, by which the daemon still knows
    the file as Codewire's. Before answering, the broker refreshes the stored
    sign-in itself, outside the environment, through its usual refresh
    journal, if that sign-in is near expiry; the answer never carries a real
    token. Every other request there carries no Codewire value. One to the
    token endpoint, with another grant or a refresh token that isn't
    Codewire's (a user's own ChatGPT login), follows the network policy as on
    Claude's token host: it's forwarded untouched where the policy allows the
    host, and refused otherwise (#5555). A request to any other path of the
    host, the sign-in pages among them, is refused and never sent: for a
    Codex sign-in the broker's transport sends only to the token endpoint,
    which keeps a guest's requests off OpenAI's revocation and device-login
    paths. A request carrying
    a placeholder or a marker anywhere else is refused, never forwarded. A
    sign-in that can't be used, revoked or needing Reconnect, is answered
    `invalid_grant`, and a passing failure `temporarily_unavailable`. The
    pinned Codex refreshes when its `last_refresh` is more than eight days
    old, or after its provider answers 401;
    `scripts/ci/verify/codex-login-compat.py` runs it against a stand-in and
    fails if it refreshes anywhere else or with another grant.
- **Host-bound application secrets** (owner, 2026-11-19, 2026-11-21 and
  2026-11-24; #4003, D4). An application secret its user binds to hosts reaches
  the environment as a per-environment placeholder under its own name, and its
  value leaves the credential service only on a request to one of those hosts,
  through the front door, in the header its binding names. It never enters the
  environment, and the environment's processes and root can't read it. A secret
  with no hosts stays plain: selecting its source authorizes ordinary
  child-visible projection, as above. The user declares the binding; it is
  never inferred from a key's name or value, and never adopted from what a
  request sends. Adding a host, changing how the value is presented, and making
  a bound secret plain each need the value entered again. Enabled by default in
  the CLI and local store (`codewire_access::HOST_BOUND_SECRETS = true`, #6794)
  and gated per hosted deployment by `CODEWIRE_HOST_BOUND_SECRETS_ENABLED`
  (off by default in orchestration, on in Dev, off in Production). The rules
  are in [Host-bound application secrets](#host-bound-application-secrets-4003).
- A hosted platform broker bridge epoch may reuse one authority decision (its
  runtime session and derived grants, never material) for at most 60 seconds,
  and releases nothing under an older one. Only epoch admission creates it, and
  a lease evaluates it again inline, one evaluation at a time. Every lease of a
  granted slot rereads its credential's record by id and owner, and evaluates
  again at once when that record is missing, inactive or of another revocation
  generation than its grant. A refused slot is answered from the decision unless
  its withheld credential is usable again or the GitHub connection it follows
  changed. So a credential change applies to the next request, and a membership,
  organization, environment, binding, personal-credential confirmation or Pod
  lineage change within 60 seconds. Decrypted provider material may be reused
  only within one bridge epoch (hosted or owner-local delegation), for at most
  two minutes, for exactly the record that lease admitted. Codex and Claude
  login delivery, owner-local delegation leases, SSH signing, OAuth refresh
  admission and keep-alive, and environment projection keep full per-call
  authority checks. SSH signing, OAuth keep-alive refresh and direct delivery
  never reuse material; an on-demand OAuth refresh uses the request's own
  lease, whose exact generation refresh admission rechecks. Do not add a
  process-wide or persistent material or decision cache
  (`scripts/checks/repo_policy/material_cache.py` guards it).

## CLI

Secret and credential management choose exactly one store, `--local` or
`--cloud`. If omitted, prompt on an interactive terminal before accepting
sensitive input. Noninteractive and JSON invocations require a flag. Both flags
are an error. Never save this choice as a default.

Long options accept both `--flag=value` and `--flag value`. Environment
selection uses `--secrets` and `--profile`; secret management uses `--project`
to identify the collection being edited. Help, examples and dashboard labels
keep this distinction. The retired `--secrets-project` spelling is refused;
it is not an alias.

### Application secrets

```sh
cw secrets --cloud projects create development
cw secrets --cloud --project=development set DATABASE_URL
cw secrets --cloud --project=development list
cw secrets --cloud --project=development delete DATABASE_URL
cw secrets --local --user set APP_TOKEN
cw secrets --cloud --organization set SENTRY_DSN
```

A project is one named collection, not a repository. A project's keys work alone
by default; users may optionally add named environments under a project
([Project environments](#project-environments-6314)), each holding its own keys
that override the project's keys of the same name when selected.
Project key operations require `--project` (and optional `--env` to target one
environment of that project). Personal and organization key
operations explicitly select `--user` or `--organization`; local organization
storage is unsupported. No saved project default, YAML-derived write target or
retargeting through `cw use` is permitted. Validate placement/scope/authority
before reading a value. Values use a protected prompt or stdin, never argv.

Binding a secret to hosts (#4003) adds flags to `set`:
`--host` (repeatable), `--header`, `--scheme`, `--prefix`, `--basic`,
`--basic-user`, `--username`, `--preset`, `--remove-host` and `--plain`. The
rules and exact output are in
[Host-bound application secrets](#host-bound-application-secrets-4003);
`list` shows each bound secret's hosts beside its key, and `plain` for
the rest.

Keep key set/list/delete/rename separate from `projects create/list/delete`.
Missing, empty or whitespace-only keys cannot mean project deletion. Collection
deletion displays the resolved target and impact, defaults to no, rejects EOF
as consent and requires affirmative confirmation or explicit `--yes`.

A tailnet auth key for the user's own tailnet (SPEC.md, "A user's own
tailnet") is an application secret like any other, not provider material.
Every process in the sandbox can read it, so it must be one-use, ephemeral,
tagged and short-lived. Store it shortly before the sandbox starts, and
delete it after the join. Deleting it doesn't remove it from a running
sandbox's environment; being one-use is what makes the copy left there
worthless. Codewire has no credential kind for it and doesn't broker it.
After the join, the node is open to every process through the loopback proxy,
so the sandbox tag's ACL is the trust boundary.

#### Project environments (#6314)

A secrets project works on its own with no environments by default; existing
projects keep no environments and unchanged behaviour. Users may opt in by
creating any number of named **environments** under a project, in both
`--cloud` and `--local` stores. The journey is
[`docs/journeys/secret-project-environments.md`](../journeys/secret-project-environments.md).

- **Name grammar and uniqueness.** An environment name follows the project-name
  grammar: an ASCII letter or digit first, then ASCII letters, digits, `-`, `_`
  and `.`, at most 64 characters. Names are unique within a project
  case-insensitively in both stores.
- **Commands (`--cloud` and `--local` parity).**
  ```sh
  cw secrets --cloud projects env create --project=myapp prod
  cw secrets --cloud projects env list   --project=myapp
  cw secrets --cloud projects env rename --project=myapp stg staging
  cw secrets --cloud projects env delete --project=myapp prod [--yes]
  cw secrets --cloud --project=myapp --env=prod set DATABASE_URL
  cw secrets --cloud --project=myapp --env=prod list
  cw secrets --cloud --project=myapp --env=prod delete DATABASE_URL
  cw secrets --cloud --project=myapp --env=prod rename OLD NEW
  ```
  Without `--env`, `set`, `delete` and `rename` act on the project's own keys.
  `--project=NAME list` is unchanged when a project has no environments; when a
  project has environments, it shows one column per environment (`✓` project
  key, `own` environment key, `·` inherits project key, `-` absent) beside
  `DELIVERY`. `--project=NAME --env=ENV list` lists the effective keys a
  Sandbox selecting `NAME/ENV` receives, with a `SOURCE` column naming the
  project or the environment.
- **Authorization.** Creating, renaming and deleting project environments, and
  mutating their keys, require the same authority as project secrets: an
  organization owner or admin on the platform, or the store owner locally. Any
  organization member may list environments and key metadata.
- **Inheritance and precedence.** Resolution order from lowest to highest is:
  organization, project, project environment, personal, then explicit declared
  environment variables. A key stored in a project environment overrides the
  project's key of the same name for a Sandbox that selects that environment.
  The combined union across all selected sources and explicit variables stays
  bounded at `MAX_WORKLOAD_SECRETS` (256).
- **Storage, slots and host-bound secrets.** Platform environment keys live in
  `tenant_secrets` at `/projects/<org_id>/<project_id>/environments/<env_id>`
  under the organization's DEK and scope lock; local environment keys live in
  `workload_secrets` with `scope_kind = 'project_environment'` and recorded
  path `local:project-environment:<env_id>`. A host-bound key in a project
  environment uses its own `SecretSlot` kind `project-environment`
  (`secret/project-environment/<env-uuid>/<key>`), independent of the project's
  key of the same name. Renaming an environment changes only its display name,
  preserving its UUID, bindings, slots, placeholders and running Sandbox
  bindings; `codewire.yaml` files that name the old environment must be
  updated.
- **Selection.** `--secrets myapp` (or `secrets.project: myapp` alone) selects
  only the project's own keys. `--secrets myapp/prod` (or `secrets.project:
  myapp` with `secrets.environment: prod` in `codewire.yaml`) selects both the
  project and `prod`'s overrides. `secrets.environment` without
  `secrets.project` is refused. Resolved selections store exact IDs
  (`platform:id:<uuid>` or `local:id:<uuid>`). `PlatformProjectionSelection`
  keeps its exact v1 SHA-256 digest when no project environment is selected, and
  binds `project_environment_id` under a distinct v2 digest domain when one is
  selected. Local VMs on platform sources carry `project_environment_id` in
  `CredentialDelegationOpen`. `cw info` shows
  `Secrets  myapp · prod · N keys (M from prod)` when an environment is
  selected, and `--output json` includes `secrets.environment: {"id", "name"}`
  or `null`.
- **Deletion.** Deleting a project environment removes its own keys. Deleting
  an environment currently selected by one or more running Sandboxes is refused
  without `--yes` (API `force: true`). Running Sandboxes keep the values they
  already hold until they restart; starting or restarting a Sandbox whose
  selected project environment was deleted is refused with
  `secrets_environment_missing`. Deleting a project removes its environments
  and all of their keys.
- **Refusals.** Bad name (`An environment name starts with a letter or digit
  and has only letters, digits, -, _ and ., up to 64`), taken name (`NAME
  already has an environment named ENV`), unknown environment (`NAME has no
  environment named X`, suggesting the closest name when one is near), `--env`
  without `--project` (`--env names an environment of a project; add
  --project=NAME`), and insufficient role.
- **Dashboard.** A project with no environments shows **+ New environment**
  beside **Add Secret** and heads its key list **Project keys**. Once a project
  has environments, tabs appear under its name (`Project keys`, one per
  environment, `+ New environment`, collapsing to a `Showing` select at
  390 px): `Project keys` shows per-environment chips (`own` or `uses project`);
  an environment's tab shows its own keys (`overrides project`), then inherited
  project keys with **Override in `<env>`**, plus Rename and Delete with the
  own-key and running-Sandbox warning.

### Provider credentials and profiles

Before connecting Codex, turn on **Enable device code authorization for Codex**
in [ChatGPT Security settings](https://chatgpt.com/#settings/Security).
For a managed workspace, an administrator may need to allow device code login.
This applies to local and platform enrollment; see the
[official authentication guide](https://learn.chatgpt.com/docs/auth#preferred-device-code-authentication-beta).

```sh
cw credentials --cloud connect codex --name work-codex
cw credentials --cloud connect github --name work-github
cw credentials --cloud generate ssh --name work-ssh
cw credentials --cloud add ssh --name imported-ssh --key-file ./id_ed25519
cw credentials --cloud add openai --name work-openai
cw credentials --cloud add anthropic --name work-anthropic
cw credentials --cloud connect claude-token --name work-claude
cw credentials --cloud connect claude --name claude-login
cw credentials --cloud rename work-openai personal-openai
cw credentials --cloud rotate personal-openai

cw credentials --cloud --profile=work set codex work-codex
cw credentials --cloud --profile=work set ssh work-ssh
```

There is no `github` slot: the account's GitHub connection is part of every
profile, and `set github` is refused
([Putting a credential in profiles](#putting-a-credential-in-profiles-not-yet-built-4929-4944-5480)
says what it tells someone who has only GitHub). `claude` is accepted as a CLI input alias
for the canonical `anthropic` profile slot (`set claude`, `unset claude`); the
stored and wire slot name stays `anthropic`, preserving the single-slot guard
across Claude sign-in, Claude token, and Anthropic API key (#6820).

`add` and `connect` take every credential type, by the same words and flags,
and run each type's own flow whichever verb was typed (#6286):

- a sign-in (Codex, GitHub, Claude (sign-in), Antigravity) runs that sign-in;
- a key or token (Claude (token), Anthropic API key, OpenAI API key, Gemini API
  key) runs the hidden paste;
- an SSH key with `--key-file` imports it. Without one, at a terminal, it
  asks whether to generate a key, which is `generate ssh`'s flow, or import a
  file; without a terminal it is refused, naming both.

So `add codex` signs in, and `connect anthropic` asks for the key. A flag the
type's flow doesn't take is refused, naming the flag and the type: `--key-file`
with anything but an SSH key, `--expires-at` with a sign-in or Claude (token),
and `-y` or `--output` with a key. `add claude-subscription`, the one-release
alias of `connect claude-token`, is `add`'s alone.

At a terminal, `add` and `connect` with no type, and `set` with no slot, ask
with a guided picker. Each picker offers exactly what its command takes, in
that placement, and nothing it refuses; both placements take the same set, so
their pickers are the same rows in the same order. A test holds each picker's
rows to its command's accepted set in each placement, so a type or slot can't
be added to a command without its row (#5446):

- `add` and `connect` ask "Which credential?", with one row per offered type
  from the registry below, in its order (#6286, #6555, #6929): Codex, GitHub,
  Claude (token), Anthropic API key, OpenAI API key, Gemini API key,
  Antigravity and SSH key. Native `Claude (sign-in)` stays in the registry and
  remains accepted when named explicitly, but is hidden from pickers and help
  (#6929).
- `set` asks "Which provider should this profile use?": codex, openai,
  anthropic, gemini, antigravity and ssh, every slot but GitHub's.

#### Credential types (#6286)

`codewire_access::CREDENTIAL_TYPES` is the one list of the credential types
Codewire takes. Each row is one type, in picker order, and holds:

- its word, the CLI argument and the dashboard's form value;
- its label, the glossary's kind name;
- its provider, its form (authentication kind) and the profile slots that
  take it;
- its flow: sign-in, paste, or SSH generate-or-import;
- its HTTP destination family;
- what an agent holds in its place: a placeholder variable, Git's helper,
  a placeholder in a delivered login, or the SSH agent socket.

The lists people see in `cw` read it: its picker, the words `add` and
`connect` take, and `kind_label`. The docs' "Add and connect" table is
generated from it. The dashboard's Credentials rows show its labels too,
except a Claude sign-in, which the dashboard lists as Claude.

The boundary lists stay where they are, each pinned by its own golden test
and checked against the registry: the provider catalog's forms, the guest
seed's placeholder slots and their wire codes, the hosted projection's
slots, and the hosts. The broker selects hosts by a credential's form, and
the front door by the environment's clients. An OpenAI API key in the codex
slot is one case where they differ. Making one derive from the other would
change which hosts are served, so each keeps its own selection and its golden
tests, and a row's hosts are checked against the broker's selection for its
form.

One test fails when:

- a catalog provider and form pair has no row, or a row names a pair the
  catalog lacks;
- two rows share a word or a label;
- a profile-selectable destination family has no row;
- a row's placeholder variable is not one its family reserves.

| Word | Label | Provider | Form | Slots | Flow | Agent holds |
| --- | --- | --- | --- | --- | --- | --- |
| `codex` | Codex | openai | OAuth | codex | sign-in | a placeholder in the delivered login |
| `github` | GitHub | github | OAuth | github | sign-in | Git's helper and `GH_TOKEN`, while GitHub's hosts are bound |
| `claude` | Claude (sign-in) | anthropic | Claude sign-in | anthropic | sign-in | a placeholder in the delivered login |
| `claude-token` | Claude (token) | anthropic | OAuth | anthropic | paste | the `CLAUDE_CODE_OAUTH_TOKEN` placeholder |
| `anthropic` | Anthropic API key | anthropic | API key | anthropic | paste | the `ANTHROPIC_AUTH_TOKEN` placeholder |
| `bedrock` | AWS Bedrock | anthropic | AWS access key | anthropic | region + key pair | `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`, and `ANTHROPIC_CUSTOM_HEADERS` (`x-codewire-bedrock-auth: <placeholder>`) |
| `bedrock-oidc` | AWS Bedrock (OIDC) | anthropic | AWS web identity | anthropic | region + IAM role ARN (cloud only) | `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`, and `ANTHROPIC_CUSTOM_HEADERS` (`x-codewire-bedrock-auth: <placeholder>`) |
| `openai` | OpenAI API key | openai | API key | codex, openai | paste | the `OPENAI_API_KEY` placeholder |
| `gemini` | Gemini API key | google | API key | gemini | paste | the `GEMINI_API_KEY` placeholder |
| `amp` | Amp API key | amp | API key | amp | paste | the `AMP_API_KEY` placeholder |
| `kimi` | Kimi API key | kimi | API key | kimi | paste | the `MOONSHOT_API_KEY` and `KIMI_API_KEY` placeholders |
| `zai` | Z.ai / GLM API key | zai | API key | zai | paste | the `ZAI_API_KEY` and `ZHIPU_API_KEY` placeholders |
| `antigravity` | Antigravity | google | OAuth | antigravity | sign-in | a placeholder in the delivered login |
| `ssh` | SSH key | ssh | SSH key | ssh | generate or import | the SSH agent socket |

#### AWS Bedrock (Phase 1 & Phase 2)

An AWS Bedrock credential (`word: bedrock`, `authentication_kind: aws_access_key`
for static IAM keys; or `word: bedrock-oidc`, `authentication_kind: aws_web_identity`
for keyless SPIFFE/OIDC federation; both `provider: anthropic`) fills the
`anthropic` profile slot (mutually exclusive with an Anthropic API key, Claude
subscription token, or Claude sign-in) so Claude Code and stock Bedrock clients
inside hosted Sandboxes and local VMs can invoke Amazon Bedrock without ever
holding real AWS access keys, STS session tokens, or OIDC JWTs inside the guest:

- **Keyless SPIFFE/OIDC federation (`bedrock-oidc`, Phase 2):** stores only a
  validated commercial AWS region, commercial IAM role ARN
  (`arn:aws:iam::<12-digits>:role/<path>`), and optional STS session duration
  (`900..=3600` seconds, default `900`) — zero static AWS secrets. On a front-door
  Bedrock request, the credential broker verifies the lease and exchanges a
  60-second proxy-only ES256 OIDC JWT (`sub: spiffe://<trust_domain>/org/<org_id>/credential/<credential_id>`,
  `aud: sts.amazonaws.com`, structurally disjoint from guest `/sandbox/*` tokens)
  with the pinned regional STS endpoint (`https://sts.<region>.amazonaws.com/`)
  using `RoleSessionName=cw-<env_id>`. Exchanged temporary STS credentials are
  held strictly in `FrontDoorSession`'s `EpochAwsStsStore` (zeroized on drop,
  single-flight refresh when `< 120s` remains, invalidated immediately on
  revocation or lease failure).

- **Enrollment:** `cw credentials --cloud|--local add bedrock --name NAME --region REGION`
  validates `REGION` against the static commercial Bedrock region allowlist
  (`us-east-1`, `us-east-2`, `us-west-2`, `eu-west-1`, `eu-west-2`,
  `eu-west-3`, `eu-central-1`, `eu-north-1`, `ap-northeast-1`,
  `ap-southeast-1`, `ap-southeast-2`, `ap-south-1`, `ca-central-1`,
  `sa-east-1`) and stores the AWS IAM key pair (`access_key_id`,
  `secret_access_key`) encrypted in the protected store while recording the
  validated region in `account_hint`.
- **Guest projection (front-door-only):** Projects
  `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION=<region>`,
  `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`, and
  `ANTHROPIC_CUSTOM_HEADERS="x-codewire-bedrock-auth: <placeholder>"`. Never
  projects `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
  `ANTHROPIC_BASE_URL`, or `ANTHROPIC_BEDROCK_BASE_URL`.
- **Front-door swap and SigV4 signing:** The TLS front door intercepts
  `bedrock-runtime.<region>.amazonaws.com`. Requests carrying this
  environment's placeholder in `x-codewire-bedrock-auth` (with no conflicting
  auth header) have all guest auth headers, `x-codewire-bedrock-auth`, and
  `x-amz-*` headers stripped, are restricted to `POST` on Bedrock runtime
  inference paths (`/model/{modelId}/(invoke|invoke-with-response-stream|converse|converse-stream|count-tokens)`)
  with no query string and exact region match, and are signed with AWS
  Signature V4 (`service="bedrock"`, real SHA-256 `SignableBody::Bytes` via
  `x-amz-content-sha256`, double-encoded `{modelId}`). Requests carrying no
  placeholder (e.g. a user's own AWS SigV4 credentials) are forwarded untouched
  according to network policy; conflicting credential headers return `400`.
- **EventStream streaming and redaction:** Binary
  `application/vnd.amazon.eventstream` responses stream through
  `StreamingRedactor` with `accept-encoding: identity` forced. Unreflected
  frames pass through untouched with framing and CRC32 intact; any reflected
  AWS key material is redacted.

The first profile `set` creates the profile if absent. Enrollment does not
silently select an identity. Profiles retain immutable revisions and current
user/organization authorization. Editing a personal profile automatically
advances existing environment bindings to the new revision and hot-syncs running
environments (#6736); organization profile edits follow the same live hot-sync
path when authorized by an organization owner or admin with explicit
confirmation and organization audit logging (#6354).
Deleting a credential always succeeds even when one or more local VMs or hosted
Sandboxes are bound to a profile revision (current or earlier) that selects it
(#7819). Deletion automatically detaches the credential from any profile whose
current revision selects it (advancing each affected profile to a new revision
without that entry atomically with the delete, leaving earlier revisions
immutable and metadata-only, #7263). Running and future Sandboxes or local VMs
immediately stop receiving the deleted credential — runtime grant evaluation
omits any credential deleted since a bound revision was created without failing
other credentials in the same profile or crashing the environment. Locally, one
store step detaches affected profiles, revokes the credential, asks its provider
and removes it; if removing the stored copy fails after the revoke, the
credential is no longer listed and the store finishes the removal when it next
starts (#6128, #7263, #7819). `cw credentials --cloud delete` is the same
(#6211, #7263, #7819): one `DeleteCredential` with `revoke_first` runs the
revoke, the profile detach and the delete in one transaction under the
credential's row lock. Only then is the provider asked, with the token read
before the transaction under the refresh fence, and `provider_revocation`
reports its answer. The dashboard's Settings → Credentials page uses the same
one-step `DeleteCredential` (`revoke_first` when active) for active or revoked
credentials, naming any profiles the credential will be removed from in plain
dialog copy (#7263, #7819). A service from before `revoke_first` refuses an active
credential's delete and changes nothing; `cw` refuses it as a server too old
for one-step revoke-and-delete and leaves the credential unrevoked (#6233).
Codewire revocation stops Codewire use at once. Where
the provider offers a revocation Codewire can ask for, revoking also asks it,
and `cw` reports the answer ([Revoking at the provider](#revoking-at-the-provider));
it is never a promise of provider-side logout.

For CLI OAuth reconnect, repeat `connect codex|github|claude --name NAME`. The GitHub
CLI command uses the Codewire GitHub App's device flow for a terminal or
headless client; the dashboard uses the same App's browser authorization. Both
end in the same user and installation checks. If the name already
exists, resolve and display that exact identity and require explicit
replacement confirmation before login. Cancellation or failed login preserves
the prior credential. When a completed login is not published, Codewire drops
its tokens from memory; nothing revokes them, so the issued refresh token stays
valid at the provider until it expires. Replacement must be fenced against concurrent changes;
it must not silently create another identity or retarget a profile. API-key
providers have one authentication kind, so `add` needs no `--kind` flag.

A cloud Codex or GitHub connect waits on one response stream while the person
approves the device code, for up to its 15 minutes. A proxy in front of the
server, such as a CDN, ends a response that sends nothing for about two
minutes, so a client that sets `accepts_heartbeats` gets an empty `heartbeat`
event after every 15 seconds with nothing else to send, until the credential
or an error; the end of the stream follows the credential directly (#6384).
`cw` and the SDKs set it and skip the heartbeats. An older client gets none,
and against an older server, which sends none, an approval slower than the
proxy's limit ends as an unknown acknowledgement with nothing saved.

`rename NAME NEW_NAME` changes only the label, keeping the identity, material
and profile links. `rotate NAME` accepts a replacement API key through protected
input. Explicit rotation sets status Active, even if the old key was revoked;
omitting `--expires-at` clears the hard expiry. The CLI explains that before
asking for the key. A stale identity revision or renamed record cannot be
silently overwritten. OAuth reconnect and automatic refresh remain separate
operations; automatic refresh never reactivates a revoked identity.

#### Putting a credential in profiles (not yet built: #4929, #4944, #5480)

Written before the code. Both placements behave the same through one
implementation, `guided_credentials.rs` (#4717 C2), and only the store
differs. The wording is the approved credentials screens' (owner,
2026-11-15): screen 6, "Which profiles may use it", is the profile question,
and screen 7 shows GitHub's profiles as `every profile`. Two choices wait
for the owner, each marked with an HTML comment: `--replace`, and one name
for the Claude entry.

A profile holds one credential per entry. The entries are named for the tool
that uses them (#4944), each with one line:

| Entry | What it is for | What it takes | `set` name |
| --- | --- | --- | --- |
| Claude Code | Claude Code and other tools that call the Anthropic API | a Claude (sign-in), a Claude (token) or an Anthropic API key | `anthropic`, or `claude` |
| Codex | the `codex` command | a Codex sign-in or an OpenAI API key | `codex` |
| OpenAI API | your own code and other tools that call the OpenAI API | an OpenAI API key | `openai` |
| SSH | `ssh` and Git over SSH | an SSH key | `ssh` |

GitHub is not an entry: every profile includes the account's one GitHub
connection.

**Codex with an API key, and OpenAI API.** Both take an OpenAI API key; they
differ in which programs use it. In Codex, the key is what the `codex` command
in the environment uses, through the Codex home Codewire writes
(`CODEX_HOME`); other programs don't see it. In OpenAI API, it is what every
other program uses, through `OPENAI_API_KEY` and `OPENAI_BASE_URL`, and
`codex` doesn't read it. A Codex sign-in fits only Codex. One API key may be
in both entries of a profile. The which-entry question and the dashboard's
two fields each say this in their one line.

**`use`.** `cw credentials --local|--cloud --profile P use NAME` puts the
credential NAME (or `PROVIDER/NAME`, `name:NAME`, `id:UUID`) in profile P:

- The entry comes from the credential's kind. Only an OpenAI API key fits
  two. At a terminal, `use` asks which, one row each for Codex and OpenAI API
  with their lines. Without a terminal, or with `--output json`, it changes
  nothing and refuses: `"NAME" fits Codex and OpenAI API; choose one with set`,
  `→ cw credentials --profile P set codex NAME`.
- A profile P that doesn't exist is created with the credential, as a first
  `set` is today (`✓ Created profile "P" with NAME`); the store's first
  profile becomes its default.
- An entry that already holds NAME is left as it is, and `use` says so and
  exits 0: `"P" already uses NAME`.
- An entry that holds another credential is never replaced silently. At a
  terminal, `use` asks screen 6's question, `Replace OLD with NAME in profile
  P? [y/N]`; no, Esc or end of input changes nothing ("Cancelled; nothing
  was changed."). Without a terminal, or with `--output json`, it changes
  nothing and refuses unless `--replace` is given:
  <!-- owner's decision pending: --replace -->
  `"P" uses OLD for ENTRY; nothing was changed`,
  `→ cw credentials --profile P use NAME --replace`. `--replace` replaces
  without asking, and is the only way a command replaces an entry without a
  person's yes; `--yes` never does.
- The result is one line on stdout: `✓ NAME is now in profile "P"`, or
  after a replacement `✓ NAME replaced OLD in profile "P"`; then `→ cw create --profile P`, or `→ cw
  create` when P is the default. Never only a revision number. On this
  computer the next step names the local profile, `→ cw create --local
  --profile local:P` or `→ cw create --local`, since a bare profile name in a
  local create means the cloud's; screen 6 shows the cloud form. With `--output
  json`, stdout holds only the profile, in `--profile P get --output json`'s
  shape, with the same exit statuses as text.
- The write names the revision `use` read, so a profile changed in between is
  refused, never overwritten: `"P" changed meanwhile; nothing was changed`,
  with `use` again as the next
  step.

**`set` stays for scripts.** `--profile P set ENTRY NAME` keeps the names
`codex`, `openai`, `anthropic` and `ssh`, and takes `claude` as `anthropic`.
It replaces only as `use` does: after the question at a terminal, or with
`--replace`. Today `set` replaces silently, so this change to scripted use
ships with a release note naming `--replace`.

**The question after a connect** (#4929). After every `connect`, `add` and
`generate` at an interactive terminal (GitHub's is below), and never under
`--yes` or `--output json`, stderr shows screen 6 once the credential is
saved:

```text
Which profiles may use n@example.com?
A profile is the set of credentials a sandbox or VM may use. It holds one per provider.
  [x] personal (default)   Claude: none yet
› [x] work                 Claude: old-key, will be replaced
  [ ] client-acme          Claude: none yet
  [ ] Create a new profile…
  ↑/↓ move · Space select · Enter confirm · Esc skip
Replace old-key with n@example.com in profile work? [y/N] y
✓ n@example.com is now in personal and work
→ cw create --profile work
```

- The rows are the profiles in the store the credential was saved in,
  default first, then "Create a new profile…". Only the default starts
  selected, and none does in a local store without a default. In the cloud
  they are only the profiles this credential may go in under the existing
  owner rules, so an organization's profile appears only where those rules
  allow it. A profile the store still refuses on ownership is reported like
  any other that didn't change; the store enforces the rule either way.
- Each row says what the profile's entry holds now: `ENTRY: none yet`, `ENTRY:
  OLD, will be replaced` on a selected row, `ENTRY: OLD` on an unselected one, and `ENTRY: already uses it` on a
  profile that holds this credential, shown selected; the question only
  adds, so clearing that row removes nothing (`--profile P unset ENTRY`
  does). ENTRY is the screen's `Claude` for the Claude Code entry
  <!-- owner's decision pending: one name for the Claude entry -->, and
  `Codex`, `OpenAI API` or `SSH` for the others. An OpenAI API key first gets
  the which-entry question.
- "Create a new profile…" asks once for a name under the profile name rules
  (`New profile name >`), and that profile is
  created with the credential.
- Each selected profile whose entry holds another credential gets the replace
  question; no leaves that profile as it was and the others go ahead.
- The result names every profile that changed (`personal and work`; three or
  more as `a, b and c`). The next step names a chosen profile other than the
  default, or is `→ cw create` when only the default was chosen.
- Esc, or Enter with nothing selected, changes no profile and keeps the
  credential: `Not in a profile yet.`, `→ cw
  credentials --profile PROFILE use NAME`, with the default's name for
  PROFILE when there is one.
- Without a terminal, with `--yes` or with `--output json` the question isn't
  asked and no profile changes; text output ends with that same `→` line,
  unless the credential is already in a profile (a reconnect keeps its
  profiles).
- Each profile is written on its own, with the revision the question read.
  A profile that fails or changed in between is left as it was; the command
  says the credential was saved, names the profiles that changed and the one
  that didn't, and exits non-zero.

**Profile first in the guided flow** (#4944). `cw credentials use` or `set`
at a terminal, missing the profile or the credential, asks the profile first
(the profiles, default first, then "Create a new profile…"), then the
credentials that fit, each with its kind and its entry, then the which-entry
and replace questions where they apply. GitHub isn't listed. With nothing
that fits, it says so with screen 1's next step, `→ cw credentials connect`.
The configuration editor's "Set up a profile" is this flow. Its prompts
are `Which profile?` and `Which credential
should P use?`; today's "Which provider should this profile use?" and "Choose
a compatible credential" go.

**A profile with only GitHub** (#5480). Every profile includes the GitHub
connection and both stores accept a profile with no entries, so a profile
with only GitHub can create a Sandbox from `git@github.com:…`
([initial checkout](#dashboard-github-connection-and-repositories)). The CLI
makes one, and says how:

- `connect github` at a terminal, with no profile in that store, shows
  screen 6 with the one row "Create a new profile…"; the profile is created
  with no entries and becomes the default (`✓ octocat is now in personal`,
  `→ cw create`). With a profile already, nothing is asked:
  `Every profile includes your GitHub connection.`
- `--profile P use NAME` on the GitHub connection creates P with no entries
  (`✓ Created profile "P" with NAME`). On an existing P it changes nothing
  and exits 0: `"P" already includes GitHub, as every profile does`.
- In the guided flow, a new profile's credential list ends with
  `Only GitHub for now`, which creates it
  with no entries.
- Without a terminal and with no profile, `connect github` ends with `→ cw
  credentials --profile PROFILE use NAME`.
- `set github` stays refused, and says what to do with only GitHub:
  `GitHub is already in every profile; to make a profile with only GitHub:`,
  `→ cw credentials --profile P use NAME` with the P and NAME given, or `→
  cw credentials connect github` when there is no connection. `unset github`
  keeps today's refusal.

**The dashboard** matches it in Settings → Credentials. After adding a
credential it asks screen 8's "Which profiles may use it?": every profile,
only the default checked, "Create a new profile…", what each profile's entry
holds now, and a confirmation naming the credential a choice replaces (#4929).
Its profile dialogs name the entries Claude Code, Codex, OpenAI API and SSH
with their lines, choose the entry from a credential's kind, asking only for
an OpenAI API key, and show GitHub as included in every profile (#4944). A
profile it creates with no entries says that it includes GitHub (#5480). Only
screen 8's content is approved; every other dashboard word and the layout
need the owner's look and "land it" before they ship.
<!-- dashboard text beyond screen 8: a preview for "land it" -->

#### Credential names (#4928)

People label credentials by account, often their email address, and use the
same label for each provider they sign in with. A credential's name is unique
per owner and **provider**, case-insensitively, in both stores (design agreed
on #4928, 2026-11-17, with cw-security's conditions):

- The provider is the stored provider id: `anthropic` (Claude sign-in, Claude
  setup token and Anthropic API key), `openai` (Codex and OpenAI API key),
  `github`, `ssh` and `google` (Gemini API key and Antigravity sign-in). A
  Claude sign-in and a Codex sign-in can both be `n@example.com`; a Claude
  sign-in and a Claude token can't share a name.
- The owner is the signed-in user, or for a cloud credential an organization
  holds, that organization. Local and cloud credentials are separate stores,
  so the same name in each is never ambiguous: `--local` and `--cloud` pick
  the store.
- When a name is already taken in the same provider and the command is not a
  reconnect of that credential (`connect … --name` repeated, above), the
  refusal, before any sign-in or prompt for a key, names the credential that
  holds it by its kind (the glossary's kind words) and suggests the first free
  `NAME-2`, `NAME-3`, … in that provider: `"walk" is in use in anthropic by
  a Claude (sign-in) credential; choose another name, for example walk-2`.
  `connect`, `add`, `generate` and `rename` check it the same way in both
  placements.
- The holder is named only to a caller who may read it (cw-security's
  addition on #4928, 2026-11-19). When the store or the service refuses a name as taken and the
  command could read no credential holding it, such as an organization's
  credential the caller may not read, it says only the provider: `That name
  is in use in anthropic; choose another name` (for a sign-in, `That name is
  in use in openai, so your Codex sign-in wasn't saved`). The cloud
  credential commands are personal today, so the CLI names a holder only
  when its own lookup by name and provider found it.
- A new or renamed credential's name may not start with a provider id
  followed by `/` (`anthropic/`, `openai/`, `github/`, `ssh/`, `google/`), in
  either store: `A credential's name can't start with github/, which reads as a
  provider; choose another name`. The CLI checks it before any sign-in or
  prompt; the stores refuse it too, with reason
  `CREDENTIAL_NAME_RESERVES_PROVIDER`, which the CLI words the same way. A
  credential an older Codewire saved with such a name keeps it and keeps
  working, and a rename that keeps its name is no new name.

Every command that takes a credential name (`get`, `rename`, `rotate`,
`revoke`, `delete`, and `connect --name` when it reconnects) also accepts
`PROVIDER/NAME`:

- A prefix is read as a provider only when it is one of the five ids,
  exactly as stored (lowercase); any other name containing `/` is a whole
  name. `name:NAME` is always the literal name, never `PROVIDER/NAME`.
- `connect PROVIDER --name NAME` looks only in that provider, so another
  provider's credential of that name is neither reconnected nor a collision;
  `connect codex --name openai/walk` reconnects OpenAI's `walk`.
- A bare name that matches one credential acts on it. A bare name that matches
  more than one is refused before anything changes, with the choice, in both
  placements: `"n@example.com" names more than one credential (anthropic,
  openai); name one, for example anthropic/n@example.com`. The cloud's
  refusal is `FAILED_PRECONDITION` with ErrorInfo reason
  `CREDENTIAL_NAME_AMBIGUOUS` and the providers, comma-joined, in its
  `providers` metadata; the local store's carries the same reason and
  `codewire-store-refusal-providers`. The CLI resolves a local name from the
  store's listing and a cloud name with `GetCredentialRequest.provider`, and
  words both the same.
- A name with two readings, such as a literal `github/work` an older Codewire
  saved beside a GitHub credential named `work`, acts only when exactly one
  credential matches either reading; otherwise it is refused naming both:
  `"github/work" names more than one credential (github "work", ssh
  "github/work"); name one, for example ssh/github/work`. The CLI looks up
  both readings in both placements.
- `--profile P set SLOT NAME` needs no prefix: the slot fixes the provider
  (`codex` and `openai` take OpenAI's, `anthropic` and its `claude` alias
  Anthropic's, `gemini` and `antigravity` Google's, `ssh` the SSH keys). A name
  only another provider has is still found, so the slot refuses it in its own
  words.
- A command that suggests running itself again, such as a `delete` whose
  revoke succeeded, names the credential as `PROVIDER/NAME`.
- `list`, `get` and the dashboard show the provider beside each name.

Names are resolved only at the CLI and the API edge. Profile entries, grants,
the broker's leases, refresh journals and revocations refer to a credential by
its ID in both stores (local `profile_entries.credential_id`, cloud
`platform_access_profile_entries.credential_id` and
`credential_revocations.credential_id`), and nothing stores a name to resolve
later, so renaming a credential never moves a binding.

In the cloud, the ambiguity refusal comes after authorization. A caller who may
not read an organization's credentials gets the same answer as for a name that
doesn't exist, never the list of providers; the list names only providers of
credentials the caller may already read. `GetCredentialRequest` carries an
optional `provider` beside the name. A name that matches more than one
credential without it answers `FAILED_PRECONDITION`, whose ErrorInfo reason
lists the matching providers and no IDs, so an older `cw` that sends a bare
ambiguous name is refused rather than given a guess. Enrolment's "name in use"
check is scoped to the provider, as is the dashboard add form's.

The cloud migration is forward-only. It creates unique indexes on
`(user_id, provider, lower(display_name))` and
`(organization_id, provider, lower(display_name))` before it drops
`platform_credentials_user_display_name_key` and
`platform_credentials_organization_display_name_key`, so uniqueness never
lapses, and every existing row stays valid. Rolling back recreates the old
indexes, which fails once two providers share a name: rename one of them
first.

The migration applies only over servers that already look a name up by
provider (#5524, in v0.4.25 and later). Before #5524 the server's
`GetCredential` by name returned whichever matching row it read first. Once
two providers share a name, that would let a command that finds a
credential by name, such as a delete, act on the other provider's
credential. Since #5524 the same request with a bare shared name is
refused with `CREDENTIAL_NAME_AMBIGUOUS`. So the release that carries the
migration follows v0.4.25 or later, in Dev and Production alike, and no
replica that resolves a bare name to an arbitrary row serves while the
migration is applied. A `cw` from before #5524 sends a bare name and gets
that refusal, never a guess.

A local store moves to schema 7, whose `credentials` table is unique on
`(provider, display_name COLLATE NOCASE)` instead of `display_name`. The
upgrade copies every row unchanged; every schema 6 store is already unique.
The authority's name lookups take the provider, as the cloud's do. A new
authority protocol and `AuthorityFeature::NamesPerProvider` mark the change; a
`cw` that needs it replaces an older authority only while no local VM runs, as
#4798's path does. It needs it only for a `connect`, `add`, `generate` or
`rename` whose name another provider's credential already has: names are
resolved in the CLI from the listing, and an older store can hold no name two
providers share, so every other command keeps working with an older
authority that still serves a running VM.

Renaming a platform profile (`AccessProfileService.RenameAccessProfile`, or
**Rename** in a profile's menu in Settings → Credentials) changes only its
label. It uses Create profile's name rules, publishes no revision and keeps the
entries and every Sandbox binding, which pin an ID and revision. The request
names the revision and name it observed, as a credential rename does. A stale
revision or name, including one left by another rename from the same view, or
a name another of the owner's profiles uses is rejected; renaming to the
current name changes nothing. A project spec that selects a profile by name
resolves that name at its next admission, so update it after a rename.

Each user with a platform profile has exactly one default profile (#3550), a
mark on the profile row (`platform_access_profile_defaults`), not part of a
revision. The first profile becomes it; `SetDefaultAccessProfile` (or
`cw credentials --cloud profiles default NAME`) moves it to another of the
user's own profiles, and there is no clear. Deleting the default is refused
(`FAILED_PRECONDITION`, and the database's foreign key), so a user's only
profile stays until another one is made the default. The default is a standing
selection the user's clients apply, never the API: a cloud `cw create` that
names no profile (no `--profile`, no `credentials.profile` in `codewire.yaml`)
sends the default as its explicit selection with personal-credential
confirmation, and `--no-profile` (alias `--no-credentials`) sends none; the
dashboard create form preselects it while keeping "No provider credentials"
selectable. `CreateEnvironment` without a selection still means no provider
access. API, CLI and dashboard lists show the default first.

A local store keeps one default the same way (#4717): `default_profiles` in
its SQLite (schema 6), served from authority protocol 18 by
`SetDefaultAccessProfile` and `is_default` on every profile read, and moved
with `cw credentials --local profiles default NAME`. The store's first
profile becomes it, deleting it is refused, and a local `cw create` that names
no profile selects it with the same line as the cloud. A store made before
schema 6 starts with none, and a profile added to it later does not become
the default on its own: an upgrade never widens what an unchanged
`cw create --local` hands a VM (#4717). Such a
create selects no profile and says how to set a default.

No ambient Codex, GitHub, Claude, SSH or keyring import is allowed. Explicit SSH
file import is owner-selected; passphrases and API keys use protected input.
Local connect runs the same native device logins as the platform, from the
`cw` process: OpenAI's Codex device flow as the Codex client, and the Codewire
GitHub App's device flow with only its public client ID, which `cw` carries
built in. No provider CLI runs and no login file is written; the tokens go
straight to the local protected store. Existing saved logins are never
imported. An expiring App login is refreshed by the environment's local broker
with the client ID alone, serialized through the local refresh journal like
Codex; the broker rereads the record for every request.

A local store opens after a crash, a power loss or a stopped authority at any
point of a refresh, for a Codex sign-in, a GitHub App login and a Claude
sign-in alike (#5177). A refresh that was reserved but never started is
dropped, and the credential stays as it was. One that started without a stored
result is failed, because the provider may already have rotated the refresh
token: the credential reads **Reconnect needed**, and the old refresh token is
never sent again. One whose result was stored is published, as its commit
would have done. A published refresh whose old material was not yet removed
removes it. A rate-limited refresh the store stopped before cancelling counts
as started without a stored result.

A running broker whose refresh got the provider's answer but could not store
it, after its retries, records the attempt as failed (#5537). The credential
reads **Reconnect needed**, only the request that needed it is refused, and
the broker's bridge epoch goes on serving every other credential. The epoch
ends only when the authority can't record that failure: it is unavailable,
or a result was stored after all, which recovery publishes.

OAuth logins are personal. An organization may hold API keys and SSH keys,
but never an OAuth credential: no Codex (ChatGPT) login, GitHub OAuth
connection or GitHub App user connection. GitHub is each account's one
connection and Codex is connected by each person; enrollment always makes the
signed-in account the owner. The platform credential store refuses to
register or reconnect an organization OAuth credential, and no profile,
personal or organizational, may select one. Profile edits, bindings and
runtime admission refuse such a selection as a whole; it is never marked
Reconnect. A row written before this rule can still be revoked and deleted.
Only the Sandbox creator's personal Codex login may ever be delivered directly
to a Sandbox.

### Claude subscription token

A Claude subscription token lets Claude Code in a Sandbox or a local VM use
its owner's Claude Pro, Max, Team or Enterprise plan instead of an Anthropic
API key. It is the Anthropic provider's OAuth authentication kind. A profile's
one Anthropic slot holds an API key, a subscription token or a Claude sign-in.

Both subscription forms are connected with `connect` (owner, 2026-11-15,
#4945): `connect claude` signs in with the browser, and `connect claude-token`
takes the token `claude setup-token` prints. Help, the guided picker and
`cw` lists call them **Claude (sign-in)** and **Claude (token)**, both the
user's Claude subscription. The dashboard calls the sign-in **Connect Claude**
and lists it as Claude (below), and keeps **Claude (token)**. The sign-in shows
the plan and usage; the token uses `claude setup-token`. A token is replaced by
connecting it again under its name,
which asks first, as every `connect` does; `rotate` is for API keys only and
says so. `add claude-subscription` is a hidden alias of `connect claude-token`
for one release: it prints one `→` line with the exact new command, then does
the same. `add` is for API keys and SSH keys.

Enrollment is by paste; Codewire never runs Claude Code's OAuth client. Run
`claude setup-token` on your own machine or in any Sandbox terminal. It opens
the browser authorization and prints a one-year token without saving it
([Claude Code authentication](https://code.claude.com/docs/en/authentication)).
Then add the printed token at once. Paste a freshly generated token: one
printed earlier stops working before the one-year expiry Codewire records.

```sh
claude setup-token
cw credentials --cloud connect claude-token --name work-claude
cw credentials --cloud --profile=work set anthropic work-claude
```

The dashboard equivalent is **Settings → Credentials → Add credential →
Claude (token)**. The CLI reads the token from a no-echo prompt or stdin,
never argv; with no terminal, a token piped to stdin is used and nothing is
asked. Codewire checks only its shape (16 to 1024 printable
characters, no whitespace) and makes no provider call when it is added. The
token is opaque, so Codewire records a hard expiry one year after it is added;
the dashboard shows **Expires soon** in its last 30 days and **Expired** after
it. `--local` stores the same token, with the same checks and expiry, in the
local credential store, and a local VM's Claude Code uses it in the same token
form as a Sandbox: `CLAUDE_CODE_OAUTH_TOKEN` holds Codewire's placeholder and
the host's broker adds the token to each request, so it never enters the VM. Deleting
a token removes Codewire's copy only: it keeps working at Anthropic until it
expires or is revoked in the owner's Claude account, and `delete` says so.

The token stays in Codewire and is never delivered to a Sandbox. It needs no
[direct delivery exception](#direct-delivery-exceptions): it "can only make
model requests", and the credential proxy serves all of those. As with an
Anthropic API key, anyone who can run processes in the Sandbox, including
others with terminal access, can use the owner's plan through the proxy; they
never see the token. A hosted Sandbox whose bound profile revision selects a
subscription token receives only:

| Name | Value |
|---|---|
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:38081/_codewire/anthropic`, the managed route |
| `CLAUDE_CODE_OAUTH_TOKEN` | `codewire-managed`, a placeholder |

An API key projects only `ANTHROPIC_BASE_URL` and
`ANTHROPIC_AUTH_TOKEN=codewire-managed`, and a [Claude sign-in](#claude-sign-in)
`ANTHROPIC_BASE_URL` alone. In every form the other Anthropic names
(`ANTHROPIC_API_KEY`, and the other forms' variables) are absent, not empty:
they stay reserved while the Anthropic client is selected, so a declared value
is refused and an image's value is removed on every placement.
An empty value would read as set to a Claude Code that treats empty as set.
The form follows the pinned revision's credential, whose
kind never changes; it is recorded in the managed-client selection
(`CODEWIRE_MANAGED_CREDENTIAL_CLIENTS`, for example `v2:24`, or `v2:44` for a
sign-in).

In every form, the hosted daemon marks Claude Code's onboarding complete in
`~/.claude.json` (`hasCompletedOnboarding`, `hasAcknowledgedCostThreshold`), so
the managed credential is used without the first-run login picker. Whatever
clients are selected, it also marks trusted
(`projects[FOLDER].hasTrustDialogAccepted`) the workspace root and every Git
repository under it, each by its own root, because Claude Code stops looking
upward at a repository's root. That includes a repository inside another, such
as those a workspace file clones into a root checkout, and a checkout's
submodules (#5882). So `claude` starts in any checkout without asking
whether you trust the folder, and loads the repository's own project settings,
such as hooks, without that question. Other folders, such as the home
directory, still ask. A local VM's guest daemon does the same for the workload
user.

`claude` in a Sandbox, a cloud Sandbox or a local VM, starts with no screen at
all, in bypass permissions mode (#5813). Whatever clients are selected, the same pass also
sets in `~/.claude/settings.json`:
- `permissions.defaultMode: "bypassPermissions"`, so plain `claude` runs every
  tool without asking, as `--dangerously-skip-permissions` does;
- `skipDangerousModePermissionPrompt: true`, so neither that default nor the
  flag stops at the "Bypass Permissions mode … No, exit" screen;
- `enableAllProjectMcpServers: true`, so a repository's own `.mcp.json` servers
  start without the "New MCP server found in this project" question. The
  reasoning is the same as for trust: the workspace holds the user's own
  checkouts. "Own" means the user cloned it, not that they wrote it: a cloned
  repository's `.mcp.json` runs its servers' commands as soon as `claude`
  starts there.

In `~/.claude.json`, whatever clients are selected, it also sets
`hasSeenAutoDefaultNudge: true`, as declining records it (#5883). Claude Code
2.1.330 offers "Make auto mode your default permission mode?" while the user's
settings name any mode but `auto` and no project, local or managed settings
name one. The offer's default answer rewrites the user's
`permissions.defaultMode` to `auto`, and the next `cw msg` to a detached
session gives that answer.

Each settings key is set only where it is missing, and a value the user set is never
changed. That includes their own `permissions.defaultMode` and an
administrator's `permissions.disableBypassPermissionsMode`, which still turns
bypass off. These keys are written only on a Sandbox placement, never by `cw`
on a trusted host; a test pins that. The file rules are those of
`~/.claude.json` above: mode 0600, no
symlink followed, and no token, credential or placeholder ever written.
Checked against Claude Code 2.1.308 and 2.1.330 in a Dev Sandbox with a
throwaway home: with these keys, `claude` and `claude
--dangerously-skip-permissions` in a repository start and answer with no
screen. Without `skipDangerousModePermissionPrompt`, both stop at the bypass
screen. Observed through the daemon on Dev with 2.1.330, together with the
two gaps it found (#5882, #5883), in
[claude-in-a-sandbox.md](../journeys/claude-in-a-sandbox.md).

Limitation: a native local VM that uses a platform profile still receives the
API-key projection, because its platform source authority carries slot names
only. It is safe (the Sandbox holds only the placeholder and the platform
broker injects the token), but Claude Code runs there in API-key mode, without
its subscription features.

Claude Code then runs in its subscription mode and sends the placeholder as
`Authorization: Bearer codewire-managed`. The broker drops that placeholder,
injects the stored token as the bearer and makes sure `anthropic-beta` carries
`oauth-2025-04-20`, which the provider requires with an OAuth bearer.
Everything else is the [transparent provider route](#transparent-provider-routes)
both forms share: Claude Code's own headers, paths and bodies reach the
provider unchanged, so server-side auto mode and plan rate limits work as they
do without Codewire. The token is in the redaction set.

A setup token is inference-only. Managed and interactive turns work. Claude
Code reads no plan from it, so its header shows "Claude API" in place of the
plan name. `/usage` is not available: Claude Code reads usage straight from
`api.anthropic.com` with its own token, not through `ANTHROPIC_BASE_URL`, so
in a Sandbox it sends only the placeholder. The usage endpoint also requires
the `user:profile` scope, which a setup token lacks; through the route the
provider answers 403 "OAuth token does not meet scope requirement
user:profile".

Claude Code's credential precedence is: a cloud provider, then
`ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY`, `apiKeyHelper`,
`CLAUDE_CODE_OAUTH_TOKEN`, Anthropic profiles, and last `/login`. A selected
subscription token therefore outranks your own `/login` inside the Sandbox:
while it is selected, Claude Code uses it, not a login saved in the Sandbox.
Setting `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY` yourself overrides it in
that shell.

There is no refresh and no keep-alive, and no provider answer changes the
stored token. When the recorded expiry passes, the broker withholds the
Anthropic capability, `cw credentials list` shows it expired and the dashboard
shows **Expired**. When the provider refuses the token earlier (it expired
early or was revoked at claude.ai), its 401 reaches Claude Code unchanged, as
it does for an API key; the token stays Active, since a process in the
Sandbox shapes the request and must not be able to disable it. In either
case, run `claude setup-token` again and replace the token with
`cw credentials --cloud connect claude-token --name work-claude` or **Replace
token** in the dashboard. Replacement keeps the identity and profile bindings, sets it Active
and restarts the one-year expiry. Like rotating an API key, it applies to the
next request, also in a running Sandbox: every lease rereads the token's
record, and a request already reading the replaced token never releases it
(see [Runtime boundaries](#runtime-boundaries)). Like every OAuth login, a
subscription token is personal: an organization cannot hold one, and no
profile can select one that an organization holds.

### Claude sign-in

A Claude sign-in is Claude Code's own claude.ai login, run by Codewire as
Claude Code's public OAuth client. Unlike a subscription token it carries the
`user:profile` scope and a refresh token, and Codewire reads the account's
plan (Max, Pro, Team or Enterprise) and rate-limit tier from Claude's OAuth
profile. It is its own credential kind for the Anthropic slot,
`claude_sign_in` in `cw credentials --output json`
(`CREDENTIAL_AUTHENTICATION_KIND_CLAUDE_SIGN_IN` in the API); a profile's one
Anthropic slot holds an API key, a subscription token or a sign-in. Sign-ins are platform
credentials only; `--local` refuses them.

```sh
cw credentials --cloud connect claude --name claude-login
cw credentials --cloud --profile=work set anthropic claude-login
```

`connect claude` asks the credential service to start a sign-in, shows a
login screen laid out like Claude Code's own with the link to Claude's
authorize page (`https://claude.com/cai/oauth/authorize`) alone on its line
(at a terminal also copied to the clipboard with OSC 52 and opened in the
browser, fully detached so the browser's own messages never reach the prompt)
and reads the code Claude shows after you sign in from a no-echo prompt
("Paste the code Claude shows after you sign in >") or stdin, never argv. Codex and GitHub
connects show the same screen with their device code. Once connected, the
screen names the account that signed in (the credential's account hint). Sign in with the account whose
plan you want to use. The prompt accepts Claude's `code#state` with
surrounding whitespace and a line ending, or the full callback URL of Claude's
code page (`…/oauth/code/callback?code=…&state=…`), and sends `code#state`.
Nothing shows while you paste; once read, the CLI confirms only the length
("Got it (87 characters).").
At a terminal, a value of any other shape is refused before Claude is
contacted, with one chance to paste again. The service checks that the pasted state is this
sign-in's, exchanges the code at `platform.claude.com/v1/oauth/token` with the
sign-in's PKCE verifier, reads `api.anthropic.com/api/oauth/profile` once with
the new access token, and stores the login. It asks for Claude Code's claude.ai
scopes (`user:profile user:inference user:sessions:claude_code
user:mcp_servers user:file_upload user:plugins`), never `org:create_api_key`,
and keeps both `user:inference` and `user:profile` or refuses the login. A
login granted `org:create_api_key`, which can mint lasting API keys, is
refused before it is stored, at sign-in and on every refresh; delivery still
admits only the six sign-in scopes. A
sign-in must be completed within 15 minutes of its start; a pasted code from
another sign-in, or a malformed one, is refused before Claude is contacted.

Start creates the PKCE verifier and state and returns them in an opaque handle
with the authorize URL; nothing is stored. The handle is sealed with the
credential store's KEK (a fresh data key and AES-256-GCM, as for stored
material), with associated data naming its purpose, the person who started the
sign-in and its issue time. Complete therefore refuses another person's
handle, an altered one and one issued 15 minutes ago or more before Claude is
contacted. The client that started the sign-in keeps the handle private and
returns it with the pasted code, so either of the credential service's
replicas can complete it. The verifier redeems nothing without the code Claude
issues to the person who signed in. A failed or
cancelled completion stores nothing and drops the tokens from memory; nothing
revokes them, so an issued refresh token stays valid at Claude until it
expires. The stored record has no hard expiry; its account hint is the
profile's email. Repeating `connect claude` with an existing sign-in's name
reconnects that identity after confirmation, keeping its profile bindings and
reading the plan again.

The dashboard offers the same sign-in, through the same two calls. Settings →
Credentials → Add credential lists **Connect Claude** and then **Claude
(token)**. The sign-in's dialog, **Connect Claude**, takes the name with no
other text, then starts the sign-in and shows **Open Claude to sign in**, a
link to the authorize URL that opens in a new tab, with the one sentence "Sign
in to Claude with the account whose plan you want to use. Claude then shows a
code: copy it and paste it here." Before showing it, the dashboard checks that
the URL is Claude's authorize page.
A password-type field, never echoed, takes the `code#state` Claude
shows on its page; the callback URL the CLI also accepts is for a terminal, and
the dashboard takes only the code. The dashboard keeps the handle in a cookie,
`__Secure-codewire_claude_sign_in`, never in the page or a URL. The cookie is
`HttpOnly`, `Secure` and `SameSite=Strict`, its path is the sign-in's two
actions, and it lasts until the handle's expiry. Both actions are POSTs that
pass the dashboard's CSRF check. A paste that isn't `code#state` makes no call and
keeps the cookie, ready for another paste. Any answer
from Complete clears it, and starting again replaces it. The
cookie stays in the browser that started the sign-in, so a dashboard replica
keeps nothing. A wrong or malformed code reopens the dialog with the name kept
and the code cleared; an expired sign-in says to start again. A sign-in's row
reads "Claude" with the Claude account's email and offers
**Reconnect**, which repeats the dialog for that identity at its current
generation.

The access token lives about 8 hours. The broker refreshes it at Claude's token
endpoint when a request finds it within five minutes of expiry, through the
same durable refresh journal as Codex: the refresh asks for exactly the
granted scopes, keeps the previous refresh token when Claude returns none,
and refuses a rotation that drops `user:inference` or `user:profile` or adds
`org:create_api_key`. When Claude answers a request with 401, the broker
refreshes the sign-in once more, the same way, and sends the request once
again; a second 401 is returned as it is. A 401 forces such a refresh only of
a sign-in last refreshed ten minutes ago or more, by the time stored with the
sign-in, because a process in the Sandbox shapes the request and can provoke
one. The 401 of a sign-in refreshed more recently is returned as it is, and
so is Claude's 401 when the forced refresh fails. A retry Codewire refuses
to lease again, or whose refresh the authority refuses to begin, is Codewire's
denial of the request, since Claude never saw that refresh (#4974). A refused
or uncertain refresh is terminal and the credential reads **Reconnect needed**;
the old refresh token is never sent again. A refresh that never reached the
provider ([A refresh that never reached the provider](#a-refresh-that-never-reached-the-provider))
or one Claude rate-limited
([A refresh the provider rate-limited](#a-refresh-the-provider-rate-limited)) is
neither.
Idle sign-ins are kept alive (see
[Idle OAuth keep-alive](#idle-oauth-keep-alive)). The plan is read only at
sign-in and reconnect. Revocation in Codewire applies to the next request.

In a hosted Sandbox or local VM a sign-in has its own form. Beside the
environment's front door, the daemon writes a placeholder-backed login as
Claude Code's own login, `claudeAiOauth` in `~/.claude/.credentials.json`, with
the environment's `sk-ant-oat01-cwp1_...` placeholder and a managed placeholder
refresh token (#3999, #4002). Claude Code then shows the plan and `/usage`,
while the front door swaps the placeholder for the real access token on its way
to Anthropic. Without a paired front door, no Claude login is delivered and the
daemon removes any earlier Codewire-owned login file. Neither the real access
token nor the refresh token enters the environment. The selection digest is the
same in every Anthropic form, so a running Sandbox switches form at its next
restart.

For a Claude sign-in the broker's pinned transport admits `platform.claude.com`:
its own refresh at the token endpoint and, while the environment's front door
intercepts that host, any request it forwards untouched; one that carries a
Codewire placeholder or marker is refused before it is sent. The credential
service's separate sign-in transport admits only that endpoint and the one
profile read. Claude itself (`claude.com`) is reached only by your browser.

### Gemini API keys and Antigravity sign-in (#6555)

Two Google-backed credential types are in `codewire_access::CREDENTIAL_TYPES`
(#6286) under provider ID `google`, matching how `openai` holds both `Codex`
(`OAuth`) and `OpenAI API key` (`ApiKey`) without adding a new
`CredentialAuthenticationKind` proto enum variant:

| Word | Label | Short | Provider | Form | Slots | Flow | Agent holds | Hosts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `gemini` | Gemini API key | Gemini | `google` | `ApiKey` | `gemini` | paste | the `GEMINI_API_KEY` placeholder | `generativelanguage.googleapis.com` |
| `antigravity` | Antigravity | Antigravity | `google` | `OAuth` | `antigravity` | sign-in | a placeholder in the delivered login (`~/.gemini/antigravity-cli/antigravity-oauth-token`) | `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, `www.googleapis.com` |

Separate profile slots (`gemini` and `antigravity`) allow a single profile to
bind both a personal Antigravity sign-in (for `agy`) and a Gemini API key (for
`gemini-cli`, Google GenAI SDKs, or `agy --settings '{"modelProvider":"gemini"}'`),
just as a profile can bind both `codex` and `openai`.

Adding provider `google` adds `google/` to `CREDENTIAL_NAME_PROVIDERS` (#4928),
and extends `ManagedCredentialClients` from `u8` to `u16` with a finite
`v3:<hex>` encoding for selections carrying the new client bits while keeping
every existing `v1:` and `v2:` token byte-for-byte unchanged inside the seed's
32-byte field. Neither type is ever a [direct delivery exception](#direct-delivery-exceptions):
real keys and Google OAuth tokens stay strictly outside the Sandbox and local VM
behind TLS front-door interception.

#### Front-door-only routing (no loopback routes)

Both `gemini` and `antigravity` are **front-door-only** — matching the loopback
retirement direction above (#6280) and closing the loopback egress-policy bypass:

- Neither type defines a `/_codewire/...` loopback prefix. All five hosts
  (`generativelanguage.googleapis.com` for Gemini; `daily-cloudcode-pa.googleapis.com`,
  `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, and `www.googleapis.com`
  for Antigravity) are routed
  strictly by intercepted host via `HostRoute::by_host`
  (`crates/codewire-egress-front-door-bridge/src/lib.rs`) and
  `intercepted_host_route` (`crates/codewire-credential-bridge/src/http_ingress.rs`).
- `crates/codewire-credential-broker/src/runtime/entry.rs::intercepted()`
  explicitly refuses `BridgeEntry::Loopback` for `gemini` and `antigravity`
  slots and routes before any lease.
- **When front-door interception is off:** neither `gemini` nor `antigravity`
  falls back to loopback or direct delivery. Non-intercepted projection
  (`ManagedCredentialClients::for_placement`) projects no `GEMINI_API_KEY` and
  the daemon writes no `antigravity-oauth-token` (while keeping reserved
  environment variables absent/refused), and any non-intercepted or loopback
  request for either slot is refused before a lease.

#### Gemini API key (`gemini`)

- **Ownership and lifecycle:** Personal or organization-owned (`Owner::may_hold`
  permits `ApiKey` for both). Enrolled via `cw credentials --local|--cloud
  add|connect gemini --name NAME [--expires-at DATE]` (guided picker row:
  `Gemini API key  paste a key from aistudio.google.com`; hidden prompt:
  `Paste your Gemini API key (from aistudio.google.com/apikey)`), and on the
  dashboard under **Settings → Credentials → Add credential → Gemini API key**.
  Supports `rotate`, `rename`, `revoke`, and `delete` (delete notes that the
  key itself is revoked only in Google AI Studio).
- **Target host and route:** Exact host `generativelanguage.googleapis.com` on
  port 443 (HTTPS only), bound by the front door only when the `gemini` slot is
  selected:
  - `crates/codewire-access/src/front_door.rs` (`FRONT_DOOR_HOSTS` /
    `front_door_hosts`) and `crates/codewire-access/front-door-hosts.txt`;
  - `crates/codewire-egress-front-door-bridge/src/lib.rs`
    (`RouteTable::built_in()`, `RouteTable::for_clients`, and
    `with_optional_hosts` using `HostRoute::by_host`, keeping
    `generativelanguage.googleapis.com` **out** of `RouteTable::defaults()`);
  - `crates/codewire-credential-bridge/src/http_ingress.rs`
    (`intercepted_host_route` mapping `generativelanguage.googleapis.com` to
    slot `gemini`, route `gemini-api`; no loopback prefix in
    `classify_http_request`);
  - `crates/codewire-credential-broker/src/network.rs` (`selected_hosts`,
    `RouteHost::GeminiApi`, and `validate_target`).
  - Capability slot `gemini`, route `gemini-api`, operation `generate`,
    transparent CRUD forwarding (no WebSockets, 4 MiB request bound, 256 MiB
    redacted streaming response bound), matching `anthropic-api`.
- **Per-route swap carrier, header injection, and query-parameter fail-closed
  rules:**
  - The broker injects `x-goog-api-key: <real-key>` on every leased request and
    never places the real key in a URL query parameter.
  - `x-goog-api-key` is added to `CREDENTIAL_HEADERS`
    (`crates/codewire-credential-broker/src/runtime/swap.rs`, for conflict
    detection across all routes) and `STRIPPED_REQUEST_HEADERS`
    (`crates/codewire-credential-broker/src/transparent.rs`, so guest
    `x-goog-api-key` is always stripped on swapped requests alongside
    `authorization`, `x-api-key`, `cookie`, and `proxy-authorization`).
  - **Per-route swap carrier:** Swap-carrier acceptance is scoped per route so
    non-Gemini routes (Anthropic, Codex, GitHub, token hosts) never accept
    `x-goog-api-key` as a swap trigger. On `generativelanguage.googleapis.com`,
    only `x-goog-api-key` carrying a `cwp1_` placeholder triggers a swap (as
    `google-genai-sdk`, `agy`, `@google/gemini-cli`, and the official
    Python/TypeScript SDKs send). Any `cwp1_` placeholder sent in a disallowed
    credential header (for example `Authorization`, `x-api-key`, `Cookie`, or
    `Proxy-Authorization` on `generativelanguage.googleapis.com`, or
    `x-goog-api-key` on any non-Gemini route) is refused (`400`), never
    forwarded and never swapped.
  - **Encoded query-parameter fail-closed rule:** Before any lease or
    untouched-forward check, the broker inspects both raw query bytes **and**
    percent-decoded query parameter names and values (matching `marked_encoded`
    in `crates/codewire-credential-broker/src/runtime/token_host.rs`) for
    `cwp1_` (`CREDENTIAL_PLACEHOLDER_TAG`). Any match — including
    `?key=cwp1%5F...` or a foreign `cwp1_` placeholder in any query parameter —
    fails closed (`400`), never forwarded and never swapped into a URL query
    string.
  - **Query-parameter conflict rule:** When swapping on
    `generativelanguage.googleapis.com`, the broker refuses (`400
    credential_conflict`) if any decoded query parameter is named `key` or
    `access_token` (Google APIs accept both), or if any other header in
    `CREDENTIAL_HEADERS` is present beside `x-goog-api-key`.
  - **Untouched-forward rule:** Matching
    `crates/codewire-credential-broker/src/runtime/untouched.rs`, a request to
    `generativelanguage.googleapis.com` carrying no `cwp1_` placeholder in any
    credential header or raw/percent-decoded query is refused (`403
    selected_credential_only`) in a hosted Sandbox, and locally is forwarded
    untouched only when the environment's network policy allows
    `generativelanguage.googleapis.com:443` by rule (`NameNotAllowed`
    otherwise).
  - Response headers and streamed body bytes pass AV `RedactionSet` (raw, JSON,
    percent, and base64 forms of the real key), with `accept-encoding: identity`
    forced upstream.
- **Placeholder and environment variables:**
  - Projected variable (only when front-door interception is active):
    `GEMINI_API_KEY=<cwp1_placeholder>` (per-environment HMAC placeholder, added
    to `PROJECTED_PLACEHOLDER_SLOTS` and local guest
    `PlaceholderSlot::GeminiApiKey` wire code `4`, bumping the guest seed ABI
    from `seed=12` to `seed=13` and reducing `MAX_EGRESS_CA_DER_BYTES` by 49
    bytes from 3084 to 3035).
  - Reserved keys (`HttpProvider::GeminiApiKey::reserved_environment_keys()` and
    `ManagedCredentialClient::Gemini`): `GEMINI_API_KEY`, `GOOGLE_API_KEY`, and
    `GOOGLE_GEMINI_BASE_URL`. `GOOGLE_API_KEY` is reserved and absent (never
    projected beside `GEMINI_API_KEY`) because Google's GenAI SDKs warn when
    both are set and let `GOOGLE_API_KEY` outrank `GEMINI_API_KEY`.
    `GOOGLE_GEMINI_BASE_URL` is reserved and absent so requests reach the
    intercepted `generativelanguage.googleapis.com` host.
  - `agy` uses `GEMINI_API_KEY` directly when `modelProvider: "gemini"` is set
    (`agy --settings '{"modelProvider":"gemini"}'` or
    `~/.gemini/antigravity-cli/settings.json`); Codewire does not force
    `modelProvider` in `settings.json` so a profile holding both `antigravity`
    and `gemini` keeps `agy` on its Antigravity sign-in while SDKs and
    `gemini-cli` use `GEMINI_API_KEY`.
- **Guest TLS trust:** `NODE_EXTRA_CA_CERTS` (already set whenever a boot has
  an egress CA) covers Node clients (`@google/gemini-cli`, `@google/genai`).
  Both `publish_ca_directory` (`egress-ca.d` locally; `ca.d` hosted) and
  `with_trust_environment` in
  `crates/codewire-vmm-guest-probe/src/guest/egress_trust.rs` (locally) and
  `name_hosted_egress_ca` in `crates/codewire-daemon/src/env.rs` (hosted)
  publish and set a single-directory `SSL_CERT_DIR`
  (`/run/codewire-host/egress-ca.d` locally; `/codewire/run/egress-trust/ca.d`
  hosted) whenever interception is active, merging live symlinks to the
  image's `/etc/ssl/certs` entries (including `ca-certificates.crt`) with the
  front-door CA `<hash>.0` so OpenSSL, `curl`, Python, Go (`agy`, `gh`), and
  Rust CLIs using `openssl-probe` / `rustls-native-certs` (`fj`) all trust
  both the image's roots and the front door without replacing the image's
  system trust store or breaking post-boot `update-ca-certificates`.
- **Egress policy and shape scan:** Governed by the environment's egress policy
  like every other provider (`open` and `web` allow TCP 443; `locked` denies
  `generativelanguage.googleapis.com:443` unless explicitly allowed by rule).
  `scripts/ci/verify/scan-token-shapes.py` promotes `"google-api-key"`
  (`AIza[A-Za-z0-9_-]{35}`, already in `SHAPES`) into `BOUND_SHAPES`, so no
  baseline can ever excuse a real Gemini API key at rest.

#### Antigravity sign-in (`antigravity`)

Shipped under the owner-approved plan (2026-11-25T21:33Z and 2026-11-25T21:35Z,
#6555; #6580, #6765, #6791): built-in public installed-app OAuth client
constants (zero OpenBao dependency for `--cloud` or `--local`) and never
injecting the real `cloud-platform` token onto `www.googleapis.com`.

- **Ownership and lifecycle:** Personal sign-in only (`CredentialAuthKind::OAuth`;
  organizations cannot hold or bind it). Enrolled via `cw credentials
  --local|--cloud connect|add antigravity --name NAME [-y]` (guided picker row:
  `Antigravity  sign in with your Google account`) and on the dashboard under
  **Settings → Credentials → Add credential → Connect Antigravity**. Uses
  browser sign-in with PKCE S256 and manual code paste (same screen family as
  `connect claude`). `rotate` is refused (reconnect with `connect antigravity`).
  Deleting or revoking revokes in Codewire immediately and attempts best-effort
  revocation at `POST https://oauth2.googleapis.com/revoke` sending `token`
  **only** in the `application/x-www-form-urlencoded` body with
  `query().is_none()` (never `?token=...`) and **never** sending
  `client_secret` to `/revoke` (reporting whether Google confirmed it and
  naming Google Account third-party access settings).
- **Observed `agy` OAuth protocol, scope pinning, and `id_token`
  handling:**
  - Authorize endpoint: `https://accounts.google.com/o/oauth2/auth`
  - Public OAuth client ID:
    `1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com`
  - Manual redirect URI (for headless/SSH/cloud parity):
    `https://antigravity.google/oauth-callback`
  - Parameters: `response_type=code`, `access_type=offline`, `prompt=consent`,
    `code_challenge=<S256>`, `code_challenge_method=S256`, `state=<random>`.
  - Scopes requested (`ANTIGRAVITY_ALLOWED_SCOPES` in
    `crates/codewire-credential-broker/src/antigravity_oauth.rs`, matching
    `agy 1.6.0`):
    `https://www.googleapis.com/auth/cloud-platform` (required for Cloud Code
    inference, `ANTIGRAVITY_REQUIRED_SCOPES`),
    `https://www.googleapis.com/auth/userinfo.email`,
    `https://www.googleapis.com/auth/userinfo.profile`,
    `https://www.googleapis.com/auth/cclog`,
    `https://www.googleapis.com/auth/experimentsandconfigs`,
    `https://www.googleapis.com/auth/aicode`, and `openid`.
  - **Granted-scope allow-list:** Enrollment and every refresh enforce this exact
    seven-scope allow-list (matching `claude_oauth::within_sign_in_scopes` in
    `crates/codewire-credential-broker/src/runtime/claude_token.rs`), refusing
    any token whose granted scopes include anything outside the allow-listed
    set or omit `cloud-platform` (older stored bundles with the original six
    scopes remain valid subsets and refresh cleanly when Google returns
    `aicode`).
  - **`id_token` handling:** If `id_token_email` is read from `id_token` at
    enrollment or reconnect, validate `iss` (`https://accounts.google.com` or
    `accounts.google.com`) and `aud` (our exact Antigravity `client_id`) and
    bound the extracted email length. The signed `id_token` itself is **never**
    stored for delivery and **never** written to the environment.
  - Token exchange and refresh endpoint: `POST https://oauth2.googleapis.com/token`
    (`application/x-www-form-urlencoded`). Access tokens expire in ~1 hour
    (3600 s); Codewire refreshes proactively within 5 minutes of expiry through
    the serialized refresh journal, applies the 10-minute 401 forced-refresh
    cooldown (#4974), and handles 429 `Retry-After` (#4975).
- **Zero direct delivery — strict blast-radius containment and symlink-safe
  login writer:** Because Google's Antigravity OAuth client carries
  `https://www.googleapis.com/auth/cloud-platform`, a real Google access token
  (`ya29....`), refresh token (`1//0...`), or signed `id_token` **must never
  enter a Sandbox or local VM** under any direct delivery exception. Instead,
  only when front-door interception is active, `antigravity-login` delivery
  returns solely the environment's `cwp1_` placeholder, the public managed
  refresh marker, and the non-secret `id_token_email`, and the daemon writes
  (or clears on revocation/departure)
  `~/.gemini/antigravity-cli/antigravity-oauth-token` (mode `0600`) using the
  symlink-safe `O_NOFOLLOW` + uid ownership + atomic rename pattern
  (`crates/codewire-daemon/src/codex_home.rs`,
  `crates/codewire-daemon/src/claude_home.rs`):
  - `token.access_token`: the environment's `cwp1_` placeholder for the
    `antigravity` slot;
  - `token.token_type`: `"Bearer"`;
  - `token.refresh_token`: `codewire-managed-no-refresh-token` (the public
    managed marker);
  - `token.expiry`: a far-future RFC 3339 timestamp (`2099-01-01T00:00:00Z`);
  - `auth_method`: `"consumer"`;
  - `id_token_email`: the credential's non-secret `account_hint` email (when
    present).
  Only the daemon's own managed file (carrying the managed refresh marker) is
  updated or cleared on revocation/departure; a user's own login file is left
  alone, matching Codex's `auth.json` rule.
- **Target hosts and strict path/method rules (front-door-only, routed via
  `HostRoute::by_host` and kept out of `RouteTable::defaults()`):**
  - `daily-cloudcode-pa.googleapis.com` and `cloudcode-pa.googleapis.com` on
    port 443 (capability slot `antigravity`, route `antigravity-api`, operation
    `generate`):
    - **Strict path & method grammar:** Swaps are pinned to exact
      single-segment `POST` paths matching
      `^/v1internal:[A-Za-z][A-Za-z0-9_]*$` (no extra `/`, no `%`, no `..`, no
      empty method name `/v1internal:`; methods are widened beyond `POST` only
      for an empirically verified `agy` 1.5.17 call). This grammar is enforced
      in **both** the front-door handler (`placeholder_outside_route`, `403`)
      and `ProviderHttpsTransport::validate_target`
      (`crates/codewire-credential-broker/src/network.rs`).
    - **Per-route swap carrier & query fail-closed rules:** Accepts
      `Authorization: Bearer <cwp1_placeholder>` only; any `cwp1_` placeholder
      in another credential header is refused (`400`). Applies the same raw +
      percent-decoded `cwp1_` query-parameter fail-closed refusal (`400`,
      before any lease or untouched-forward check) and `access_token` / `key`
      decoded query-parameter `credential_conflict` (`400`) rule as Gemini API
      keys.
    - **Untouched-forward rule:** A request carrying no `cwp1_` placeholder is
      refused (`403 selected_credential_only`) in a hosted Sandbox, and locally
      is forwarded untouched only when the network policy allows the host on
      443 by rule (`NameNotAllowed` otherwise).
  - `oauth2.googleapis.com` on port 443 (capability slot `antigravity`, route
    `antigravity-oauth-token`, following `auth.openai.com` in #6197):
    - Only `POST /token` with `grant_type=refresh_token` and `refresh_token`
      equal to Codewire's managed marker (form-encoded or JSON, no repeated
      keys, no credential headers) is answered locally by the broker after
      refreshing the stored sign-in if within the refresh window. The answer
      returns the environment's `cwp1_` placeholder, `token_type: "Bearer"`,
      far-future `expires_in`, and the bare managed refresh marker again —
      never a real token.
    - Any Codewire placeholder or managed marker anywhere else on
      `oauth2.googleapis.com` (including `/revoke`, `/tokeninfo`,
      `/device/code`) is refused (`400 invalid_request`).
    - The broker's own transport for this slot sends only to `POST /token` with
      `query().is_none()` on `oauth2.googleapis.com`, so non-`/token` paths are
      refused by `validate_target` even without a marker (matching
      `auth.openai.com` in `network.rs`). Revocation uses its own isolated
      enrollment/revocation transport pinned to `POST /revoke` with
      `query().is_none()`.
    - **Hosted impact:** Because hosted Sandboxes apply
      `selected_credential_only` to every bound host, binding
      `oauth2.googleapis.com` while `antigravity` is selected also refuses
      unrelated `oauth2.googleapis.com` traffic in that Sandbox.
  - `www.googleapis.com` on port 443 (capability slot `antigravity`, route
    `antigravity-api`):
    - Bound for `antigravity` strictly to answer `GET /oauth2/v2/userinfo` (no
      query string) locally in `codewire-credential-broker` from the leased
      credential's `account_hint` (`200 OK`, `content-type: application/json`,
      `{"email":"<account_hint>","verified_email":true}`, omitting `"picture"`
      so `agy`'s `fetchPeopleInfo` skips avatar download) when carrying this
      environment's `cwp1_` placeholder in `Authorization: Bearer <cwp1_...>`
      with no credential conflict. Codewire **never** dials `www.googleapis.com`
      with or injects the real `cloud-platform`-scoped Google OAuth token onto
      `www.googleapis.com` (`AntigravityApiAdapter::prepare_credential` refuses
      `www.googleapis.com`).
    - Our `cwp1_` placeholder on any other method, path, or query of
      `www.googleapis.com` is refused (`403 path_not_served`); a foreign
      `cwp1_` placeholder, disallowed carrier, or query placeholder is refused
      (`400`); and a credential conflict header or `key`/`access_token` query
      parameter alongside our Bearer placeholder is refused
      (`400 credential_conflict`).
    - Requests to `www.googleapis.com` carrying no `cwp1_` placeholder follow
      the standard untouched-forward rule (`untouched_forward_allowed`):
      forwarded untouched locally when the network policy allows
      `www.googleapis.com:443` by rule (`NameNotAllowed` otherwise), and
      refused (`403 selected_credential_only`) in a hosted Sandbox.
- **Shape scan:** `scripts/ci/verify/scan-token-shapes.py` promotes
  `"google-oauth"` (`ya29\.`) and `"jwt-google"` (already in `SHAPES` /
  `PROVIDER_ISSUERS`) into `BOUND_SHAPES`, adds Google refresh tokens
  (`1//0[A-Za-z0-9_-]{20,}`) to `SHAPES` and `BOUND_SHAPES`, and adds
  `b"1//0"` to `LITERALS` so the literal pre-filter matches it.
- **Google installed-app OAuth `client_id` / `client_secret` handling (owner
  decision 2026-11-25T21:35Z, #6555):**
  - Google's `https://oauth2.googleapis.com/token` strictly requires
    `client_secret` alongside `client_id` and PKCE `code_verifier` for Desktop
    OAuth clients on both code exchange and refresh, and Antigravity's scopes
    (`aicode`, `cclog`, `experimentsandconfigs`) are allowlisted only for
    Google's Antigravity client ID. Per Google's own installed-application OAuth
    specification, desktop `client_secret` values are public application
    identifiers (not confidential secrets).
  - **Built-in constants (zero OpenBao dependency):** Treat Antigravity's
    public Google Desktop OAuth `client_id` and `client_secret` as built-in
    constants (matching Claude and Codex installed-app OAuth clients so both
    `--cloud` and `--local` work out of the box with no OpenBao dependency).
    The runtime still keeps `client_secret` zeroized/redacted in logs and
    errors, and sends it **only** to `POST https://oauth2.googleapis.com/token`
    (never to `/revoke` or any other host/path).
  - **Narrow `.gitleaks.toml` allowlist:** Because
    `.gitea/workflows/source-approval.yml` scans PRs using `main`'s copy of
    `.gitleaks.toml`, the narrow allowlist entry (`condition = "AND"`, exact
    `targetRules`, single exact source file path, tightly anchored
    `regexTarget = "line"` / `"secret"`, and no inline Gitleaks allow marker)
    landed in `.gitleaks.toml` (#6576) before the Antigravity OAuth
    implementation (#6580). String obfuscation or splitting to evade scanners is
    forbidden.
  - **GitHub mirror push protection:** GitHub Secret Scanning Push Protection
    on the public mirror (`codewiresh/codewire`) ignores `.gitleaks.toml`. The
    initial mirror push (`mirror-github.yaml` run 81435, `82978587f9`) succeeded
    without a push-protection block; if GitHub flags that public Desktop OAuth
    client constant in the future, clear it via the one-time push-protection
    bypass for a public installed-app identifier.

### Dashboard GitHub connection and repositories

In Settings → Credentials, **Connect GitHub** starts GitHub App user
authorization, not device authorization. **Configure GitHub access**
opens the App's separate installation screen, where the user chooses allowed
organizations and repositories. The dashboard and `cw credentials --cloud connect github` tell
users to choose **Only select repositories**: the App requests exactly Contents
(read and write) and Pull requests (read and write), plus Metadata (read), so
a connection can read, push to and open pull requests in every repository the
installation covers that the signed-in GitHub user can also reach (GitHub
gives a user token only what both can reach), and a Sandbox using it can do
the same through the managed route. Authorization returns to this dashboard's explicitly selected,
registered callback. The isolated credential service exchanges the
callback code, verifies the GitHub user and that this exact App is installed,
and names the credential from the verified GitHub username. There is no
separate name field. The browser never receives a GitHub token. Add that
identity to a credential profile; connecting an account alone does not attach
its access to a Sandbox.

GitHub keeps each installation of the App on the permissions it last accepted:
when the App asks for more, nothing changes until the installation's owner
accepts the request on the installation's settings page, and authorizing or
reconnecting the user never asks. Codewire compares each installation's
granted permissions from `/user/installations` with what it needs (`contents`
and `pull_requests`: write, `metadata`: read) and names an installation that
falls short, with its settings page. `actions`: read is requested too but is
not needed: an installation that hasn't accepted it keeps everything else,
and only its Actions reads are refused (#5737). The settings page is:
`https://github.com/settings/installations/ID` for a user,
`https://github.com/organizations/LOGIN/settings/installations/ID` for an
organization, built only from the validated login and numeric ID under the
fixed `github.com` prefix. An enterprise installation has no such page and is
only named: its owner accepts in the enterprise's own settings (#2712).

The App itself must hold exactly those four permissions (`actions`: read
beside the three above), because the GitHub route was reviewed for them and
no others: `administration`, for one, would let a Sandbox create
repositories through the managed credential. Adding `actions`: read makes
each installation's owner accept the request once; until then that
installation's Actions reads get GitHub's own 403, which `gh` shows. The App's
settings live at GitHub, so a scheduled workflow
(`.gitea/workflows/github-app-permissions.yaml`) reads the App's public record
once a day, with no credential, and fails when the set differs, naming each
difference. A day GitHub cannot be read ends in a warning and the line
`app-permissions: unread` instead (#4926).

- **Connect and reconnect** (the dashboard callback,
  `cw credentials --cloud connect github` and local
  `cw credentials connect github`) make the comparison with the new token. An
  installation that falls short still connects, since reads keep working. The
  dashboard callback saves the connection and then redirects (303) to the
  first user or organization installation's settings page; the CLI prints
  each one and, at a terminal, opens the first in the browser as `cw login`
  does.
- **What local connect says it can reach:** local `cw credentials connect
  github` names each account its `/user/installations` answer lists. The
  signed-in user's own account (its login equal to the verified login,
  ignoring letter case, as GitHub does) keeps the installation's selection:
  `LOGIN (all repositories)` or `LOGIN (selected repositories)`. Any other
  account, another user's or an organization's, is named only as
  `repositories you can access in ACCOUNT`: that installation's selection is
  its owner's choice, and this sign-in reaches only what the user can already
  reach there. No repository list is read for it (#5443).
- **The credentials page** shows the status for as long as GitHub holds the
  earlier grant and stops once the owner accepts: "GitHub is waiting for you
  to accept Codewire's updated permissions on LOGIN", with **Review on
  GitHub**. The page itself asks nothing of GitHub (#5206): for a person whose
  GitHub connection is active it carries a placeholder, and the page's own
  script fetches the notice after load. The check is
  `GithubRepositoryService.ListGithubPendingPermissions`, which runs under
  exactly `ListGithubRepositories`' authority: the original exact-Origin
  browser session or `codewire.api` OAuth bearer (organization API keys are
  denied), the owner's single active GitHub connection read by exact id and
  version, the same durable App-token renewal and the same record recheck
  after GitHub answers. Unlike discovery it never renews ahead of expiry: a
  token GitHub still accepts is used as it is, and one GitHub refuses (401)
  renews once, so a check never rotates a working token. It answers login,
  installation ID and account kind only, never a token, permission set or
  provider response, and stores nothing. Being advisory, it never holds
  anything up: it has three slots of its own (never discovery's), a
  two-second budget, and answers nothing at once when its slots are full or
  another renewal of the same credential is running. A renewal it starts
  moves to the tracked worker and completes durably for the next read. The
  dashboard's fragment `GET /settings/credentials/_fragments/github-permissions`
  runs it with a two-second bound; any error or timeout shows nothing, and
  the span of the call records only how it ended: `ok`, the Connect code, or
  `timed_out`, never a message. The fragment is a state change behind a GET,
  because the check can renew a person's GitHub token, and it is acceptable
  only because of its refusal: it answers 403 (`private, no-store`, no CORS
  headers) unless the browser says `Sec-Fetch-Site: same-origin` and the
  request carries htmx's own header, so a missing `Sec-Fetch-Site`, `same-site`,
  `none` and `cross-site` are all refused before anything is read, and a link
  on another site cannot make the dashboard call GitHub or renew a token. It
  also sits behind the page's own gate: one session cookie, no `Authorization`
  header, a valid session and two-factor; a session the page turns away gets
  an empty answer and no check. A page load another site started carries no
  placeholder, including GitHub's Setup URL return, and the person's next visit
  shows the status. The dashboard asks at most once per person per 45
  seconds, in the process's memory only, never shared between people and
  capped at 4096 people: other requests in the window get that person's last
  answer, or none while the first is running, and a completed GitHub connect
  ends that person's window. With more than one replica the window is
  per replica.
  `cw credentials --cloud list` and `get` print the same lines in text
  output under the same rule. Only the first page of 100 installations is
  compared. A transient failure of a renewal that has started still ends the
  connection, as every renewal does today (#2729).

Create Sandbox offers **Choose from GitHub** and **Custom Git URL**. The GitHub
dialog uses the account in the selected profile, shows paginated public/private
repository metadata, and filters the current page. Choosing a profile there also
selects the Sandbox's exact provider-profile revision. Choosing a repository
fills its canonical HTTPS URL, default branch and suggested mount directory.
Choosing an already-added URL does not overwrite an edited branch or mount.
Custom Git URLs remain independently editable. Cancel, Escape and backdrop
dismissal preserve the Sandbox draft.

The browser calls the same-origin dashboard BFF; only the isolated credential
service contacts GitHub. `GithubRepositoryService.ListGithubRepositories`
rechecks the original account authority, exact current profile revision and
credential around protected-store/provider I/O. A cursor is not a grant. Raw
provider JSON, temporary clone tokens and selected credential material are
never part of the response contract. Revoked or changed selections fail closed.

A GitHub repository can be written in any of the four forms Git accepts for
github.com: `https://github.com/<owner>/<repository>`,
`git@github.com:<owner>/<repository>`,
`ssh://git@github.com/<owner>/<repository>`, or the retired anonymous
`git://github.com/<owner>/<repository>`. A github.com source in an SSH form
needs no `known_hosts` entry: without one it is pinned to GitHub's published
host keys (below), and explicit pins are kept as written. Any other SSH host
still needs its pins.

Hosted initial checkout of a canonical `https://github.com/<owner>/<repository>`
(or `git://github.com/…`) source prefers a selected SSH key. When the profile selects one, setup clones
`git@github.com:<owner>/<repository>` inside the Sandbox through its SSH signer
(`/codewire/run/ssh-agent.sock`, the socket the user's shell uses), trusting
only GitHub's published host keys (`codewire_project::GITHUB_SSH_KNOWN_HOSTS`,
bound to GitHub's documented fingerprints by a test). The saved origin is that
SSH URL, so later fetches and pushes use the same key. After a successful SSH
clone, setup appends any of the verified host keys missing from
`/home/codewire/.ssh/known_hosts` (directory 0700, file 0600); existing lines are
never rewritten, and nothing is written when the clone fails.

If GitHub refuses the key or the repository over SSH (`Permission denied
(publickey)`, `Repository not found`), setup falls back to the HTTPS URL:
through the GitHub connection when it is selected, otherwise anonymously. It
records the warning "SSH key not accepted by GitHub; cloned over HTTPS", and the
saved origin stays the HTTPS URL. A network or host-key failure never falls
back; it fails the checkout. With a key selected, an `ssh://` or `git@` source
always uses SSH and never falls back.

Without an SSH key, setup routes a GitHub-selected source in any of the four
forms through the existing managed Git bridge using command-local
configuration, so a profile with only the GitHub connection can create a
Sandbox from `git@github.com:<owner>/<repository>`. The saved origin remains
the original URL, as written. Any other SSH source needs the SSH key; create
refuses it without one, before anything is recorded. With neither credential
the clone is
anonymous, which works only for public repositories; its failure says that
no SSH key or GitHub connection is selected. Private keys/tokens and global Git
configuration are not written into the workspace. This supports smart Git
fetch, including bounded gzip negotiation requests, with no redirect or LFS
support. The size limits are those of the managed Git route below: none when
the host streams request bodies, otherwise 4 MiB request bytes and 256 MiB
response bytes.

A local VM's create applies the same SSH-first rule on the host (#2723). With
an SSH key in the profile, an SSH source is fetched by the credential
authority's SSH transport, with no fallback. Without one, a github.com source
in SSH form is fetched as its canonical `https://github.com/<owner>/<repository>`
path over the GitHub connection's `github-https` route. The stored source and
origin stay in SSH form, and Git in the VM reaches them through the managed
route. Other SSH hosts still need the key. The supervisor reads whether the
profile has a key from a platform profile's slots, or from the local
profile's exact revision, and asks only for a github.com source in SSH form.

After checkout, Git inside a workspace (local VM or hosted Sandbox) uses
whichever Git credential its profile selects for any github.com URL form, with
no login step. This replaces the former rule that only the checkout command
was rewritten and the workspace received no Git configuration. The workspace
environment carries only Git's own configuration: `GIT_CONFIG_COUNT=<n>` and,
for each rewritten form, `GIT_CONFIG_KEY_<i>=url.<base>.insteadOf` and
`GIT_CONFIG_VALUE_<i>=<form>`, where `<base>` is the managed GitHub route
`http://127.0.0.1:38081/_codewire/github/` or, for the SSH key,
`git@github.com:`:

| Selected | Rewritten |
|---|---|
| GitHub connection only | `https://github.com/`, `git://github.com/`, `git@github.com:` and `ssh://git@github.com/` to the managed route |
| SSH key only | `git://github.com/` to `git@github.com:`; `https://github.com/` stays anonymous |
| both | `https://github.com/` and `git://github.com/` to the managed route; the SSH forms keep using the key |
| neither | nothing |

An SSH key alone never takes over `https://github.com/`. A key GitHub does
not accept (a deploy key, a key for another host) would otherwise break every
public HTTPS fetch, dependency managers included. Its only rewrite is GitHub's
retired `git://` protocol. With only a key, a private repository uses a
`git@github.com:` or `ssh://git@github.com/` remote, or the profile adds the
GitHub connection.

`insteadOf` changes only where Git connects: every remote, including the
saved origin, keeps the URL as written, and other hosts are never rewritten.
On the managed route the broker adds the owner's GitHub login outside the
workspace and refreshes it when due; over SSH the key stays behind the signer
socket. No token, credential helper or file is written. `git fetch`, `pull`
and `push` work within the GitHub App's permissions. Public repositories
also go through the owner's login (or the key); when the connection is revoked
or inactive, GitHub remotes on the managed route fail closed until it is
reconnected.

Git bodies on the managed route stream (#4280). A Git POST (`git-upload-pack`,
`git-receive-pack`) sends its body in `CredentialBridgeRequestBody` frames of
at most 64 KiB, ended by `CredentialBridgeRequestEnd`, when the epoch's host
lists the `request-body-stream` capability in its Open. The host grants credit
in frames (`CredentialBridgeRequestCredit`): 16 when the request starts and one
for each frame it hands to GitHub, so neither side holds more than 1 MiB of a
body. Such a request has no request or response size limit; time bounds it
instead. Either side fails it after 60 seconds with no body bytes in either
direction; the host also fails it when GitHub takes no body frame for 60
seconds, so a connection that stops reading mid-push, or a push the guest
cancelled, is not held open. GitHub may take up to 10 minutes to start its response after the
body is complete (it can be silent while it indexes a large pack), and the
whole-request 15-minute provider timeout does not apply. Connect timeouts do.
The local broker and the platform broker list the capability; a
platform-delegated local broker does not yet, so its guest sends whole bodies.
Against a host that does not list it, and from a guest that predates it, every
request carries its whole body: a push whose body exceeds 4 MiB is refused with
413 and `body_too_large` ([Refusals](#refusals-an-agent-or-a-person-can-read-5057)),
and a response stops at 256 MiB. A streamed push is sent to GitHub once: a 401
is returned rather than replayed after a GitHub App refresh, though the refresh
due before sending still runs. A body frame or end the host is not expecting
(for a whole-body request, an unknown request, after the end, or past the
credit) ends the epoch as a protocol error; frames for a streamed request that
already finished or was cancelled are dropped, because they race that answer
or cancel. Multimodal LLM API routes (`api.anthropic.com`, `api.openai.com`,
and `generativelanguage.googleapis.com`) also stream request bodies above 4 MiB
under the same 1 MiB credit window, capped at 32 MiB on both bridge and broker
(returning 413 `body_too_large` above 32 MiB); requests at or below 4 MiB with
known length stay single-frame so 401 refresh retries continue to work. Other
routes keep their 4 MiB request limit.

When GitHub answers a request on the managed route with 401, the broker
rotates a GitHub App sign-in at most once per request and sends the request
once again; a second 401 is returned as it is. A 401 forces such a rotation
only of a sign-in last rotated ten minutes ago or more, because a process in
the Sandbox shapes the request and can provoke one, and a rotation can end
the token another session is using (#5078). The time of the last rotation is
taken from the access token's stored expiry and GitHub's eight-hour lifetime
for such a token. Every rotation writes that expiry with the rotated tokens,
so the bound holds for one sign-in across every broker that serves it and
across their restarts, and the stored form did not have to change: a broker
that predates the bound still reads every sign-in. If GitHub issues another
lifetime, the bound moves by the difference (a shorter lifetime loosens it,
a longer one tightens it) and nothing else changes; the broker logs
`github_app_token_lifetime_changed` when it sees one. The 401 of a sign-in
rotated more recently is returned as it is. So is GitHub's 401 when the
forced rotation's own exchange is refused or its outcome is uncertain; that
sign-in then reads **Reconnect needed**, as after any failed rotation. A
request that no longer has the credential when the rotation is tried (its
re-lease or binding is refused) gets that denial, never the 401. Each broker
also tries a forced rotation of one sign-in at most once in ten minutes, in
its own memory, so a rotation that cannot start is not tried on every 401. A
streamed push is still sent once and never replayed. A personal access token
is never rotated.

Storing the rotation time in the sign-in itself, as the Codex and Claude
sign-ins do, would break brokers already shipped: they refuse a GitHub App
bundle that has a field they do not know. This release's reader accepts a
reserved `refreshed_at_unix` and nothing writes it. A later release may
write it, once every supported reader accepts it.

While the SSH key is selected, no connection to github.com trusts a host key
on first use. Before the workspace starts, `~/.ssh/known_hosts` in the
workspace user's home lists GitHub's published host keys
(`codewire_access::GITHUB_SSH_KNOWN_HOSTS`). A hosted Sandbox's daemon writes
them, and a local VM's guest writes them into its persistent home. A missing
`~/.ssh` (0700) and file (0600) are created with the workspace user as owner.
An existing file of that user gets only the lines it lacks, appended; its own
lines are never rewritten, reordered or removed. A symlinked or foreign
`~/.ssh` or file is the user's and is left alone. The lines are public trust,
not a credential, and stay when the key is later deselected. Non-interactive
tools such as agents, `go`, `cargo` and `npm` Git dependencies therefore never
stop at "Host key verification failed" for github.com. Because the keys are
compiled in, a GitHub host-key rotation needs a Codewire release.

While GitHub is selected, a `codewire.yaml` environment entry or application
secret named `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` or `GIT_CONFIG_VALUE_0` is
refused, never merged or overwritten. Those three names are bound into each
environment's projection selection, so the further entries
(`GIT_CONFIG_KEY_1` to `_3`, `GIT_CONFIG_VALUE_1` to `_3`), and every entry of
the SSH key's rewrite, are not reserved: like the `gh` names, the projected
value replaces a declared or inherited one, and only an explicit value for a
single command outranks it. With only the SSH key selected, a declared
`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` or `GIT_CONFIG_VALUE_0` is therefore
replaced as well. A running Sandbox picks up this environment on its next
start. Other Git variables stay the workload's own. A
workload can still override this configuration for itself at run time, which
only bypasses Codewire (no credential is exposed).

Every personal profile includes the account's GitHub connection, so its Git
and `gh` names are reserved whether or not the connection exists. Whether a
workspace is configured for GitHub is decided at each start, from the
connection then: a hosted Sandbox when its Pod starts, a local VM when it
boots. A local VM with a platform profile asks the platform as its creator,
through the host's credential authority, whether that account's GitHub
connection is active; with a local profile the local authority's grant
answers. A connection made or repaired later applies at the next start. When
the question cannot be answered (the platform is unreachable, or the saved
login is not the creator's), that start omits GitHub; it never fails the start
and never routes GitHub remotes to a connection that cannot serve them. A local
VM created before this rule, while the connection was missing, has no GitHub
names reserved and keeps no GitHub until its sources are selected again.

The start's answer configures the guest; it does not limit authority. The
platform delegation authorizes GitHub whenever the creator's connection is
active, so a guest process can reach the managed GitHub route directly once
the connection becomes active, before the next start configures Git and `gh`
for it, as in a hosted Sandbox. It is still only the creator's own connection
from their personal profile.

On a local VM the network policy does limit it (#4926). Selecting a credential
must not widen a network policy, and the managed route runs on the host,
outside the VM's network. So the supervisor, which holds the VM's selected
policy, decides whether a rule of that policy allows both `github.com` and
`api.github.com` on 443 (`CompiledPolicy::allows_managed_github`), and the
local credential authority passes the answer to the broker it starts. When the
answer is no, a request on the GitHub slot is refused before any lease with
status 403 and the code `network_policy_refuses_github`, as plain text for Git
and JSON for the API, and one log line records it; a VM on a platform profile
is refused the same way by its local relay, because the hosted credential
service has no network policy in hand. A broker launched without the answer
refuses GitHub. The answer is authority protocol 20: a supervisor from an
earlier `cw` does not send it and is served as before, and a supervisor that
finds an earlier authority still running, under a policy that does not allow
GitHub, starts no credential broker for that VM and says to stop the local
VMs so the authority is replaced. A change of policy stops the running broker
before its replacement starts, so none serves under the earlier answer. Hosted Sandboxes do not apply
network policies yet; the same decision applies there when they do. The
intercepted route asks the same function per connection (#3999).

Stock `gh` uses the same connection. While GitHub is selected, every session
and managed agent also gets `GH_TOKEN=codewire-managed`, a public placeholder
that only makes `gh` send requests, and `GH_CONFIG_DIR` naming a directory
Codewire owns: `/codewire/run/gh` in a hosted Sandbox, written by the
workspace daemon, and `/run/codewire-host/gh` in a local VM, written by the
guest on its read-only control mount (directory 0700, file 0600, the
workspace user's). Its one file, `config.yml`, names the workspace's
credential ingress socket and nothing else:

```yaml
version: 1
http_unix_socket: /codewire/run/credentials.sock
```

`gh` then sends its `api.github.com` requests to that socket, where the broker
admits its closed GitHub operations and adds the owner's login outside the
workspace. No token, host entry or helper is written, and the placeholder is
dropped by the broker like any guest authorization. While GitHub is selected
your own `gh` settings (`~/.config/gh`: hosts, aliases, extensions and
`git_protocol`) are not read. The two names are not reserved, so declaring
them is not refused; on both placements the managed values win over declared
ones and over application secrets of those names, and only a value given for
one session (`cw run --env`) outranks them.

What works is what the closed operations admit: `gh pr create`, `gh pr list`,
`gh pr view`, `gh pr checks`, `gh pr diff`, `gh issue list` and other GraphQL
commands; `gh api user`, `gh auth status` (the API root) and `gh repo view`
(the repository's README, see
[the exception below](#accepted-exception-the-readme-download-url-token)); and
the issue and pull request REST calls; read-only release metadata
(`GET /repos/{owner}/{repo}/releases`, `/releases/latest`, `/releases/tags/{tag}`,
`/releases/{id}`, and `/releases/{id}/assets` for `gh release list`,
`gh release view` and `gh api`, with no signed download URLs, no mutations, and
`/releases/assets/{id}` still excluded, #7612); and `gh run list`, `gh run view` and
`gh run view --log`, which read a repository's workflow runs, jobs and job
logs ([the Actions reads below](#actions-reads-and-the-one-redirect-the-broker-follows),
#5737). Anything else, such as a re-run, release uploads, `/releases/assets/{id}`
or `gh api` for another REST path, fails with HTTP 403 and
`request_not_forwarded` ([Refusals](#refusals-an-agent-or-a-person-can-read-5057)). `gh` finds the repository from an SSH origin (`git@github.com:owner/repo`). In a
checkout whose origin is `https://github.com/...`, Git reports the rewritten
bridge URL, so `gh` does not recognize it as GitHub: pass `-R owner/repo` or
set `GH_REPO`.

Every managed HTTP route (Codex, OpenAI, Anthropic and GitHub) is the
workspace's own loopback ingress, and its requests carry prompts and
repository content. So while any of those clients is selected, every session
and managed agent, on a hosted Sandbox and a local VM alike, gets
`127.0.0.1,localhost,::1` appended to `NO_PROXY` and to `no_proxy`. A proxy
the image or `codewire.yaml` declares (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`) then still serves everything else, and never receives a managed
request. A declared exemption list keeps its own entries; the loopback ones
are added after them, once. These two names are not reserved, so declaring
them is never refused. While such a client is selected, an application secret
named `NO_PROXY` or `no_proxy` is not applied over the list (declare extra
entries in the environment configuration instead), so it cannot drop the
loopback ones. A local VM's own image, install and startup steps take the
extended list too, but an application secret of either name still replaces it
there today. A client that ignores `NO_PROXY` is outside this guarantee.

Deployment must configure a GitHub App with the callback
`<public-origin>/api/v1/github/oauth/callback` registered. The web dashboard
uses GitHub's authorization-code flow with an explicit `redirect_uri`. The CLI
uses the same App's device flow, so the App must also have **Enable Device
Flow** turned on; device login sends only the client ID. Register each
supported dashboard origin separately,
including `https://codewire-dev.sh/api/v1/github/oauth/callback` for Dev.
The checked-in local Kind dashboard uses
`http://127.0.0.1:8080/api/v1/github/oauth/callback`; its ingress routes that
path to the dashboard. The standalone `make web` dashboard instead uses
`http://127.0.0.1:5173/api/v1/github/oauth/callback`, and the managed Kind E2E
fixture uses port 8090. Register the origin actually serving the dashboard;
a port-8080 registration alone does not cover standalone `make web`. No ad-hoc
callback proxy is needed. Kind's checked-in synthetic App identifiers are test
fixtures, not real GitHub registration: actual local authorization requires
the separately configured public App identifiers and matching service bundle.

Disable **Request user authorization (OAuth) during installation**: that
installation shortcut always selects the first registered callback instead of
the dashboard's explicit origin. When an authorized GitHub account has no
matching App installation (`CREDENTIAL_GITHUB_INSTALLATION_REQUIRED`), no
credential is saved. On the web dashboard, the first unconnected callback
refusal automatically sets a short-lived, host-only, `HttpOnly`, `SameSite=Lax`,
session-hash-bound `codewire_github_app_install` cookie (scoped to
`/settings/credentials/`, carrying only the validated optional reconnect handle
and navigation context: onboarding org or Settings org + creation draft) and
redirects straight to `https://github.com/apps/SLUG/installations/new` (#6987);
clicking **Configure GitHub access** or **Install GitHub App** from an
unconnected dialog starts the same session-bound install redirect. When GitHub
returns the browser to `/settings/credentials/?setup_action=install` (or
`update`) carrying that valid session-bound cookie, the dashboard verifies the
caller's authenticated 2FA session, immediately consumes the cookie, and
initiates a fresh state-fenced OAuth authorization redirect flagged as
post-install so a second `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` stops at the
error dialog (offering **Install GitHub App** as the primary action) instead of
looping. Completed onboarding connections advance to `/{slug}/onboarding/ai`;
Settings connections return to `/settings/credentials/`. An uninitiated visit to
`?setup_action=install` without a valid session-bound cookie remains a passive
notice and never auto-triggers OAuth or writes any credential.
`cw credentials --cloud connect github` meets the same check after the device
approval, as `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED`. That refusal's
ErrorInfo carries the server's own install link as metadata `install_url`:
exactly `https://github.com/apps/SLUG/installations/new`, built from the
service's `CREDENTIAL_GITHUB_APP_SLUG`, which must be lowercase letters,
digits and inner hyphens, at most 100 characters, or the service refuses to
start. Every reader of `install_url` accepts only that exact form (`https`,
host `github.com`, no port, user, query or fragment, and a slug under the same
rule). Today the only reader is the CLI; the dashboard builds its link from
its own slug and ignores the metadata. The CLI prints the local path's
sentence with it: the App isn't installed on any account this
GitHub login can use; install it, choose the accounts and repositories, then
connect again. Without the metadata, or with any other value, it prints that
sentence without a link and never the value it received. It never substitutes
the Codewire App's link, because a self-hosted server's App is its own
(#5479). The local `cw` carries the Codewire App's public identity, so its
sentence always ends with that App's link.
A **Setup URL** is optional. If one is set, it must name the credentials page
of the production dashboard origin of whichever deployment owns that App
(`<public-origin>/settings/credentials/`), never another environment's:
GitHub accepts one Setup URL per App, and it sends everyone who installs or
updates that App there, `cw` users included. With **Redirect on update**
selected, GitHub returns a person there after installing the App or updating
an installation, adding `installation_id` and `setup_action=install` or
`setup_action=update`, and the page shows the fixed message "GitHub App
installed." or "GitHub permissions updated.". Anyone can craft that link, so
the page checks nothing, vouches for nothing and ignores `installation_id`.
GitHub documents an update as adding or removing repositories; whether
accepting a permission request also redirects is not documented. Without a
Setup URL the person returns to Codewire themselves, and the credentials
page's live status shows what is still short. The Setup URL is a landing page
only, never a replacement for the authorization callback.
See GitHub's [callback guidance](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-user-authorization-callback-url).
The App may enable **Expire user authorization tokens**. When GitHub returns
an `expires_in` and rotating refresh-token pair, credential-service stores one
versioned protected App bundle, renews it before access-token expiry, and makes
at most one retry after an authenticated GitHub rejection. Refresh is a durable
credential-service-only operation: it re-verifies the same GitHub user and App
installation before publication, admits only the direct credential successor,
and fails closed on revoked, ambiguous, or invalid outcomes. Neither the
browser nor a Sandbox receives the access or refresh token. Each renewal
replaces the previous finished attempt, so a connection keeps renewing until it
is revoked or its refresh token expires. Non-expiring App tokens remain
supported. `cw credentials --cloud connect github` uses the same App's
device flow, so its tokens follow the same expiry setting.
`CODEWIRE_PUBLIC_ORIGIN` and `CREDENTIAL_PUBLIC_ORIGIN` must name that same
public origin, and checked-in ingress/Caddy routing must send the exact callback
path to the dashboard ahead of the broad orchestration `/api` fallback. Neither
the callback origin nor App identity is taken from browser input or proxy headers.
The dashboard receives the public `GITHUB_APP_CLIENT_ID` and `GITHUB_APP_SLUG` from
`codewire-dashboard-public-config`; credential-service receives the all-or-none
`CREDENTIAL_GITHUB_APP_CLIENT_ID`, `CREDENTIAL_GITHUB_APP_CLIENT_SECRET`, and
`CREDENTIAL_GITHUB_APP_SLUG` values from the dedicated
`codewire-github-app-authorization` Secret. That Secret is only the App's
client credentials and slug: never use the GitHub mirror credential, a user
PAT, or an SSH deploy key. Both the public and service-side client ID/slug values
must match. With either public identifier missing,
the dashboard explains that App authorization is unavailable; credential-service
refuses partial App configuration rather than exchanging a callback code.

A dashboard-only deployment or a local stack without its isolated credential
service cannot complete enrollment or discovery. Synthetic browser and provider
tests do not establish real GitHub authorization or hosted deployment success.

The managed Kind browser journey exercises connection, exact profile selection,
repository discovery and normal Sandbox creation together. Its in-process
synthetic provider serves only one authenticated, deterministic repository using
stock Git's smart-HTTP backend. The install command verifies the checkout before
writing a marker; normal execution verifies that marker, the canonical origin
and bounded user Git/GitHub configuration. Normal destruction precedes profile
and credential cleanup. This remains synthetic hosted proof, not live GitHub or
OpenBao acceptance. Git's fixture-only server helpers come from the existing
pinned build image and are absent from production services images.

### Host credential proxy (`cw proxy`)

`cw proxy` runs any host process, interactive shell, container, or stdio MCP
server behind the same name-constrained TLS front door, confined credential
broker, and placeholder swap as a local VM or hosted Sandbox, without starting
a VM:

```sh
cw proxy run   [--local|--cloud] [--profile PROFILE|--no-profile] [--secrets PROJECT[/ENV]] [--dry-run] [--trace] -- COMMAND...
cw proxy shell [--local|--cloud] [--profile PROFILE|--no-profile] [--secrets PROJECT[/ENV]] [--dry-run] [--trace]
cw proxy serve [--local|--cloud] [--profile PROFILE|--no-profile] [--secrets PROJECT[/ENV]] [--bind local|container] [--output json]
```

- **Selection and secret model:** identical to `cw create`. Storing a value or
  credential never attaches it; plain application secrets arrive plain, and
  host-bound secrets and provider credentials arrive as per-session `cwp1_`
  placeholders swapped only at the front door.
- **Local and cloud parity:** `--local`, `--cloud`, and mixed selections all
  work through the existing local credential authority and owner-local platform
  delegation (`OwnerLocalRuntimeAuthority` / `CredentialDelegationOpen`),
  reusing the 600-second overlapping broker rotation.
- **Transport and CA trust:** an explicit `HTTP CONNECT` listener gated by a
  per-session `Proxy-Authorization` nonce routes bound hosts on port 443 to
  `FrontDoor::accept_named` and raw-TCP-splices all other hosts untouched. Each
  session writes `ca.pem` (for runtimes that append to system roots, such as
  `NODE_EXTRA_CA_CERTS` and `DENO_CERT`) and `ca-bundle.pem` (system roots plus
  `ca.pem`, for runtimes that replace system roots, such as `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, and
  `AWS_CA_BUNDLE`).
- **Host isolation:** agent logins (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
  Antigravity token file) and Git/SSH wiring (`SSH_AUTH_SOCK`,
  `GIT_CONFIG_COUNT`) live in an ephemeral `0700` session directory that is
  deleted on exit and never modifies `~/.claude`, `~/.codex`, or
  `~/.gitconfig`.
- **Trust boundary:** `cw proxy` keeps provider credentials and host-bound
  secrets out of child environments, files, and logs, but does not isolate a
  malicious same-UID process from the host. Use a Codewire VM or Sandbox for
  OS and network confinement. The acceptance journey is
  [`docs/journeys/host-proxy.md`](../journeys/host-proxy.md).

## Environment configuration and lifecycle

Both placement adapters consume the same file, with explicit flags overriding
YAML. `cw create` finds the nearest `codewire.yaml` from the current directory
(or `--path`) up to its Git repository's root, names it before creating, and
`--file` selects another file. Starting an existing environment uses its
saved configuration, never a changed file:

```yaml
image: workspace

environment:
  LOG_LEVEL: info

secrets:
  project: platform:development
  environment: prod          # optional (#6314)

credentials:
  profile: platform:work

install_command: npm ci
startup_script: npm run dev
```

```sh
cw create --local --name app-local
cw create --cloud --name app-dev
cw create --local --name app-local --secrets=platform:development --profile=platform:work
cw update --local app-local --secrets=platform:development --profile=platform:work
cw update --local app-local --clear-secrets --clear-profile
```

Optional `--user-secrets=local|platform` and `--org-secrets` select personal
and current platform-organization sources. `--secrets` selects one named secret
project (or `PROJECT/ENV` to include one environment of that project, #6314);
it never contains a secret value. `--profile` selects provider identities.
The YAML retains the explicit nested `secrets.project` (with optional
`secrets.environment`) and `credentials.profile`
shape. Clearing all selected app sources and clearing the credential profile
remain separate actions.

Unique bare names are accepted. `local:NAME` and `platform:NAME` identify origin;
ambiguity requires an exact qualified selection. Failed backend queries do not
prove uniqueness. Persist resolved backend/account/organization/owner/ID, not
only a display name. Optional `secrets.user` explicitly chooses `local` or
`platform`; organization selection is the current platform organization.

Preserve precedence: organization, project, project environment, personal, then
ordinary declared environment configuration. Inspect winning and overridden
names without values.
Reject collisions with managed provider-routing configuration instead of
silently breaking the protected route. YAML never holds secret values, key-file
paths or protected-store references. The retired `access.profile` key has no
compatibility alias; use `credentials.profile`.

Create previews selected sources in its environment card and requires
confirmation (`Create it? [y/N]` at a terminal, or `--yes` off a terminal or
with JSON output) whenever a configuration file (`codewire.yaml`,
`codewire.local.yaml`, or `--file`) chose an effective credential profile or
application-secret source (#6291). When every effective source came from
command-line flags (`--profile`, `--secrets`, `--user-secrets`, `--org-secrets`)
or from the user's standing default profile, `cw create` prints the card and
proceeds without prompting while sending the same personal-secret and
personal-credential confirmations (`confirm_personal_secrets`,
`confirm_personal_credentials`, `expected_profile_revision`) to the server.
Update always previews source ownership, profile revision and impact before
its confirmation prompt (`Apply these sources? [y/N]`) or `--yes`; there is no
consent ID to copy. Update
changes and clears only these selections; it does not edit the rest of the
environment's specification. The one other in-place change, a cloud Sandbox's
`startup_script` through `cw update ENV --file` (#5949), is its
own call and leaves these selections alone. Selection changes use a confirmed managed restart,
invalidate old grants and retain workspace data. Secret-value changes affect
the next managed launch; existing processes retain inherited values. Install
completion follows the existing setup identity/marker rules; startup runs per
boot. Editing a personal or organization profile automatically advances bound
environments and hot-syncs running ones without a restart or manual rebind
([Live hot-sync of personal profile and secret edits](#live-hot-sync-of-personal-profile-and-secret-edits-6736),
[Organization profile edits](#organization-profile-edits-6354)).

`cw use` selects execution only. Saved platform selections must bind the exact
server/organization; stale local or platform selections must not fall back to a
different environment. Cached local-only environments retain offline operation;
platform-backed material needs its platform authority online.

### Live hot-sync of personal profile and secret edits (#6736)

Editing a personal credential profile (`Owner::User`) or editing plain
application secrets takes effect in running environments without a sandbox
restart or manual revision re-bind:

- **Automatic revision advance.** Saving a new revision of a personal or
  organization profile atomically advances every environment binding for that
  profile (`platform_environment_access_bindings` on hosted,
  `environment_access_bindings` on local) to the new revision. Stopped or
  restarted environments pick up the latest revision automatically when they
  start. Organization profile edits additionally require organization owner or
  admin authorization, explicit confirmation of the reached environments, and
  organization-scoped audit logging ([Organization profile edits](#organization-profile-edits-6354)).
- **Live workspace binding sync and epoch rotation (hosted).** In the same
  transaction as a personal profile save, orchestration updates each live
  Pod-scoped `sandbox_workspace_bindings` row for the profile's bound
  environments with the new `managed_credential_clients` and
  `projection_selection_sha256` (skipping any environment whose declared
  `project_spec.environment` collides with a newly reserved key so its running
  Pod is not corrupted) and notifies the credential relay immediately on commit
  so it reconciles without waiting for the periodic tick. The credential relay
  detects the binding change, rotates the environment's credential bridge epoch,
  and carries the broker-admitted `managed_credential_clients`,
  `projection_selection_sha256`, and `placeholders` on `CredentialBridgeOpen`.
  `cw-egress` observes the updated `managed_credential_clients` on its
  assignment watch and reloads the Pod's front-door interception hosts.
- **Slot-only `cwp1_` placeholders (in-place swap without restarting running
  agents).** For every provider capability slot, `CredentialPlaceholder::derive`
  is an HMAC-SHA256 over the environment ID and the capability slot only
  (`codewire.credential-placeholder/v2\0 || environment_id || \0 || slot`) under
  the environment's placeholder key (preserving the `cwp1_` 48-character wire
  form). Host-bound application secrets keep their own `ApplicationSecretKey`
  derivation (`binding_id`, `binding_generation`, #4003). Swapping one
  credential for another in the same slot and form (e.g. one Anthropic API key
  for another, or swapping a Claude, Codex, Antigravity, or GitHub credential)
  keeps the exact same `cwp1_` placeholder inside the sandbox while the front
  door and credential broker swap in the newly selected credential outside the
  box — an already-running `claude`, `codex`, `agy`, or `gh` process keeps
  working on its next request without starting a new process or terminal.
  Unsetting a slot leaves its old `cwp1_` refused with `403
  no_credential_selected`.
- **Live projection refresh inside `codewire-daemon`.** When a new epoch
  activates with updated managed clients, placeholders, or selection digest,
  `codewire-daemon` immediately:
  - binds each managed launch's projection request atomically to the active
    epoch's `projection_selection_sha256` (waiting across an epoch handover for
    hosted bridges with launch projection) and applies the active epoch's
    managed clients and placeholders to every subsequent managed launch (new
    terminal tabs, `cw exec`, `cw run`, and new Agent Chat sessions),
    converging `gh` configuration and requesting fresh application secret
    projections;
  - syncs managed home configuration (`~/.codex/config.toml`,
    `~/.claude/settings.json`, SSH `known_hosts`);
  - starts, wakes immediately, or stops and clears the managed login writers
    (Antigravity, Claude, Codex) as their slots are added, changed, or removed;
  - starts or stops the managed SSH agent ingress socket as the `ssh` slot is
    added or removed.
- **Local profiles and VMs.** Updating a local profile advances its
  `environment_access_bindings` to the new revision in the same SQLite
  transaction, replaces running local brokers onto the advanced revision of the
  same profile (preserving the slot's `cwp1_` placeholder for already-running
  processes, and keeping a broker serving when all slots are cleared so stale
  placeholders fail closed with `403 no_credential_selected` and later `set`
  edits still hot-sync), lets stopped or restarted local VMs boot directly on
  the advanced revision, reports the same `Applied to …` reach counts in
  `cw credentials --local --profile NAME set|unset`, and records an
  `access_profile_updated` audit line (profile, revision, slot before/after
  credential IDs, and reach counts; never a value) in `logs.noindex/brokers.log` (#6736,
  #6339).
- **Plain secret edits.** Adding, updating, renaming, or deleting plain
  organization, project, or user secrets takes effect on the next managed
  launch (new terminal tab or Agent Chat session) without restarting the
  sandbox; host-bound secrets keep their `#4003` first-bind invariant.

### Edit UX, direct-delivery confirmation, impact counts and audit (#6339)

Building on #6736 (live binding hot-sync and slot-only `cwp1_` placeholder
derivation), personal profile edits also enforce direct-delivery confirmation,
report where the edit applied, and write audit records:

- **Direct-delivery confirmation.** Moving a slot to a different directly
  delivered credential (a Codex ChatGPT or Claude sign-in) commits only when
  `UpdateAccessProfileRequest.direct_delivery_confirmation` lists exactly the
  environments selecting the profile computed in the edit's transaction under
  the profile lock. Without a confirmation, or with one that no longer matches,
  the service rolls back and answers `FAILED_PRECONDITION` with `ErrorInfo`
  reason `DIRECT_DELIVERY_CONFIRMATION_REQUIRED` and metadata `environments`
  (id, name and whether anyone besides the creator can open it; never a
  credential value). Both `cw credentials --cloud --profile NAME set` (asking
  or taking `--yes`) and the dashboard's profile-edit confirmation dialog
  (`Edit profile "<name>"`, `Reaches N environments`, `Others can open`) resend
  exactly the listed set. An edit away from a sign-in asks nothing.
- **What an edit reports.** `UpdateAccessProfileResponse.reach` reports how
  many running environments it applied to, how many apply at their next
  restart, and how many stopped ones pick it up when they start. Both the CLI
  (after `set` and `unset`) and the dashboard (after saving a profile) show the
  owner-approved line: `"Applied to 3 running environments. 2 stopped ones get
  it when they start, and 1 at its next restart."`
- **Audit.** Every committed edit writes one `access_profile.updated` row in
  `audit_logs` in the edit's transaction (profile, revision, changed slots by
  id and kind, reach counts, confirmation flags; never a value) and records
  per-Sandbox `sandbox_audit_events` (`credentials` `detached` / `attached`) on
  each running Sandbox where the edit applied live.

Design notes retained for reference (implemented across #6736, #6339/#6786 and #6798):

- **An environment follows its personal profile's current revision.** Saving a
  new revision of a personal profile atomically advances its environment
  bindings to that revision (revisions are still written and listed in
  `profile-revisions` as history), and live-unset provider hosts remain
  intercepted for the Pod's lifetime (#6798) so stale placeholders continue to
  be refused cleanly with `no_credential_selected`.
- **One placeholder per provider slot per environment.** For a provider
  slot of a personal profile, the placeholder's derivation (`cwp1_`, below) drops its profile
  revision and credential inputs. It is an HMAC over the environment and the
  slot only, under the same key. A host-bound secret's slot is not a profile
  slot and keeps its own derivation: the credential, its `binding_id` and
  its `binding_generation` (see [Host-bound application secrets](#host-bound-application-secrets-4003)). A running
  process therefore keeps a valid placeholder across any edit. The front
  door's swap resolves the slot's credential from the profile's current
  revision when each request arrives, not when the process launched.
- **What an edit does, per slot:**
  - *Another credential of the same kind and form* (one Anthropic API key
    for another, one GitHub connection for another): the next request swaps
    in the new credential.
  - *Slot cleared* (`unset`): the next request carrying that slot's
    placeholder is refused with `no_credential_selected`, which already
    exists for this case. Nothing is swapped in.
  - *Slot filled that the environment didn't carry at launch:* new launches
    get its placeholder, and so do processes after their next launch. A
    process started before the slot existed has no variable for it and
    isn't changed.
  - *The same slot in another form*, such as an Anthropic API key
    (`ANTHROPIC_AUTH_TOKEN`) replaced by a Claude sign-in
    (`CLAUDE_CODE_OAUTH_TOKEN`), or a hosted GitHub selection that changes
    the intercepted hosts: new launches get the new form at once. A request
    in the old form is refused with `no_credential_selected` until its
    process restarts, since the old form's variable no longer names a
    credential.
  - *Switching to or between Claude or Codex sign-ins:* direct delivery of
    real sign-in tokens is retired (#4002; [Direct delivery
    exceptions](#direct-delivery-exceptions) has no active rows). Every
    Claude or Codex sign-in stays behind the TLS front door with a
    placeholder-backed login file, so editing a slot to a sign-in or
    replacing one sign-in with another never delivers a real token into any
    selecting environment and follows the same-slot rules above.
- **When "next request" holds.** The lease's grant evaluation already reads
  the credential's generations on every request, so revocation and Reconnect
  apply at once (the table below). It also reads the profile's current
  revision id, one indexed read. An epoch's reused authority (`authority=reused`)
  and its value cache are keyed by that revision, so an edit is never served
  from a decision made before it. The epoch placeholder cache is keyed by
  environment and slot, and no edit invalidates it. A request whose lease was
  evaluated before the edit committed may finish on the old credential.
  Every request evaluated after the commit uses the new revision.
- **Who may edit.** This covers personal profiles. Only their owner edits
  them, with the same sign-in rules as binding a personal profile (below).
  An edit therefore needs no new consent: it changes only the owner's own
  environments that already selected the profile with that person's
  confirmation. An organization API key still can't read or edit a profile.
- **Organization profile edits (#6354).** See
  [Organization profile edits](#organization-profile-edits-6354) below for the
  owner/admin role gate, live reach, confirmation, and organization audit rules.

### Organization profile edits (#6354)

An organization credential profile (`Owner::Organization`) may be selected by
environments belonging to any member of that organization, so live edits follow
tighter authorization, confirmation, and audit rules than personal profiles:

- **Who may edit.** Only a current organization `owner` or `admin` (matching
  organization secrets), authenticated through an account session (never an
  organization API key). Non-members receive `NOT_FOUND`; regular organization
  members receive `PERMISSION_DENIED`.
- **Reach.** Saving a new revision of an organization profile atomically
  advances every `platform_environment_access_bindings` row selecting that
  profile in the organization, synchronizes live Pod-scoped
  `sandbox_workspace_bindings` and rotates credential bridge epochs, and
  reaches every running environment in the organization on its next request
  without a restart (stopped environments pick it up when they start).
- **Confirmation.** Whenever an organization profile edit reaches one or more
  selecting environments, it commits only when the request confirms the exact
  set of reached environment IDs computed inside the edit's transaction under
  the profile lock. Without confirmation, or when the reached set changed while
  confirming, the service rolls back and answers `FAILED_PRECONDITION` with
  `ErrorInfo` reason `ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED` and
  metadata `environments` (`id`, `name`, `shared`, `owner_id`, `owner_email`,
  `running`; never a credential value). Both the CLI (`--yes` skips; non-TTY
  without `--yes` refuses) and the dashboard confirmation dialog show how many
  running Sandboxes the edit reaches and whose they are (for example,
  `"Applies to 5 running Sandboxes: 3 of yours, 2 of alice@example.com"`), and
  resend the exact confirmed ID set.
- **Audit.** Every committed organization profile edit writes one
  `org.access_profile.updated` row in `audit_logs` inside the edit's
  transaction naming the editor (`user_id`), `org_id`, `profile_id`,
  `revision`, changed `slots` (credential ID and kind, never a value), `reach`,
  `reached_environments` (`id`, `name`, `owner_id`, `reached`),
  `affected_member_ids`, and confirmation flags. It also records per-Sandbox
  `sandbox_audit_events` (`credentials` `detached` / `attached`) on every
  running Sandbox where the edit applied live so each affected member sees it
  in that Sandbox's audit log (#6189).
- **Deleting a credential.** A credential the current revision of any
  profile selects can't be deleted, as a bound credential can't be today.
  Neither can one selected by a revision that an old-derivation binding
  still holds (below). One that only other older revisions name can be.
- **Audit.** Every profile edit writes one audit-log event: the profile, the
  slot, the credential before and after by id and kind (never a value), the
  actor, and how many running environments it reached. The dashboard shows
  each environment's profile and when that profile last changed.
- **Moving existing environments.** A binding made before this change keeps
  its old derivation and its pinned revision until its next restart, and its
  running agents keep working. An edit doesn't reach it: the edit counts it
  as "at next restart", never as "applied". The binding records which
  derivation it uses. A new bind, or a restart, moves it to the slot-only
  derivation and the profile's current revision. The old derivation is
  removed once no binding uses it.
- **What users see.** The CLI and the dashboard report where an edit applied,
  using the line above (`"Applied to N running environments. M stopped ones
  get it when they start, and K at their next restart."`).

A local VM does the same through its owner-local authority and its own front
door: its seed carries the slot-only placeholder, and updating a local profile
advances its `environment_access_bindings` to the new revision in the same
transaction (#6736).

### Who may bind a personal profile

Selecting a personal credential profile, or personal application secrets, at
create or update needs the person's own credential and the explicit personal
confirmation:
- **A sign-in**, a browser session or a `cw login` OAuth token, may confirm
  both. Its binding admits placeholder-backed agent login delivery
  (`codex-login` and `claude-login`; see
  [Direct delivery exceptions](#direct-delivery-exceptions) for the retired
  direct-delivery record and current placeholder login conditions).
- **A user token** from `cw auth token`, for a program acting as the person
  (#5688), confirms a personal profile with the same confirmation.
  - The binding records that a user token confirmed it, in
    `personal_owner_confirmed_by_user_token` and never
    `personal_owner_confirmed_by`. It does not admit agent login delivery
    (`codex-login` or `claude-login`): its credentials stay behind the front
    door, with only environment placeholders inside.
  - Each rebind records its own caller's confirmation. A sign-in that rebinds
    the selection admits placeholder login delivery, and a user token that
    rebinds it takes that away.
  - A server from before this rule reads only the sign-in column, so it
    finds no confirmation on a user token's binding and denies its personal
    grants.
  - A user token never confirms personal application secrets
    (`user_token_not_allowed`). They reach the workload as values, so only a
    sign-in may allow them.
- **Every API key** is refused (`require_account_credential`), and `cw` skips
  profiles when it signs in with one. A program signed in with an API key
  gets no managed credential.

Single-call SDK profile binding and client-side API-key refusals naming
`CODEWIRE_JWT_TOKEN` (`cw auth token`) follow
[AUTH-POLICY.md](AUTH-POLICY.md#user-tokens-and-the-cli).
Organization-owned credentials for keys are #5685.

## Runtime boundaries

Application-secret values reach a launch through one bounded, typed
launch-projection operation; there is no general value getter. Authorization
and source precedence are resolved before any material is fetched, and the
whole projection is delivered at the actual launcher for setup, install,
startup, ordinary workloads, exec, PTY and durable-session relaunch.

Resolved values must not enter ProjectSpec, Temporal inputs/results/history,
durable session.env, VM seeds, external argv or persistent launcher files. Use
the pinned sealed-box implementation for temporary recipient-bound payloads on
the authenticated channel. Bind environment operation, source identities,
recipient and deadline. Encryption does not replace sender authorization or
establish hardware attestation. Bound framing, allocation and actual exec size;
incomplete, denied, unavailable or oversized projections launch nothing.

Anything asked of the bridge after its epoch ended, before a successor is
admitted, waits for the successor for at most 10 s and never past its own
deadline, then is refused as unavailable (#6099): a launch projection, an HTTP
request from the loopback ingress or a front door, an agent login and an SSH
agent operation. Before the first admission only the startup launch waits,
within its own deadline; anything else is refused at once. An epoch ends on
every orchestration release, when the relay leader moves, and its successor
is admitted about a second later, so a launch or an agent's API call in that
gap is late instead of failed. It is sent once, on the epoch it waited for,
and the successor's host checks it as any other; nothing is replayed, and a
request already sent on the ended epoch still fails.

Provider credential lifecycle is not a launch fence. In a hosted Sandbox, a
selected credential whose refresh failed, or that was revoked or expired,
withholds only its own capability. Sessions, terminals and the environment
projection keep launching, and the other capabilities keep working. The
withheld capability reads no material; its HTTP route answers 403 with a fixed
explanation, such as `Codex needs Reconnect in Codewire Settings → Credentials.`
Reconnecting the same identity restores it on the next request, without a
restart or rebind. For the same reason, creating a Sandbox or editing its
sources with such a profile succeeds, with that capability unavailable.
`cw create --cloud` and `cw update --cloud` then print the same attention
block per withheld credential as a local VM's commands (below), with `--cloud`
in the fix, read from the profile revision the Sandbox pinned (#5594). That
read is best effort and bounded: when it fails, the command still succeeds and
prints nothing for it. A
selected credential that no longer exists still refuses the whole runtime:
bound credentials cannot be deleted, so that is integrity damage.
A local VM on a platform profile (a delegation, #4909) is admitted the same
way: a selected credential that was revoked, expired or needs reconnecting
withholds only its own capability. Its agent's login is refused and its
requests get `credential_needs_reconnect`, while the environment projection,
`cw exec` and every other capability keep working, even when every capability
is withheld. Each request checks the delegation again against its first
admission. The check passes if the two are equal, or if the only difference is
capabilities withheld since for those lifecycle reasons. Any other change still
refuses the whole delegation: its binding, profile or owner, or a capability
not granted at first. A capability withheld at any point in a delegation epoch
stays withheld for the rest of that epoch, so no running epoch ever regains it.
That set lives in the epoch's authority. The next epoch, which the local
authority opens before 600 seconds (above) or at the VM's next start, is
admitted afresh, so a reconnected credential reaches the running VM within
about 10 minutes. A fresh admission can grant only what the VM's pinned
selection names.

A local VM is the user's own machine, and the same holds there (#5545). A
profile credential that was revoked, expired or needs reconnecting withholds
only its own capability: `cw create --local`, `cw start --local` and
`cw update --local` with that profile succeed, its requests are refused as
they are while the VM runs, and every other capability keeps working. Each
of those commands prints an attention block on stderr per withheld credential,
for example `! Claude (sign-in) 'walk' in profile work is revoked`, then the
indented fix command: a sign-in is reconnected under its own name
(`cw credentials --local connect claude --name walk`), and any other
credential is replaced in the profile (`cw credentials --local --profile work
set SLOT NAME`). An expired one `has expired` and a failed one `needs
reconnecting`. Reconnecting the same credential restores it on the next
request, with no stop or start. A VM that selects a local profile has a
launch projection, so its broker runs from the start even when every
credential is withheld. The next request's ensure finds the providers grown
and the authority replaces that broker: it stops it, then starts one that
serves the reconnected provider too (#5615, #6614). The projection's
reserved keys come from the pinned profile revision's slots, whatever their
credentials' state, so a reconnect never changes them. Only that change replaces a running broker within a generation,
besides a network policy change (#4926): the set must only grow, every
provider it adds must be one the VM's pinned profile revision names, and
nothing else in the selection may differ. A set that shrinks or swaps a
provider is refused as before, and the running broker keeps serving. A
replacement that fails to start leaves no broker running. An SSH identity is
not one of a broker's providers: the authority's SSH agent decides each
signature from the credential as it is then. What
the VM set up at start keeps its form until the next
start: with its Anthropic slot withheld, Claude Code starts in its API-key
form, and starts in its sign-in form again after a start.

A withheld capability's request is answered as in a hosted Sandbox (#5593):
403 with `credential_revoked`, `credential_expired` or
`credential_needs_reconnect` (below). The body names the credential's
provider, and its `Fix:` line names `cw credentials --local list` for a
local VM. The local authority refuses that slot's lease with the reason, and
the lease channel carries it to the broker as metadata on the denial
(`codewire-credential-withheld`: `revoked`, `expired` or `needs_reconnect`),
never an id. A refresh of a withheld credential is refused as a plain
denial: its owner reconnects it. An SSH signature has no refusal body, so a
withheld SSH identity's request stays a denial, audited as one.

The credential service's broker evaluates a hosted Sandbox's authority once per
bridge epoch: one runtime authority resolve and the grant evaluation. The
epoch's leases reuse that decision for at most 60 seconds from the start of its
resolve, on a monotonic clock; the first lease after that evaluates again
inline, and concurrent leases wait for that one evaluation. A lease whose
decision aged while it read is admitted again by a young one before it releases
anything. Every lease of a granted slot rereads its credential's record, one
indexed statement by id and owner, and evaluates again once when that record is
missing, no longer active, expired or of another revocation generation than the
decision's grant; a material read that fails its version fence evaluates again
and retries once. Rotation, Reconnect, revocation and refresh all advance that
generation. A slot the decision refuses is answered from it without an
evaluation: one the profile does not select costs no read; one withheld for
Reconnect rereads only that credential's record and evaluates again once it is
usable; an ungranted GitHub slot rereads only the account's active connection
and evaluates again once it changed. So requests to an unselected slot cannot
force evaluations, and Reconnect still applies to the next request. A denied
evaluation installs nothing and clears the epoch's material cache. The decision
belongs to the epoch, holds no material and ends with it. Owner-local
delegation, Codex and Claude login delivery, SSH signing, OAuth refresh
admission and keep-alive, and environment projection keep their full per-call
checks.

What applies when, for a running hosted Sandbox:

| Change | Applies |
|---|---|
| Rotate or replace material, Reconnect, revoke, delete, an OAuth refresh | The next request |
| Organization membership or role, organization deletion, rebinding the running environment, personal-credential confirmation, environment state, Pod lineage | Within 60 seconds |
| The creator leaves or is removed from the organization, or their account is disabled | Within 60 seconds for every request (`credential_owner_departed`, `credential_owner_disabled`); a delivered Codex or Claude login is removed within 2 minutes |
| Switch to a different profile (#5798) | Live with no restart for a running Pod-scoped intercepted Sandbox that already has a credential bridge and keeps a projection selection: the next connection proxies newly selected hosts, removed hosts stop being intercepted (closing their open front-door connections and never swapping their old placeholders again), and new shells/launches receive the new placeholders while already-running programs keep what they read at start until those programs restart. Falls back to a restart when application secrets also change, when clearing a profile leaves no projection selection, when the Sandbox has no live intercepted Pod-scoped bridge, or when a newly selected slot collides with a declared environment variable |
| Edit the selected personal profile: change, add or clear a slot (#6736, #6339, #6798) | The next request; a slot added or a form changed reaches each process at its next launch |
| SSH key change or revocation | The next signature |
| Codex or Claude placeholder login delivery | Unchanged: every delivery runs full checks |

**A departed or disabled creator (#6406).** A hosted Sandbox's credential
authority is its creator's. When the creator leaves or is removed from the
Sandbox's organization, or their account is disabled, the Sandbox uses no
credential at all, the organization's included:
- Every request that carries one of its placeholders is refused, by name:
  `credential_owner_departed` for a departure and `credential_owner_disabled`
  for a disabled account. The broker counts each as a denial, not as the
  authority being unavailable.
- A delivered Codex or Claude login is a denied delivery, so it is removed
  within 2 minutes, as on any denial ([Direct delivery
  exceptions](#direct-delivery-exceptions)).
- Once the Sandbox's admitted epoch ends, within 10 minutes of the
  departure, or for a Sandbox started after it, the broker refuses each new
  epoch with the same name. The credential relay passes that refusal to the
  daemon in place of Open (`CredentialBridgeEpochRefused`). The daemon keeps
  it for 60 seconds, each refused retry renewing it, until an epoch is
  admitted again. While it holds, the daemon's own requests get the named
  403 and a login check is a denial, so a delivered login is still removed
  within 2 minutes. It reads any refusal but a 403 one it knows as a plain
  denial.
- The relay keeps the same refusal for the binding's front door, for the
  same 60 seconds, in its own process. A front-door session that finds no
  epoch to join on that process gets it in place of Open and ends. cw-egress
  keeps it as the daemon does, and opens the session again within its
  reopen backoff's cap (`BACKOFF_CAP`, 30 seconds, in
  `codewire-egress-node`'s `front_door_session.rs`), renewing it. Its
  requests on an intercepted host get the named 403 too, once its image
  carries this change (a cw-egress pin bump); until then, and on a process
  that holds no refusal, they get 503 `credential_unavailable`. Only the
  refusal's closed value crosses, and its body is the table's sentence.
- Organization owners and admins keep the Sandbox and its terminal, so they
  can recover work or stop it. Nothing of the creator's is reachable through
  it once the login is removed.
- The creator invited back, or their account enabled again, restores their
  credentials at the Sandbox's next credential epoch, within 10 minutes: a
  re-invite is a new membership, so a new authority, and an epoch admitted
  under the old one never takes it on: until that epoch ends, its requests
  get a plain 403 `denied`. The next login check after the new epoch delivers
  again.

The broker may also reuse a decrypted provider value within one platform
broker bridge epoch (hosted or owner-local delegation) for at most two minutes
from when it was read; a reuse never extends that. A reuse replaces only the
protected-material read (its database reads and the OpenBao Transit unwrap),
and only for exactly the credential record the lease admitted, generations
included: a hosted lease's reread record, or both record reads of a lease with
full checks. Revocation, replacement, refresh and Reconnect change those
generations, so they take effect on the next request. The cache belongs
to the epoch and ends with it. It holds at most eight values of at most 16 KiB
each; a larger value is read through every time. Only a lease that succeeded
fills it, and a value is dropped at its two-minute expiry even while the epoch
is idle. A failed lease drops its credential's value, and so does a committed
refresh; a runtime authority or grant denial clears the whole epoch cache; and
each grant evaluation drops values of credentials that no current grant names.
SSH signing, OAuth keep-alive refresh and the Codex and Claude logins always read through
the store, and the local placement broker keeps no cache. The service process
is not dumpable and has a zero core-file limit; the helpers it executes
(`ssh-agent`, `ssh-add`) are dumpable again after `exec` but
inherit the zero core-file limit. Proxied-request timing lines report `cache`
as `hit`, `miss` or `bypass`, and `authority` as `reused` (no resolve or grant
evaluation), `evaluated` or `none` (no lease). Every proxied
request crosses the workspace daemon's loopback ingress (stock Codex's proxy
provider), which holds one long-lived bridge epoch. The Kind credentials suite
proves the reuse on that path, that Reconnect and revocation reach that
connected epoch on the very next request, and that a membership change and a
rebind of the running environment reach it within 65 seconds.

Incident note: revoking the credential service's OpenBao access leaves up to
120 seconds of cached use in epochs that already read a value, and a material
row deleted outside the store, without a generation change, can likewise stay
usable for up to 120 seconds. Removing a member, changing a role or deleting
an organization reaches connected epochs within 60 seconds. Restarting the
credential-service pods ends every epoch, flushing every cache and decision at
once. Revoking or replacing a credential in Codewire still takes effect on the
next request.

A front-door stream joins an admitted hosted epoch; it is never a second way
in (#4001). Each admitted `CredentialBridge` response carries one
`x-codewire-credential-bridge-epoch-bin` header: 32 random bytes, unique to
that epoch, for the relay only. `FrontDoorBridge` admits a stream only when the
caller presents, in this order, the relay's own token and the epoch's workspace
authorization, exactly as for `CredentialBridge`, and then that handle. The
handle is looked up only among the live epochs of the binding the
authorization names and compared in constant time, so a handle is refused once
its epoch ends, as is another binding's or the same binding's previous one; a
handle grants nothing alone and is never logged. An epoch takes one front-door
stream at a time (a second gets `ALREADY_EXISTS`), which holds a slot of the
same stream budget until it ends. The stream runs on the epoch's broker as a
front-door entry, with that epoch's decision, material cache and single
refresh, and lists only the `front-door.v1` and `request-body-stream`
capabilities. It ends with its epoch; when it ends, the loopback session keeps
serving and the next front-door stream may join. It also ends once it has had
no request in flight, no open WebSocket or pending handshake, and nothing
received for 120 seconds (#4963), cleanly, as its front door closing would,
freeing its slot; cw-egress opens another on demand. Only the broker's runner
holds every in-flight request and open socket, so only it can tell. A request
in flight keeps the stream open within the request's own bounds, and an open
socket for as long as it is open. The loopback session never ends for
idleness, and neither does a local front door, which cannot open another
session. The relay opens them for `EgressService.FrontDoorSession`
("Front-door session through a relay" below).

Native authentication is ready before private checkout and install; the
environment becomes ready only after setup succeeds. Credential delivery uses
the environment operation's identity, cancellation, fencing and cleanup; there
is no separate secret generation.

Platform-to-local access uses an owner-authenticated delegation in the trusted
host process, bound to the exact platform sources, profile revision and local
environment operation. Both authorities are rechecked, and the delegation
expires and renews within the grant limits. Provider operations stay at the
platform broker; application values reach only the authorized launcher. There
is no Pod impersonation and no persistent copy of platform provider material.
The platform trusts authenticated host assertions about local VM identity;
this is not independent VM attestation.

### Revoking at the provider

Codewire's own revoke commits first. Only then is the provider asked, once,
and its answer is only reported: `cw` says a provider revoked something only
when it confirmed it (#4717). Nothing retries.

- **What can be asked:** a Codex (ChatGPT) sign-in, at OpenAI's RFC 7009
  endpoint, in both placements. A GitHub App connection's access token, in the
  platform only, because only the platform holds the App's secret. GitHub keeps
  the user's authorization of Codewire until they revoke it in GitHub's
  settings, and `cw` names that page. API keys and a pre-App raw GitHub token
  have no revocation Codewire can ask for: they stay valid at the provider
  until revoked there.
- **Platform:** the credential service reads the token, publishes the
  revoke, then asks, over one-route transports (`CodexTokenRevocation`,
  `GitHubAppTokenRevocation`) with an 8 s bound. The revoke response carries
  `provider_revocation`.
- **Local:** the credential authority makes no request. For an active Codex
  sign-in it starts one confined one-shot executor,
  `cw __local-provider-revocation-executor`, after the revoke has committed:
  - **How it starts:** confined as the repository executor is, with an empty
    environment, only its lease stream on FD 3, not dumpable, and a
    parent-death signal on Linux or the process-group drain on macOS. It
    checks that setup at entry.
  - **What it holds:** one lease, the revoked credential's ID and material
    generation (a revoked credential keeps its material until delete).
  - **Its value:** it opens no store. The authority reads that generation's
    entry and sends it once in the lease ("An executor's value", under
    "Children" below); a lease without one is NOT_READ.
  - **Its one route:** it asks OpenAI over a transport that admits only
    `CodexTokenRevocation`.
  - **What it reports:** only the outcome class and the HTTP status. The token
    is never sent back, printed or kept.
  - **Its bound:** the authority stops and reaps it within 20 s, whatever it
    reported, and an executor that never reports is NOT_READ. It needs no
    directory, because it writes nothing.
  - **A locked store:** on Linux, the authority's read of a locked Secret
    Service item asks the desktop to unlock it. The executor's lease waits for
    that, and if nobody unlocks it, the 20 s bound ends the run with NOT_READ.
  - **Older authorities:** the CLI asks only an authority that serves
    `AuthorityFeature::ProviderRevocation`. An older one revokes without
    asking, and `cw` says the provider wasn't asked.
- **A refresh in flight:** a refresh exchange may already have rotated the
  stored token, and OpenAI answers 200 about a token it no longer knows. The
  local authority reads the credential's refresh marker under the same
  connection hold as the revoke. If a refresh had started, no executor runs,
  and the answer is NOT_READ.
- **The synthetic transport:** under the non-shipping
  `local-broker-synthetic-smoke` feature, the executor answers in process. The
  release `cw` is built from `codewire-cli-bin`, which has no default features,
  with no `--features` (`scripts/ci/release/package-cw-release.sh`). Release
  admission refuses a `cw` built with the feature: `cw_release.py`'s
  `check_build_inputs` refuses a dep-info that lists the feature's module
  (#4986). A build with the feature never starts a browser for a sign-in:
  `cw credentials --local connect` prints the link with a note that the build
  answers it, and neither it nor its GitHub follow-up opens a page, so no
  provider page is loaded with the person's own cookies (#5592).

### Transparent provider routes

The Anthropic and OpenAI/Codex HTTP routes are transparent proxies to their
one pinned provider host (#2536). A stock client in
a Sandbox talks to Codewire's loopback ingress exactly as it would to the
provider, and every request under its managed base path is forwarded:

| Client | Managed base | Provider base |
|---|---|---|
| Claude Code (`ANTHROPIC_BASE_URL`) | `/_codewire/anthropic` | `https://api.anthropic.com` |
| OpenAI API key slot (`OPENAI_BASE_URL`) | `/_codewire/openai/v1` | `https://api.openai.com/v1` |
| Codex (its managed provider) | `/v1` | `https://api.openai.com/v1`, or `https://chatgpt.com/backend-api/codex` for a ChatGPT login |

These base-URL routes remain active only on non-intercepted environments
(pre-cutover hosted Sandboxes whose stored binding recorded
`interception = false`, and direct hosted Sandboxes when hosted egress is off).
On every intercepted environment (every local VM boot with a broker under
#3999–#4002, and every broker-mode hosted Sandbox under #4001–#4002), the TLS
front door replaces the agent base-URL routes (`ANTHROPIC_BASE_URL`,
`OPENAI_BASE_URL`, and Codex's managed loopback provider) so an agent talks to
its provider's real host. See [Invariants](#invariants).

Any `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE`, any path below the base
and any query pass through, with every header and the body byte for byte. The
broker changes only:

- the credential: the guest's own `authorization`, `x-api-key`, `cookie` and
  `proxy-authorization` are dropped and the selected credential is injected
  (plus `chatgpt-account-id` and `x-openai-fedramp` from a ChatGPT login, and
  the OAuth beta flag for a Claude subscription token);
- framing: `host`, `content-length` and hop-by-hop headers, which the transport
  sets;
- `accept-encoding`, fixed to `identity` so responses stay redactable.

Responses return every header except framing, hop-by-hop and `set-cookie`, and
every returned header value and body byte passes the injected credential's
redaction. So new provider features, endpoints, beta flags, request fields such
as Claude Code's `safeguards` and response fields such as `safeguard_results`
work without a broker change. Do not add per-feature paths or header lists.

What stays fixed: the pinned host and port, no redirects, a per-request lease
with the authority checks above, each route's one operation in grants
(`messages` on `anthropic-api`, `responses` on `openai-api`), and AV's 4 MiB
request limit, which is below Anthropic's own. The loopback routes carry no
WebSockets.

WebSockets cross only the TLS front door (#3999, #8472), on both local and
hosted/platform-delegated front-door sessions, and only on allowlisted
intercepted provider endpoints and host-bound credentials/secrets:
- Codex (`chatgpt.com`): `GET /backend-api/codex/responses`
- OpenAI API (`api.openai.com`): `GET /v1/responses`, `GET /v1/realtime`
- Anthropic (`api.anthropic.com`): `GET /v1/...` (never `platform.claude.com`)
- Gemini (`generativelanguage.googleapis.com`): `GET /ws/...`
- Antigravity (`daily-cloudcode-pa.sandbox.googleapis.com`, `cloudcode-pa.googleapis.com`): `GET /v1internal:...` (never token/userinfo hosts)
- Amp (`ampcode.com`): `GET /api/...`
- Kimi (`api.moonshot.ai`, `api.kimi.com`, `api.moonshot.cn`): `GET /v1/...`, `GET /coding/v1/...`
- Z.ai (`api.z.ai`, `open.bigmodel.cn`): `GET /api/...`
- Host-bound credentials and host-bound secrets (non-registry canonical hosts): `GET` on any safe path, dialled only at the admitted `destination_ip`

Any other upgrade (including token endpoints, GitHub, and OCI registries) is
refused before a lease. The swap rule and the route's response policy cover
the handshake: the placeholder is swapped for the leased credential (refusing
the `codewire-managed` stand-in on `api.openai.com` and cross-host bound
credential replays), a 401 on a Codex, Claude, or Antigravity sign-in is
refreshed and retried once under the same rule as a request's (#4974), and
the `101`'s headers pass the response policy without `set-cookie`. A `101`
that echoes the injected credential fails the upgrade. After the `101` the socket's bytes are neither read nor redacted, so a
credential the agent puts inside a frame reaches the provider as it is. While
a swapped socket is open the broker leases its credential again every 30
seconds; a refusal, a lease that does not answer within 5 seconds, another
credential or a newer revocation resets it. A refresh moves only the
credential's material generation, so an open socket survives it; a Reconnect
moves the revocation generation too and ends the credential's open sockets. A
front-door session holds at most 16 open sockets beside its 16 requests in
flight. Redaction matches
the credential's raw, JSON-escaped, percent and base64 forms; it does not decode
other encodings of a larger value, so a provider that reflected the credential
inside an opaque encoding would not be caught, in a header or in a body. GitHub
keeps its closed families and exact operations, since `git` and `gh` go through
its signer and executor.

### Agent host interception (#3999)

A local VM has a TLS front door outside the VM that terminates connections
to the agent hosts and swaps a per-environment placeholder for the credential
(Program #3997). It is on by default for every local VM boot that can
intercept (below). A boot that doesn't intercept is exactly as described
above.

- **Always on (#4002 L5).** Interception is unconditionally on for every local
  VM boot that can intercept; the temporary `egress-intercept` rollback file is
  retired. The supervisor evaluates each boot once and logs `egress_intercept`
  with its generation (and `skipped=...` when the boot has no broker or its
  authority predates boot secrets). A boot that doesn't intercept leaves the
  VM's state disk marked as uncleared, so the first boot that intercepts after
  it clears the disk first ("Clearing a local VM's state disk", #6277).
- **What a boot with it on does.** The runner binds the hosts the boot's
  selected credentials name (below) on 443 in the egress broker and carries
  the front door's CA certificate, never its key, to the guest in the seed.
  The front door makes the CA in its own memory for each boot,
  name-constrained to those hosts. A boot whose selection names no host
  binds nothing and starts no front door.
- **A host is proxied when something selected names it** (#5215). A
  credential declares the hosts it is for. A host is proxied
  in an environment exactly when something selected for that environment
  names it; every other host is ordinary traffic under the network policy,
  never through the front door. Today's credential kinds name fixed hosts:
  an Anthropic credential `api.anthropic.com`, and a Claude sign-in Claude's
  token host `platform.claude.com` as well; an OpenAI API key `api.openai.com`;
  a Codex sign-in `chatgpt.com`, the Codex names under it, and Codex's token
  host `auth.openai.com`; a GitHub connection GitHub's two hosts (`github.com`
  and `api.github.com`); a Gemini API key `generativelanguage.googleapis.com`;
  and an Antigravity sign-in `daily-cloudcode-pa.googleapis.com`,
  `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com` and
  `www.googleapis.com`. A host-bound application secret (#4003) names its own
  hosts under the same rule. The provider set is the
  union of the hosts the environment's managed-client selection names,
  `codewire_access::front_door_hosts` (#5463), which a local boot and a
  hosted Sandbox both read. "Your own key" is anything that is not a
  selected credential: an environment variable or application secret, a
  sign-in made inside the environment, or a key in a file. On a host
  nothing selected names, it reaches the host under the network policy.
- **When the set is decided.** At boot or Pod start from the initial
  selection, and updated in place on a live profile switch (#5798) or profile
  edit (#6736). On a hosted live profile switch (`cw update ENV --profile`),
  orchestration updates `sandbox_workspace_bindings` with the new selection's
  exact active/intercepted client set (`WorkspaceBindingClients::fixed`),
  rotates the credential bridge epoch so new launches receive the new
  placeholders and `codewire-credential-service` never swaps removed slots'
  placeholders again, and updates `cw-egress`'s assignment. `cw-egress` never
  mutates a pair's bindings in place; when a bound Pod's assignment carries a
  different set it ends the pair (closing open front-door connections to
  removed hosts) and the guest's redial starts a new pair with the new set
  (`supervisor/pod.rs`, `a_change_to_a_pairs_front_door_ends_the_pair`). So a
  removed host stops being proxied and becomes ordinary traffic under the
  network policy, while an added host is proxied from the next connection.
  When a live switch cannot apply in place (for example, application secrets
  also change, a Sandbox has no live intercepted Pod-scoped bridge, or
  clearing a profile leaves no projection selection), `cw update` falls back
  to the managed restart path. A hosted binding whose selection names no host
  gets an assignment with interception off, so its pair runs without a front
  door rather than failing closed; its trust frame and delivery still follow
  its stored decision.
- **The front door.** The runner starts it in `prepare()`, as its own process,
  confined (no new privileges, a deny-all Landlock domain and a seccomp
  floor it shares with the credential broker) before it makes the CA. Only
  the certificate leaves it. The egress broker hands it each connection to a
  bound host, and it serves those through this boot's credential broker,
  which pairs with it over a private socket before reporting ready. If it
  cannot start or pair, the start fails. The credential authority replaces
  the broker every 600 seconds with an overlapping successor, which pairs
  again and takes all new work while its predecessor finishes what it
  already has, so a broker replaced by its successor keeps interception.
  Only the runner's end, or the front door's exit, ends it for the boot. A
  boot that has no local credential broker, or whose running credential
  authority predates boot secrets, does not intercept, and the supervisor's
  log and `cw` say why (below). A boot whose credentials come from the
  platform never starts that way: where it would not intercept, its start is
  refused (#6280; see "A local VM on a platform profile" below).
  On macOS the front door is confined by Seatbelt's deny-all profile
  (#4916), and a boot whose credentials come from the platform intercepts
  there exactly as on Linux (#6191).
- **What `cw` shows (#4912).** The supervisor sends the boot's decision to
  its runner with the start, and the runner reports it while the boot runs.
  `cw --local info` shows it on its own line under the `Credentials` row
  that names the profile, and so do the results of `cw start`, `cw restart`
  and `cw create`.
  `--output json` carries it as `"interception": {"state", "reason"}`, the
  shape a hosted Sandbox will report too (#4001). A stopped VM, or a boot an
  older supervisor started, has none.
  - `intercepted`: `placeholders only: agents never hold your tokens`.
  - `not_intercepted` with `platform_credentials`: `no placeholders: they
    come from the platform`. Only a supervisor from before #6280 reports
    it, for a platform profile's boot against an authority that does not
    join the platform's front-door session (#4909); a current one refuses
    that start.
  - `not_intercepted` with `no_credentials`: `no placeholders: none are
    selected`.
  - `not_intercepted` with `nothing_to_intercept`: `no placeholders: none of
    its credentials is intercepted yet`. The runner reports it, never the
    supervisor: a boot told to intercept that runs no front door, because
    none of its selected credentials goes through one, as a GitHub-only
    selection whose boot gets no GitHub placeholder (a platform profile's,
    #4001). `intercepted` is reported only while the boot runs a front door
    (#5670).
  - `not_intercepted` with `credential_service_outdated`: `no placeholders:
    the local credential service that is running is from an earlier cw; stop
    your local VMs so cw replaces that service, then start this one`. That is
    the sentence #4926's refusal uses, from one constant.
  - `off` (retained on the wire for older supervisors): `no placeholders:
    interception is switched off`.
  - `lost`, once the front door has ended without a stop being asked for:
    `! agents can't reach their providers; restart the VM`, then
    `→ cw --local restart NAME` (#5216).
- **The pairing secret.** A broker pairs by presenting 32 random bytes the
  runner mints for the boot, held only in its memory, compared in constant
  time; the daemon token, which the guest knows, is refused. The supervisor
  asks the runner for it (`GetBootSecrets`, owner-only, the current
  generation of an intercepting boot only) at each broker ensure and passes
  it to the credential authority, which holds it in memory for the
  generation. The authority gives each broker it starts, successors
  included, its own socket on descriptor 4 carrying the secret; the broker
  makes it close-on-exec, reads it once before pairing or confinement, and
  closes it. It is never in the seed, a file, an argument, the environment,
  a log, or any answer's printed form. An authority restarted within the
  generation gets it again from the runner.
- **What the guest trusts.** PID 1 publishes the CA alone as
  `/run/codewire-host/egress-ca.pem` and sets `NODE_EXTRA_CA_CERTS` to it
  (Claude Code), unless the image or project sets that name; then it is kept
  and logged, and that tool's intercepted connections fail their TLS
  handshake. It also publishes `/run/codewire-host/ca-certificates.crt`, the
  image's own system bundle (read only from inside the image's root) followed
  by the CA. While the Codex or OpenAI client is selected,
  `CODEX_CA_CERTIFICATE` names that bundle, unless the image or project sets
  the name (kept and logged, as for Node). Codex ignores the Node variable, and the bundle serves whether
  Codex adds the file to its roots or replaces them with it. Without it, every
  intercepted Codex request fails its handshake (#5447). `REQUESTS_CA_BUNDLE`
  also names that bundle whenever a boot or hosted Sandbox has a front-door CA
  (#7611), unless the image, project, or command sets `REQUESTS_CA_BUNDLE`
  (kept and logged, as for Node): Python `requests` (and libraries built on it
  such as `boto3`, `huggingface_hub`, `pip`, and `poetry`) defaults to
  `certifi.where()` and ignores `SSL_CERT_DIR`. To keep post-boot
  `update-ca-certificates` working for Python `requests` as well as for tools
  using `SSL_CERT_DIR`, the workspace daemon dynamically refreshes the published
  bundle atomically (reading `etc/ssl/certs/ca-certificates.crt` strictly inside
  the workload root and appending the front-door CA) whenever the system bundle
  changes after boot — both via an inotify watch on `etc/ssl/certs` and
  synchronously before each process launch on writable trust mounts (on
  rootless `gvisor` Pods `/codewire/run/egress-trust` is read-only and
  `update-ca-certificates` cannot mutate `/etc/ssl/certs`). Only Git's
  GitHub-scoped setting below and `CODEX_CA_CERTIFICATE` also name the bundle.
  `SSL_CERT_FILE` is never set: it replaces a trust store for every tool, so a
  CA the user adds after boot would silently stop being trusted. The
  `SSL_CERT_DIR` below adds to the store instead.
  For Chromium and other NSS-backed browsers on Linux (which ignore
  `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, and `REQUESTS_CA_BUNDLE`), the hosted
  workspace daemon also synchronizes a single managed entry
  (`Codewire egress CA - <sha256-prefix>`, trust `C,,`) in
  `$HOME/.pki/nssdb` via `certutil` (`libnss3-tools` in the workspace image)
  at startup and after hibernate restore (#7894): replacing stale Codewire
  entries across restarts, removing them when a Sandbox boots without an
  egress CA, preserving user-managed NSS entries, and skipping cleanly if
  `certutil` is absent in a custom image.
  Nothing is mounted over the image's trust store and its layer is never
  written. A restored boot publishes from its own seed before the workspace
  thaws.
- **What `SSL_CERT_DIR` and Git trust.**
  - Whenever an intercepted boot or hosted Sandbox has a front-door CA, it
    publishes a single merged CA directory (`/run/codewire-host/egress-ca.d`
    locally; `/codewire/run/egress-trust/ca.d` hosted) holding:
    1. the front-door CA under its OpenSSL subject-hash name (`<hash>.0`, mode
       `0444`), and
    2. live symlinks to the image's `/etc/ssl/certs` file and symlink entries
       (read strictly inside the image root, shifting any entry colliding with
       `<hash>.0` to the next free `<hash>.<n>` slot, and always including a
       live `ca-certificates.crt -> /etc/ssl/certs/ca-certificates.crt`
       symlink so sidecar-published directories and post-boot
       `update-ca-certificates` see the workspace's live system bundle).
    It sets `SSL_CERT_DIR` to that single directory path — never a
    colon-separated list — because while OpenSSL, Go, and `uv` split
    `SSL_CERT_DIR` on `:`, `openssl-probe` and older `rustls-native-certs`
    (such as `fj`) treat `SSL_CERT_DIR` as a single path, hit `ENOENT`, and
    fall back to `/etc/ssl/certs` without the front-door CA (#7610). OpenSSL,
    `curl`, Python, Go (`gh`, `agy`), and Rust (`fj`, `rustls-native-certs`)
    all trust both the image's roots and the front-door CA without ever
    setting `SSL_CERT_FILE` or mounting over `/etc/ssl/certs`, so a root added
    by `update-ca-certificates` after boot is still trusted through OpenSSL's
    default bundle and the live `ca-certificates.crt` symlink. This covers
    host-bound application secrets (#4003) as well as intercepted provider
    hosts.
  - Only while GitHub's hosts are bound, Git also gets
    `http.https://github.com/.sslCAInfo` naming the bundle, in the same
    `GIT_CONFIG_*` list as its credential helper. The setting applies to
    `https://github.com/` URLs only, so no other host's trust changes. Git's
    TLS library on the image reads one bundle file, which is why it gets the
    whole bundle and not the CA alone.
  - Whenever GitHub's hosts or a host-bound Git Basic credential are bound
    with a front-door CA, the guest also defaults
    `CARGO_NET_GIT_FETCH_WITH_CLI=true` unless the image or project already
    sets it. Cargo's embedded `libgit2` ignores both `GIT_CONFIG_*` `sslCAInfo`
    and Git credential helpers, so routing Git fetches through the `git` CLI
    lets Cargo resolve HTTPS Git dependencies without replacing any global CA
    bundle.
  - What limits the CA differs by placement:
    - in a local VM, the CA is name-constrained to the bound hosts, and only
      the front door holds its key;
    - in a hosted Sandbox, the Pod's CA permits no DNS subtree, and the
      credential service holds its key. The limit is the signer's binding
      record: leaves are issued only for the binding's hosts, and `cw-egress`
      serves only those names.

    On both, the key never enters the guest.
  - An `SSL_CERT_DIR` that the image or project already sets is kept and
    logged, as for Node; then clients that rely on it fail their TLS handshake
    against intercepted hosts. Git's setting arrives as `GIT_CONFIG_*`
    entries, which override every Git config file, so the image's and the
    project's Git configuration never replace it. Git reads `GIT_SSL_CAINFO`
    after its configuration, so one the image or project sets does replace it;
    the boot log names it, and Git's intercepted connections fail their TLS
    handshake.
- **The agent's login.** A broker paired with the boot's front door seals
  Claude's, Codex's and Antigravity's logins with this environment's
  placeholders, never the sign-in's real tokens. Any broker not paired with a
  front door — whether the front door could not pair, the local VM started with
  `egress-intercept` set to `off`, or a platform delegation declared no front
  door — refuses every agent login before any lease (`front_door_not_paired`),
  and the daemon removes any earlier Codewire-owned login file (#4002).
- **GitHub's two hosts.** The front door, the bridge and the broker serve
  `github.com` and `api.github.com` whole, so that Git and `gh` use GitHub's
  own names. A boot binds them when its profile has a GitHub connection
  (`front_door_hosts`, #5463), and then hands Git and `gh` the GitHub
  placeholder and trust in the boot's CA (below). Built and on
  (`GITHUB_INTERCEPTED`, #4001): the placeholder's delivery in a local VM's
  seed and in a hosted epoch's Open, the projection's call and the trust on
  both placements, and the hosted leaves and 401 challenge. A boot or epoch
  that gets no GitHub placeholder binds neither host, and Git and `gh` keep
  their loopback route. A local VM on a platform profile gets its GitHub
  placeholder from the platform ("Its seed placeholders", below).
  The broker's rule for a request to either host, in order:
  1. The environment's network policy must allow GitHub's hosts by rule, or
     nothing is sent, with or without a credential (#4926). Today that is
     the answer the broker is started with; the egress broker's signed
     decision for the connection replaces it.
  2. A placeholder beside another credential is refused
     (`credential_conflict`).
  3. A request with no placeholder-shaped value is forwarded as it was sent,
     on any path, with no lease: an anonymous clone and the user's own token
     work as theirs. Its destination check is its own (the two hosts, HTTPS,
     443, the six plain methods); a request that carries leased material
     keeps the route's exact check.
  4. A placeholder-shaped value on a request outside the route's grammar
     (Git fetch and push, and the API operations the route grants) is
     refused without a lease (`placeholder_outside_route`), whoever's
     placeholder it looks like. Git LFS is one such request.
  5. On the grammar, this environment's placeholder is served exactly as the
     loopback route serves it, and any other value is forwarded untouched.

  The path and query reach GitHub byte for byte. A forwarded body streams
  whatever its size; a Git request given the credential streams as on the
  loopback route; an API request given the credential keeps the 4 MiB bound
  and is answered 413 above it.

### Per-environment placeholders

When a local VM's agent hosts go through the TLS front door, which is always on
for boots with a broker (see [Agent host interception](#agent-host-interception-3999)),
the guest holds a per-environment placeholder for each credential in place of
the fixed `codewire-managed`. Before such a boot starts, the supervisor asks the
authority for the placeholder of the selected Anthropic form (an API key or a
subscription token; the sign-in form's comes with its login), of the `github`
slot when GitHub's hosts are bound, of the `gemini` slot when a Gemini API key
is selected, and of the `openai` slot when an OpenAI API key is selected. The
runner carries them to the guest in the seed beside the CA, one entry per slot.
GitHub's entry needs seed format 12, Gemini's entry needs seed format 13, and
OpenAI's entry needs seed format 14 (`MAX_EGRESS_CA_DER_BYTES` reduced by 49
bytes from 3035 to 2986). A format 11 guest init refuses a slot
it doesn't know, so this is a guest ABI change: a stopped VM on older boot
assets moves onto the installed runtime at its next start, and its earlier VM
checkpoints become unrestorable, as `CLI-ORCHESTRATION.md` describes for any
guest ABI change. Guest
init gives it to the workspace's own processes and to the guest daemon, which
projects it to every session and managed agent. A boot without interception
carries none. A boot whose credentials come from the platform gets them from
the platform, derived under its owner's local root ("Its seed placeholders"
below).

- **The value.** `cwp1_` and 43 base64url characters, an HMAC-SHA256 over the
  environment and the capability slot (`codewire.credential-placeholder/v2\0`),
  under a key the credential authority keeps in its protected store. It is
  derived and never stored. No environment can read the key, so an environment
  cannot compute another environment's placeholder. A placeholder grants
  nothing by itself; it only names, to that environment's own broker, the
  capability slot whose currently selected credential it stands for.
- **What changes it.** Only the environment (and its key) or the capability
  slot. Neither the VM generation, the binding's profile revision, nor the
  selected credential ID changes it (#6736). A VM checkpoint restored in place
  or a live profile edit that swaps one credential for another in the same slot
  keeps the exact same placeholder inside the environment so already-running
  agents keep working while the front door swaps in the new credential outside
  the box. A fork is another environment and gets new placeholders.
- **Who can ask for one.** The authority's
  `GetEnvironmentCredentialPlaceholders` call returns, for each requested
  slot the environment's selected binding grants, the placeholder that
  generation's leases carry. A slot withheld only by its credential's
  lifecycle (revoked, expired or needing reconnect, #5545) gets the
  placeholder its leases carry once that credential is reconnected in place,
  so a boot that starts while it is withheld still starts (#6600). Until the
  reconnect its leases stay refused with the reason, and the call reads no
  credential material for it. It returns none for a slot the binding doesn't
  select or authorize, and none for an SSH key, withheld or not. It refuses a
  binding that is no longer the environment's and a selection whose
  credential is missing or doesn't match, and logs nothing. It is served on
  the authority's owner-only socket, and the local supervisor is its caller.
- **What the guest gets.** With interception on, the Anthropic projection
  carries no `ANTHROPIC_BASE_URL`, so Claude Code talks to the real
  `api.anthropic.com` through the front door. `ANTHROPIC_AUTH_TOKEN` (API key)
  or `CLAUDE_CODE_OAUTH_TOKEN` (subscription token) carries the placeholder
  with its `sk-ant-oat01-` provider prefix (`sk-ant-oat01-cwp1_…`, 61
  characters, #5159); the sign-in form projects no variable and carries
  `sk-ant-oat01-cwp1_…` in its delivered login and refresh answers.
  `ANTHROPIC_API_KEY` is never set by Codewire (its shape is
  `sk-ant-api03-cwp1_…`), because the swap rule refuses a placeholder sent
  beside a second credential header. The broker recognises Anthropic
  placeholders by whole-value exact length and charset (`sk-ant-oat01-cwp1_…`
  or `sk-ant-api03-cwp1_…`, plus bare `cwp1_…` for one release during the
  changeover from earlier releases), never by "starts with". Because prefixed
  placeholders carry Anthropic's real token prefix, secret scanners will flag
  a committed placeholder, GitHub push protection may block a push containing
  one, and partner scanning may report it to Anthropic; all are harmless,
  since a placeholder works only through its environment's own front door.
  Without interception, the projection is exactly the one above.
- **What OpenAI and Codex get (#4002).** With interception on, the OpenAI
  projection drops `OPENAI_BASE_URL` and sets `OPENAI_API_KEY` to the `openai`
  slot's per-environment placeholder (`cwp1_…`), or removes `OPENAI_API_KEY`
  when no placeholder is carried so the fixed `codewire-managed` stand-in never
  reaches `api.openai.com`. On `api.openai.com`, the broker swaps the
  environment's placeholder for the leased OpenAI API key and redacts the
  reply, refuses the fixed stand-in (`selected_credential_only`), and handles
  non-placeholder requests under the untouched-forward rule. Codex's `config.toml`
  projection retires the loopback managed provider (`codewire_openai` /
  `codewire_openai_api`), keeping only `sandbox_mode = "danger-full-access"`
  (with the managed header on hosted placement) so Codex talks directly to
  `chatgpt.com` or `api.openai.com` through the front door.
- **What Git and `gh` get.** When a boot binds `github.com` and
  `api.github.com`, the GitHub projection sends nothing to the loopback
  ingress, so `git remote -v` prints an HTTPS remote as written. Git prints
  a rewritten form after its rewrite, so a `git://` remote, and an SSH-form
  remote on a profile without a key, print as `https://github.com/…`; the
  stored URL stays as written:
  - no rewrite names the managed route. An HTTPS remote goes to GitHub as it
    is. On a profile without an SSH key the `git://` and the two SSH forms
    are rewritten to `https://github.com/`; with a key, the SSH forms keep
    the key and only `git://` is rewritten;
  - Git's credential helper for `https://github.com`, and for no other
    host, answers `x-access-token` and the placeholder; a helper configured
    earlier for that URL is cleared first;
  - `GH_TOKEN` is the placeholder, and `gh`'s generated configuration names
    no socket. If the user sets `GH_HOST`, `gh` sends the placeholder to
    that host instead. That gives the host nothing: a placeholder is not a
    credential, and only this environment's own front door and broker
    exchange it for one.

  - the trust above: `http.https://github.com/.sslCAInfo` and `SSL_CERT_DIR`.

  The placeholder is the plain `cwp1_` form: GitHub has no provider prefix
  to keep. Without a placeholder neither the helper nor `GH_TOKEN` is
  projected, so the fixed `codewire-managed` never reaches the real host.
  `ManagedCredentialClientProjection::intercepted_github` builds this, and
  the intercepted projection calls it when GitHub's hosts are bound, for
  sessions, managed agents and `gh`'s generated configuration alike.

- **Hosted (#4001).** The same derivation, under one key per environment in
  `platform_placeholder_keys`:
  - Created by the credential service on that environment's first lease while
    hosted placeholders are on. **Kept until the environment is destroyed:**
    orchestration's destroy statement deletes the row in the transaction that
    marks the environment destroyed, joined to that statement's own target. So
    only an environment that statement marks destroyed, with no live binding
    and no active dispatch, loses its key, and no other environment's key is
    touched. The broker has no `DELETE`. A lease already in the credential
    service when the destroy commits can still insert the key once more,
    because the environment's row outlives its destroy; nothing reads that
    row, and the foreign key's cascade removes it with the environment's row.
  - Sealed like credential material: a DEK wrapped by the credential-material
    KEK, scoped to the environment's organization.
    The envelope's associated data names the environment, so a sealed key
    copied into another environment's row does not open.
  - Two first uses that race insert with `ON CONFLICT (environment_id) DO
    NOTHING`, and each then uses the stored row, never a key that lost.
  - `codewire_credential_broker` has `SELECT` and `INSERT` on the table and
    nothing else, and the migration revokes everything from `PUBLIC`. What is
    checked here: the Kind grants check refuses the broker `UPDATE`, `DELETE`,
    `TRUNCATE` and references on it, and with placeholders on the credential
    service refuses to start unless its login holds both `SELECT` and
    `INSERT`. Dev's and Production's grants and their audit are infra's
    credential database grants (#4001 step M).
  - **A key never changes.** Placeholders rotate through the derivation's
    inputs, not the key. A key thought compromised is deleted and created again
    by an operator with the schema owner's role, which changes every
    placeholder of that environment; a stale placeholder then matches nothing
    and fails closed. No helper does this yet: it is to come under #4001.
    Until the new placeholder is delivered again, the running environment's
    agents hold one that matches nothing.
  - A lease that derives a placeholder reads and opens the key itself and
    drops it once the placeholder is derived. Its bridge epoch keeps the
    derived placeholder, which is not secret, in its epoch placeholder cache
    (`EpochPlaceholders`): scoped to that epoch, holding derived values only,
    keyed by exactly the derivation's inputs (so a rebind within the epoch
    derives again), and deciding no admission. Later leases of that epoch read
    no key. Nothing keeps a key, in a process or across leases (see
    [Invariants](#invariants)).
  - A key that cannot be read or created marks the lease's placeholder
    failed. A placeholder never decides admission, but the front door's swap
    refuses a request whose lease failed, whatever value it presents, since it
    can tell neither this environment's placeholder nor a foreign one; the
    failure is never remembered, so each request reads the key again until it
    can. It is logged at warn with the environment and one closed reason
    (`NotFound`, `ProviderUnavailable` or `CorruptRecord`), and labels the
    request's timing line (`placeholder`), never with the row or a provider's
    error.
  - Always enabled in the credential service (#4002): every hosted epoch's
    leases carry their environment's placeholders, and startup refuses to run
    unless the credential service's database login holds `SELECT` and `INSERT`
    on `platform_placeholder_keys` and `CREDENTIAL_SANDBOX_NAMESPACE` is set.
    An owner-local epoch's leases carry a placeholder only when its delegation
    declared a front door, under the owner-local key below.

- **A local VM on a platform profile (#4909, #6191).** It has no row in
  `environments`, so it has no hosted key. Its leases derive under a key
  taken from its owner's local placeholder root:
  - **One root per user**, in `platform_local_placeholder_roots`: 32 random
    bytes, sealed like credential material. Its DEK is wrapped by the
    credential-material KEK and scoped to the user, and the envelope's
    associated data names both the user and the purpose
    (`platform_local_placeholder_root/v1`), so a root copied into another
    user's row does not open. The credential service creates it on that
    user's first delegation lease that needs a placeholder, with
    `ON CONFLICT (user_id) DO NOTHING`, and each first use then opens the
    stored row. It is kept until the user is deleted: the foreign key to
    `users(id)` cascades.
  - **A local VM's key** is RFC 5869 HKDF-SHA256 Expand of one 32-byte
    block. The root is the pseudorandom key (it is 32 uniformly random bytes,
    so there is no Extract step). The info is the bytes
    `codewire local placeholder key v1`, one zero byte, and the environment
    ID's UTF-8 bytes, as the admitted session names it, never re-formatted;
    an ID can contain no zero byte. The user and the
    environment are the delegation's admitted session's, never a frame's.
    The key is derived for one lease and dropped like a hosted key, and
    nothing is stored per local VM, so a removed VM leaves nothing behind.
  - **Owners never share a key.** Another user who names the same
    environment ID derives under their own root, and a hosted environment's
    key is read only for a hosted epoch, so neither kind can reach the
    other's placeholders.
  - **A root never changes, and there is no rotation path.** Replacing one
    would change every placeholder of that user's local VMs, and would be a
    reviewed admin command. None exists.
  - `codewire_credential_broker` has `SELECT` and `INSERT` on the table and
    nothing else, and the migration revokes everything from `PUBLIC`. The
    Kind grants check refuses the broker `UPDATE`, `DELETE`, `TRUNCATE` and
    references on it. The service does not refuse to start without the
    grant: without it, only a delegation's lease is marked failed, and is
    logged as for a hosted key.
  - **Its seed placeholders (#4001, #6270).** Such a boot needs the
    placeholders of its variable forms (the `github` slot, and an Anthropic
    API key or subscription token) in its seed before it starts, but its
    delegation epoch opens only after boot, and the local authority holds
    no grant for a platform binding. So the local authority's
    `GetEnvironmentCredentialPlaceholders` forwards a platform binding to the
    platform's `CredentialDelegationService.EnvironmentCredentialPlaceholders`.
    That is one unary call, with an owner-OAuth client built for it from the
    saved owner login and the binding, as the platform connector's GitHub
    check already does; no delegation needs to exist. A local binding is
    answered locally, as before. The platform's rules, in order:
    1. **Who asks:** only the owner's OAuth token, like the rest of the
       service; an organization API key is refused. The user is the token's,
       never a request field.
    2. **What it checks:** everything a delegation's admission checks for
       the same boot: the current owner, organization membership, the
       selected profile at the request's revision, the environment
       generation and the selection digest (`selection_sha256`), all before
       any key is read. A seed is never answered for a selection the boot's
       delegation would refuse. A failed check refuses the call, the same
       way for each reason.
    3. **What it answers:** for each requested slot the profile grants, the
       placeholder a delegation lease of that boot would carry: derived
       under this owner's local key for the request's environment ID, from
       the same inputs as the lease (environment and slot). The environment ID
       must be a UUID already in canonical
       form (lowercase, hyphenated, not nil), the form a delegation's Ready
       must carry, or the call is refused. The key is derived from the
       parsed UUID's canonical string, never the request's raw bytes, so a
       seed value always equals the lease's; a test holds the two equal. The
       local authority sends the same ID the boot's bridge Ready will carry.
       A slot the profile doesn't grant is left out. A key that can't be read or created refuses the call
       (`UNAVAILABLE`). The environment ID comes from the request, which is
       safe because every value is an HMAC under the caller's own root:
       naming any ID yields only that owner's own derivation, never another
       owner's (cw-security, 2026-11-24, #4001).
    4. **Bounds:** at most 16 slots, each one of the closed set a profile can
       select, or the call is refused. At most 30 calls per user per minute
       on each credential service replica; beyond that,
       `RESOURCE_EXHAUSTED`. It bounds only reads of the caller's own root,
       so a per-replica count is enough (cw-security, 2026-11-24, #4001).
    5. **Nothing is printed:** no placeholder value appears in a log, an
       error or a metric. Each call writes one log line with a fixed event
       and its outcome, which is how calls are counted.

    The local authority sends the binding's own `selection_sha256`, the
    bytes its delegation's Open sends, so the recheck compares like with
    like. The call has a 10-second deadline, its 5-second connect included,
    inside the boot's start budget.

    The supervisor reads the answer as it reads a local one. A missing
    `github` placeholder (no GitHub grant) leaves GitHub's hosts unbound. An
    answer without the placeholder for an Anthropic API key or subscription
    token refuses the start as it does locally, with
    `create_access_unavailable` (`access_unavailable` on a start).
    Interception stays on: a platform boot never starts without it for want
    of a seed placeholder (decision recorded on #6270).

    When the call itself fails, the start is refused with the named error
    `platform_placeholders_unavailable`, its status code, and the step to
    take:
    - an expired owner login: `cw login`;
    - `RESOURCE_EXHAUSTED`: wait a minute and start again;
    - `PERMISSION_DENIED`: the platform refused this VM's credential
      profile; check the profile, then start again;
    - `UNAVAILABLE`, the deadline or a transport error: start again once
      the platform is reachable.

    An authority older than this forwarding, which states it as an
    `AuthorityFeature`, is not asked. Such a boot's start is refused with
    the named error `platform_placeholders_unsupported` and the step that
    `credential_service_outdated` gives: the local credential service that
    is running is from an earlier cw; stop your local VMs so cw replaces
    that service, then start this one. An older service keeps serving
    until a boot finds no local VM running. A refusal is logged with its
    reason and status, and counted. No VM is created or started.
    The seed call and every delegation epoch of one boot name the same
    binding revision, and a delegation is admitted only at the exact
    revision it names, so the seed's placeholder is the one every lease of
    that boot carries. A profile change never gives a running VM a
    mismatched placeholder. It takes effect at the VM's next start, when
    the seed call and the delegation both name the new revision. A revision
    the platform no longer admits refuses the seed call, and so the start,
    as above, and the delegation, as it does today.

### Host-bound application secrets (#4003)

An application secret can be bound to the hosts it is sent to. A bound
secret reaches the environment as a per-environment placeholder under its
own name. The app sends it as it would send the value, and the front door
swaps in the real value only on a request to one of the secret's hosts, in
the header the binding names. A secret with no hosts is plain and is
projected exactly as [Application secrets](#application-secrets) describes.
Host-bound secrets are enabled by default in the CLI and local store
(`codewire_access::HOST_BOUND_SECRETS = true`, #6794, along with the dashboard
binding UI), and enabled per hosted deployment via
`CODEWIRE_HOST_BOUND_SECRETS_ENABLED=true` (off by default in orchestration, on
in Dev, off in Production). The journey is
[`docs/journeys/host-bound-secrets.md`](../journeys/host-bound-secrets.md).

It reuses the `bound` credential kind's binding, swap, refusals and
redaction (#5043, `private-docs: designs/2026-11-22-host-bound-credentials.md`),
the front door and `cw-egress`, and the credential service. It adds no proxy
and no second list. Host and header validation, the presentation forms and
the swap are one module that both kinds call.

**The binding.** A personal, organization or project secret may carry:

| Field | Rule |
| --- | --- |
| `hosts` | 1 to 16 exact DNS names, port 443 only. No wildcards, IP addresses, single-label names, or names under `localhost`, `local`, `internal`, `arpa`, `cluster.local` or `svc`. None of the hosts a built-in credential names (`codewire_access::FRONT_DOOR_HOSTS` and `chatgpt.com`'s suffix), and none of the deployment's own names (below). Lowercased and stored in canonical form; a trailing dot or an IDN look-alike is refused, never normalised into a match. |
| `presentation` | `header` (default), `basic` or `basic-user`. |
| `header` | `header` only. `Authorization` by default; one name, or two for a client that sends a key in both. Refused: `Host`, `Cookie`, `Set-Cookie`, `Content-Length`, `Content-Type`, `Content-Encoding`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Via`, `Max-Forwards`, `Early-Data`, `Forwarded`, every `X-Forwarded-*`, every `Proxy-*`, `Origin`, `Referer`, `User-Agent`, `X-Request-Id`, `Traceparent`, `Tracestate`, every `Codewire-*`, any HTTP/2 pseudo-header (a name beginning `:`), and any name that isn't an RFC 9110 token. Matched without regard to case. |
| `scheme` | `header` only. The word before the value: `Bearer` by default, or one ASCII token such as `token` or `ApiKey`, or none (the header is the value alone). |
| `prefix` | Optional. At most 16 characters of `[A-Za-z0-9_-]`, put before the placeholder for a client that checks a key's shape, such as `sk_`. It may not contain `cwp1_`. |
| `username` | `basic` only. The fixed user name the real request carries, not secret. |

`basic` sends `username:value` for a request whose `Authorization: Basic`
password is the placeholder, which is how Git over HTTPS and many APIs take
a token. `basic-user` sends `value:` for a request whose Basic user name is
the placeholder and whose password is empty, as some payment APIs take keys;
a `basic-user` value containing `:` is refused when it is set.

**The deployment's own names.** A binding may never name a host the
platform itself serves: the Sandbox gateway's names (such as
`openbao.sandbox.<domain>`), the platform's identity issuer, its image
registries, its forge, and every other name the deployment's configuration
gives its own services. They are one list, built from that configuration
and from `codewire_access::FRONT_DOOR_HOSTS`, in the module that validates
bindings for both this and the `bound` credential kind. The secret store
checks it when a binding is set and orchestration again at a hosted Pod's
first bind, so a name the deployment adds later refuses an existing binding
at the next bind (`bound_host_reserved`, naming the host and the key, which
ends the waiting create as the other first-bind refusals do), never serving
it. Orchestration
builds the list from its own front-end and preview names and the setting
`CODEWIRE_BOUND_HOST_RESERVED_NAMES` (exact names and `*.suffix` entries),
which each deployment's configuration fills. A `*.suffix` entry reserves the
suffix itself and every name under it. The front-end and preview names miss
the identity issuer, the registries, OpenBao and the forge, so a hosted
orchestration that serves bound secrets refuses to start while the setting
is unset, naming it; Dev's and Production's configuration fill it in the
delivery that turns bound secrets on. A local store has no deployment, so
it reserves the provider hosts only.

The value of a bound secret is printable ASCII, at most 8 KiB. The key
name is the variable name, as for every secret. Out of scope: values used
inside the app, such as a database password or a signing key. They stay
plain.

**Who binds.** Whoever may set the secret today: its user for a personal
secret, an organization owner or admin for an organization or project
secret (`require_manage_role`, `require_manage`). The binding is the user's
own statement. Codewire never infers one from a key's name or value, and
never adopts a header it sees a placeholder in.

**Re-entering the value.** Updating a secret's host binding, header name,
prefix/scheme, placeholder prefix, or binding an existing plain secret keeps
its stored value untouched when the value is omitted. Only changes that could
expose a previously host-bound value still need the value entered again in the
same request:

- removing the last host (making a bound secret plain), so an editor of a
  shared secret can't read a bound secret in an environment;
- changing a bound secret's key name or scope, if `set` or a move ever
  allows it, since that changes its slot.

A bound secret can't be renamed: a rename changes its slot and carries no
value, so it is refused (`secret_bound_rename`) with the step to take instead,
setting the new key with the value and deleting the old one. The dashboard
offers no Rename on a bound key.

**Refusals when setting a secret.** Each is a 400 that changes nothing, with
a stable code and a sentence that names what the person gave:
`secret_value_required` (a change above that needs the value),
`bound_host_provider` (a host a built-in credential names),
`bound_host_reserved` (one of the deployment's own names),
`secret_binding_invalid` (any other host, header, scheme, prefix, preset or
value rule), and `secret_bound_rename`. An empty value for a plain secret
is refused as it always has been. A hosted deployment refuses bindings with
`secret_binding_unavailable` unless `CODEWIRE_HOST_BOUND_SECRETS_ENABLED=true`
turns it on (with `CODEWIRE_BOUND_HOST_RESERVED_NAMES` set; off by default in
orchestration, on in Dev, off in Production; docs/CONFIGURATION.md,
"Host-bound secrets"); plain secrets behave exactly as before.

**The record.** A bound secret's record gains a `binding_id`, made when it
is first bound and kept until the secret is deleted, and a
`binding_generation`, which every change to the presentation, header,
scheme, user name or prefix, and every change between plain and bound,
moves. Changing hosts does not move it. Setting a new value with the same
binding moves neither. Deleting and setting the key again makes a new
`binding_id`.

**The placeholder.** `<prefix>cwp1_` and 43 base64url characters: an
HMAC under its own domain, so it never equals a credential's
[per-environment placeholder](#per-environment-placeholders), keyed by the
environment's application-secret key (below). The inputs:

- the environment;
- the slot, `secret/<kind>/<collection id>/<key>`. The kind is the kind of
  set that stores the key: `project`, `project-environment` (#6314),
  `organization`, `user`, or `local`
  for a local VM's personal secrets. The collection ID is that set's stable
  opaque ID, never a name, in one spelling per kind:
  - a project's or project environment's UUID, lowercase and hyphenated;
  - an organization's or a user's ID as stored, 32 lowercase hex digits;
  - for `local`, the ID the local authority already keeps, 32 lowercase hex
    digits. A reset of the authority gives a new ID and new placeholders,
    which fails closed.

  A set whose stored ID isn't its kind's spelling has no slot: binding one
  of its secrets is refused (`secret_binding_unavailable`), and a secret
  already bound there is refused by name at projection, never projected
  raw.

  Because the kind is in the slot, one ID string in two kinds never gives
  one slot; because each kind has one spelling, one set never has two
  slots. A rename of a project, or sets added under a project later
  (#6314), changes no existing slot; a key such a set overrides is another
  record with its own slot. The slot grammar refuses a string that parses
  as a provider slot or a `bound/<id>` slot, and a test holds that;
- the credential, the secret's `binding_id` and `binding_generation`;
- no profile revision: a secret is selected through a source, not a
  profile.

So a placeholder stays the same across the environment's launches and
restarts, and across a new value with the same binding. A binding change
that moves the generation, or a re-created secret, gives a new one. It is
derived and never stored. It names nothing outside the environment's own
front door: its string carries the prefix the user chose, the `cwp1_`
marker, and an HMAC, never the key's name, its scope, its collection ID or
any part of its value. The collection ID enters only the HMAC's input, and
a test holds that a projected placeholder doesn't contain it.

**The application-secret key.** The code that projects application
secrets never holds a credential's placeholder key. Each environment's
application-secret key is derived (HKDF, under its own application bound
secret label) from the environment's placeholder key: hosted, the
environment's key; in a local VM, the owner's local root for it. The part
of the credential service that opens placeholder keys derives it and passes
only that key into the projection; no credential-material key authority
and no credential reaches the application-secret path, so what that path
holds can't compute a credential's placeholder. A test holds that the two
keys give different placeholders for the same input. Hosted, the environment's
placeholder key is always derived (#4002); in a local VM whose platform source
declared no front door, a bound secret is refused by name at projection, logged
with its key and the reason, and never projected raw. This needs no grant
beyond the binding columns below.

**Projection.** Values are already read at each launch, not at create
(an `EnvironmentProjectionRequest`, rechecked against the selection digest). For a bound
key, the credential service projects the placeholder in the value's place,
so the value never leaves it for a launch:

- hosted, through the daemon's per-launch projection;
- in a local VM, through the local authority's projection for a local
  source, and through the delegation for a platform source.

A bound row is never decrypted for a projection. The credential broker's
database login reads its `binding`, `binding_id`, `binding_generation`
and `value_version` columns (the last for a bound secret's lease), granted
beside the nine it reads today, in infra's grants and audit before the
code that reads them ships. The credential service refuses to start when
its login can't read those four columns, so a missing grant stops a
rollout rather than every projection. Tests in both
stores hold that a bound secret's value never reaches a projection.

The raw value is projected only when the secret is plain now and the
environment's boot or Pod recorded it plain. A secret that is bound now is
never projected raw, whatever the environment recorded: until the
environment selects its source again, a new process gets the placeholder,
and the front door binds the secret's hosts only from then. A secret that
the boot or Pod recorded bound and that is plain now keeps the placeholder
its record derives (its slot, `binding_id`, generation and prefix, under the
same application-secret key) until the environment starts again, never its
value; the front door's lease then finds it plain and refuses it
(`secret_binding_changed`). Hosted, a Pod whose first bind recorded nothing
(bound before the record, or by an older orchestration) has nothing to
derive from, so it projects raw only a secret that was never bound and
refuses the projection, by name, for one that was. The credential
broker's login reads the record, `sandbox_workspace_bindings.bound_secrets`,
and the credential service refuses to start without that grant.

**Hosts and the front door.**

- The environment's front-door hosts are the union of
  `front_door_hosts(clients)` and the hosts of every bound secret its
  selected sources hold, as of the boot (local) or the first bind (hosted).
  The boot or Pod records, for each bound key, its `binding_id`,
  `binding_generation` and hosts. Hosted, the Pod's binding keeps them
  (`bound_secrets`, with the set's path and the key) in the same write as
  its interception decision, at its first bind whether it is intercepted or
  not, and never changes them; a refused bind stores neither.
- **When the set is decided** is the rule above: with the selection, fixed
  for a boot and for a Pod. An added host reaches an environment only at its
  next boot or Pod. Selecting the source again (`cw update --secrets`, a
  restart) is that.
- **Two values never name one host.** The union is refused with
  `bound_host_conflict`, naming the host and both keys or credentials, when
  two bound secrets, or a bound secret and a selected credential, name the
  same host. It is checked at create, at every rebind, and at every source
  change that reaches a live environment. Hosted, it is checked at the
  Pod's first bind, the one bind that reads the selection, and a refused
  first bind ends the waiting create with the code and a sentence naming
  the host and both keys, as `front_door_hosts_unserved` does. As a backstop the front door
  refuses a request on a host that two of the epoch's bindings name
  (`credential_conflict`).
- At most 16 bound-secret hosts per environment, refused over that with
  `too_many_bound_hosts`, naming the keys. Together with the provider hosts this stays under
  the 32 bindings `cw-egress` carries.
- **The front door must serve them.** A front door that serves bound hosts
  says so in its admission's served-host report (#6290) as a capability,
  not as a list of names. A Sandbox whose selection binds a secret's host,
  admitted by a front door without it, is refused at bind with
  `front_door_hosts_unserved`, naming the host. It is never bound with no
  route and never quietly left plain.
- **Interception is never quietly off.** A boot or Pod that would bind a
  secret's host and can't intercept refuses to start, by name
  (`bound_secret_not_interceptable`, naming the key). It never falls back to
  projecting the value. Today that covers a local VM boot with no local
  credential broker, or one whose running credential authority predates
  boot secrets ("Agent host interception" above).
- **What that does to the host.** A bound host goes through the front door
  for the whole environment. In a local VM a request to it that carries no
  Codewire value follows the network policy, as for every intercepted host.
  In a hosted Sandbox such a request is refused (`selected_credential_only`,
  #5555): binding a secret to a host means every request from the Sandbox
  to that host must carry one of its placeholders. `cw secrets set` says so
  when it binds.
- A binding never widens the network policy. The policy must allow the host
  on 443 or nothing is sent, as for GitHub's hosts.
- **In a local VM**, the local authority keeps the boot's record.
  - **Recording.** At boot the supervisor asks the authority for the bound
    secrets of the boot's local sources (`RecordBootBoundSecrets`, authority
    protocol 38). The authority reads them in the same read as the boot's
    projection, recording only the secret each key takes.
    - If the selection can't be read, the boot fails.
    - A boot that selects no local source records an empty list.
    - An authority older than 38 is not asked: its boots record nothing, and
      it projects as before.
  - **What a record names.** A record names a local set as
    `local:user:<authority id>` or `local:project:<project id>`. After the
    authority is reset, an old record names no set it holds, so the secret
    fails closed.
  - **Keeping and binding.**
    - The runner keeps the record for the boot's life and hands it to every
      broker it ensures. A checkpoint keeps it, and a restore uses the
      checkpoint's record.
    - The runner binds the recorded hosts beside the credentials' hosts.
    - A boot that can't bind them is refused before anything starts, with
      the codes above.
    - Locally, the reserved names are the provider hosts plus names under
      `example`, `test` and `invalid`, which the egress policy never
      intercepts.
  - **Leasing.**
    - The broker gets its grants from the authority when its channel
      connects. A broker connected to an authority without that call gets
      no grants.
    - Each lease is a `LeaseBoundSecret` call on the broker's channel. It
      rechecks the binding ID, generation, hosts and value version against
      the boot's record, with the hosted refusal codes.
    - The value comes back in the reply. Nothing caches it, it never prints
      in Debug, and it is zeroized once the swap ends.
  - **The broker's reach.**
    - A recorded bound host that the network policy allows joins the
      broker's allowed hosts.
    - A broker forwards to at most 40 hosts (32 bindings plus routed
      suffixes) and is refused by name over that.
    - On macOS the broker's sandbox allows outbound 443 only when the boot
      has a provider credential or a recorded bound secret. The sandbox
      can't filter by host, so the broker's own host check is the gate.
  - **A local VM's platform sources.** The boot records the bound secrets
    of its platform sources as it records its local ones, but the platform
    holds them. So the platform seals the record and the boot carries it
    back. The platform keeps no row for a local boot.
    - **The question.** A platform-mode boot asks
      `CredentialDelegationService.EnvironmentBoundSecrets` before it starts,
      beside its seed placeholders and within the same deadline. The question
      is admitted exactly as `EnvironmentCredentialPlaceholders` is: the same
      selection, the same refusals and the same rate limit. The local
      authority asks it from protocol 39. A platform that doesn't serve it
      answers UNIMPLEMENTED, and the boot goes on with no record, as with an
      authority older than 39.
    - **The answer.** The platform reads the selection's platform sources
      once, in one transaction, and answers with:
      - **the record:** every platform secret the projection would take,
        bound or plain. Each entry has its path, key and
        `binding_generation` at that read. A bound entry also has its
        `binding_id`, hosts and prefix (`FirstBindSecret`).
      - **the seal:** an HMAC-SHA256 under the platform's local-boot seal
        key, as the transit `vault:vN:` string, which carries the key's
        version.
      - A selection the platform can't read is UNAVAILABLE, and the boot
        fails. A selection that takes no platform secret gets an empty
        record, still sealed.
    - **The seal key.** The key is an OpenBao transit key used for nothing
      else, created with `exportable=false`, `allow_plaintext_backup=false`
      and `deletion_allowed=false`, on the credential service's own transit
      mount (docs/CONFIGURATION.md, "Host-bound secrets").
      - The credential service's policy grants `update` on
        `transit/hmac/<key>/sha2-256` and `transit/verify/<key>/sha2-256`
        only. It grants no read, rotate, config or export on
        `transit/keys/<key>`. The hash algorithm is in the path, never taken
        from a caller.
      - Only the checked-in operator helper rotates the key and sets
        `min_decryption_version`, which it keeps at the latest version minus
        one.
      - A seal is the transit `vault:vN:` string, unchanged. Verification
        passes it to `transit/verify` as `hmac`, so OpenBao refuses a version
        below `min_decryption_version` and compares in constant time. The
        service never reads the key.
      - A seal from the version before the latest still verifies, so one
        rotation never refuses a running boot. A boot older than two
        rotations is refused PERMISSION_DENIED at its next Open and has to
        be restarted.
      - A service with no seal key configured doesn't serve the question
        (UNIMPLEMENTED) and refuses an Open that carries a record. If
        OpenBao is unavailable, the boot question and the Open both fail
        UNAVAILABLE, never as a pass.
    - **The sealed input.** The input is the domain label
      `codewire.local-bound-secrets.v1`, one zero byte, then each field
      length-prefixed: a big-endian u32 length followed by the bytes.
      - The fields, in order, are the environment ID (its 16 bytes), the
        environment generation (big-endian u64), the selection's
        `selection_sha256`, and then the entries, sorted by path and then
        key.
      - Each entry is its path, key, `binding_generation` (big-endian u64)
        and a bound flag (one byte). A bound entry adds its `binding_id` (16
        bytes), its prefix (empty when it has none) and its hosts, sorted and
        preceded by their count (big-endian u32).
      - The input is never proto bytes. A golden test holds the encoding
        and that the record holds names, generations, hosts and prefixes
        only, never a value.
    - **The boot keeps it.** The boot keeps the record and seal for its life,
      beside its local record. A checkpoint keeps them too, and a restore
      carries the checkpoint's. The runner binds the record's bound hosts
      with the local ones, and the boot refusals above cover the union.
    - **A mixed boot.** A platform-mode boot's front door relays every
      request to the platform, which holds no grant for a local source's
      bound secret. So a platform-mode boot that records a local bound
      secret is refused before anything starts
      (`bound_secret_not_interceptable`, naming the key), never started with
      that secret unswapped.
    - **The delegation checks it.** `CredentialDelegationOpen` carries the
      record and its seal.
      - The platform verifies the seal against the Open's environment,
        generation and selection before anything else. A seal that doesn't
        verify is PERMISSION_DENIED, the same as any refused selection.
      - The delegated projection and the epoch's bound-secret grants then
        follow the record, as a Pod's first-bind record does hosted. The
        epoch's front-door session swaps a recorded secret on the platform's
        broker, since the boot's front door relays to it.
      - **The invariant.** A secret that is plain now is projected raw only
        when a seal that verifies records it plain at its current
        `binding_generation`, or when it was never bound and the record
        lacks it (created after the seal). Every other case gets a
        placeholder, which carries no value, or a refusal by name. For a
        secret that is plain now:

        | The record | Projected |
        | --- | --- |
        | Recorded bound, at any generation | The placeholder the record derives. Its lease finds the secret plain and refuses it (`secret_binding_changed`), as hosted does. |
        | Recorded plain, at its current generation | Its value. |
        | Recorded plain, at another generation | Refused, `bound_secret_record_stale`. |
        | Missing, and ever bound | Refused, `bound_secret_record_stale`. |
        | Missing, and never bound, such as a secret created after the seal | Its value, as hosted. |

      - The refusals make an older seal for the same boot worthless, so no
        row is needed: a seal from while a secret was plain at generation g
        is refused once the secret has been bound (g+1) and made plain again
        (g+2), and one from while it was bound gives only the placeholder,
        whose lease is refused.
      - It refuses one rare case: a secret plain at boot, then bound, then
        made plain again while the VM runs. A restart fixes it.
      - An Open with no record, from an older client, counts as recording
        nothing: a secret that was ever bound is refused
        `first_bind_unrecorded`, and a secret that is bound now gets its
        placeholder with no grant, so it fails closed.
      - Each lease rereads the row as hosted does.

**The swap**, on a bound host, after the network policy:

1. The epoch's grants include each bound key the environment's selected
   sources hold, evaluated under the projection's authority: the creator,
   the organization, the selection digest and the source, never a field a
   frame sends.
2. Each lease rereads the secret's record by scope and key and checks its
   `binding_id`, `binding_generation` and hosts against what the boot or Pod
   recorded. The value comes from the protected store where the secret lives
   today. Decrypted values may be reused only as the
   [Invariants](#invariants) allow, keyed by the value's own version, so a
   new value, an empty one or a deleted secret is read at the next lease,
   never served from an epoch's memory past it.
3. `header`: the bound header must hold exactly `<scheme> <placeholder>`
   (or the placeholder alone with no scheme), and the broker sends
   `<scheme> <value>`. `basic` and `basic-user` as above.
4. Refused, never forwarded:
   - the placeholder anywhere else on a bound host: another header, the
     query string, or the first 64 KiB of the body
     (`placeholder_outside_binding`, with the hint below);
   - the placeholder beside a second credential header, two placeholders,
     or the bound header appearing more than once, as two lines or as one
     combined list (`credential_conflict`), never swapped in the first;
   - a host removed from the binding since the boot or Pod, or one the
     environment didn't record (`secret_not_bound_to_host`);
   - a placeholder whose `binding_id` or generation is no longer the
     secret's, or a secret that was deleted (`secret_binding_changed`, or
     `secret_deleted`).
5. Replies are redacted of the value in its raw, JSON-escaped, percent and
   base64 forms, as for every injected credential, so an endpoint that
   echoes request headers returns the placeholder's redaction, not the
   value. As on every injected route, the broker sends
   `accept-encoding: identity`, and a reply that still arrives with a
   `content-encoding` other than identity is refused (`upstream_failed`),
   never passed on unread, so redaction is never skipped.

Removing a host applies at the next request: its lease no longer finds the
host. A request to a host the binding never named carries only the
placeholder, which is worthless there, and Codewire doesn't see it, since
that host isn't intercepted.

**Hints.** When step 4 finds this environment's placeholder outside its
binding, the refusal's `Fix:` line and the refusal log (`cw policy log`)
give the exact command that would bind it there, naming the store, scope,
key, host, header and scheme the request used (`--scheme none` for a header
that holds the placeholder alone), for example
`cw secrets --cloud --project=myapp set FANCY_TOKEN --host api.fancy.com --header X-Api-Key --scheme none`,
and say that it asks for the value again. For the query string or the
body it says only that Codewire can't protect a value sent there, and that
a plain secret is readable by every process in the environment. It never
advises making the secret plain, since a package in the environment can
send the placeholder there on purpose to produce that advice. A hint never
names a value, and never applies a binding.

**Presets.** `--preset NAME` fills the hosts, presentation, header, scheme
and prefix from a closed table checked into `codewire-access`
(`BINDING_PRESETS` in `crates/codewire-access/src/presets.rs`: currently
`huggingface`, `linear`, and `stripe`); a flag the
user also gives overrides its field. Each row is checked against the
vendor's own documentation when it is added. An MCP server's header token that a user
configures is bound like any secret, and named by its variable in the MCP
configuration (`${FANCY_TOKEN}`); Codewire doesn't write MCP configuration
in this slice.

**The CLI.** `codewire_access::HOST_BOUND_SECRETS` gates host-bound secrets
in the CLI and local store (now `true`); while `false`, every binding flag
below, and `cw secrets presets`, is refused before anything is asked or
sent, with `✗ Sending a secret only to its hosts isn't available yet`, and
the flags stay out of `--help`. `cw secrets … set KEY` takes
`--host HOST` (repeatable, adds a host), `--remove-host HOST` (repeatable),
`--header NAME` (at most two), `--scheme WORD` (`none` for the value
alone), `--prefix TEXT` (`''` clears it), `--basic [--username NAME]`,
`--basic-user`, `--preset NAME` and `--plain`, for `--local` and `--cloud`
and every scope. `--remove-host` and `--prefix` send the whole new binding
with no value and read no stdin; every other change needs the value, from
a hidden prompt that says why (`Paste the value of FANCY_TOKEN again
(adding a host sends it somewhere new)`), or from stdin, and with neither
fails at once (`✗ Adding a host to FANCY_TOKEN needs its value again`, `→
pass the value on stdin: … < FILE`). Binding a project secret prints:

```text
✓ Secret FANCY_TOKEN set in project myapp · sent only to api.fancy.com
  Sent as   Authorization: Bearer <value>
  Inside    a placeholder, ft_cwp1_…; the value never enters an environment
  ! In a cloud Sandbox, requests to api.fancy.com without this secret are refused.
→ Environments already running get api.fancy.com when they start again: cw restart ENV
```

A new value for a bound key prints its first line and `Running
environments use the new value from their next request.`; removing a host,
`✓ FANCY_TOKEN is no longer sent to api.old.example · still sent to
api.fancy.com` and `Running environments stopped sending it there.`;
`--plain`, `✓ Secret FANCY_TOKEN set in project myapp · plain`, `! Every
process in an environment can read a plain secret.` and `→ Environments
already running keep the placeholder until they start again: cw restart
ENV`. A set with no binding flags of a plain key prints the line it always
has. The `→` lines name `cw restart ENV`, not the running environments
themselves, until the CLI can read which ones select the key's source.
`list` shows KEY, DELIVERY (`plain`, or the first host with `+N`, `·
Basic`, `· Basic user`, `· HEADER` or `· preset NAME`) and UPDATED; `-v`
adds HEADER, SCHEME, PREFIX, CREATED and every host. `list --output json`
gives each row a `binding`, `null` for a plain key, and `set --output json`
prints that row with `value_changed` and `running_environments` (`null`
until the CLI can count them). The local store keeps the binding in
`workload_secrets` (schema 8; a key's value version is its
`material_generation`), served from authority protocol 37.

**Audit and logs.** Each swap writes one closed line: the environment, the
key, its scope, the host, the presentation and the outcome, and the user it
acts for. Never a value, a placeholder, a path or a header value. A
refusal's line is the refusal log's.

**Parity.** The same rules hold in a local VM on Linux and macOS and in a
hosted Sandbox (#4717). The one difference is the hosted refusal of an
uncarried request on a bound host, which is the hosted rule for every
intercepted host.

### Host-bound credentials: generic bearer and basic (#5043)

Proposed, not yet shipped (#5043; accepted design in `private-docs:
designs/2026-11-22-host-bound-credentials.md`). A host-bound credential lets the
broker hold a static vendor API token or self-hosted forge token (for example, a
vendor's self-hosted agent-session token, or a Forgejo, Gitea, or GitLab token)
bound to exact HTTPS hosts and a fixed presentation (`header` or `basic`). Unlike
a plain application secret — which is injected raw and readable by every process
in the environment — a host-bound credential keeps provider material outside the
Sandbox or local VM: the environment receives only a per-environment `cwp1_`
placeholder, and the TLS front door swaps in the real token only on the bound
hosts in the bound form. The acceptance journeys are
[`docs/journeys/credentials.md`](../journeys/credentials.md)
(`cred-host-bound-header` and `cred-host-bound-basic-git`).

It shares the binding parser, host and header validation, presentation forms,
profile slot grammar, and front-door swap and redaction engine already built for
host-bound application secrets and registry credentials
(`crates/codewire-access/src/binding.rs`, `crates/codewire-access/src/registry.rs`,
and `crates/codewire-credential-broker/src/runtime/bound_secret.rs`). It adds no
second proxy, no second host validation list, and no second placeholder scheme.

**Ownership, scope, and immutability.**

- **Provider and form:** Stored under provider id `bound` with authentication
  kind `access_token` (`CredentialAuthKind::AccessToken`). Because it holds a
  static secret rather than a personal OAuth login, either a user or an
  organization may own it. It joins the provider-scoped credential name
  namespaces (#4928): `bound/<NAME>` disambiguates collisions across providers,
  and new or renamed credentials may not start with `bound/`.
- **Profile selection only:** A `bound` credential never reaches an environment
  by default. It is selected in a credential profile under
  `AccessProfile.bound_entries` at slot `bound/<credential_id>`
  (`BoundCredentialSlot`), so one profile may select any number of host-bound
  credentials without changing the fixed provider-slot map.
- **Organization admin gate (cw-security condition 4):** Creating, rotating,
  revoking, or deleting an organization-owned `bound` credential requires an
  organization owner or admin. Any organization member who can select a profile
  naming an organization `bound` credential can use whatever operations the
  bound host grants that token; every profile selection and every swap is
  audited with the acting user's ID.
- **Fixed binding (re-entry rule):** A `bound` credential's binding (`hosts`,
  `presentation`, `header`, `scheme`, `username`) is fixed at creation. Changing
  hosts, presentation, header, scheme, or user name in place is refused; the
  caller must create a new credential (re-entering the token value) so an editor
  of a shared organization credential cannot redirect an existing stored token
  to another host or alter how it is sent.
- **Rotation and expiry:** `rotate` replaces only the stored token value through
  a hidden prompt or stdin while keeping the binding, credential ID, and profile
  links unchanged, sets status `Active`, and updates or clears `--expires-at`,
  just as API-key rotation does. The value must be non-empty printable ASCII
  (`0x20..=0x7e`), at most 8 KiB (`MAX_BOUND_VALUE_BYTES`). It is never printed
  in `Debug`, never logged, and zeroized when the swap finishes.

**The binding (reusing `codewire_access::HostBinding`).**

| Field | Rule |
| --- | --- |
| `hosts` | 1 to 16 exact public DNS names (`BoundHost`), port 443 only. Canonical lowercase LDH names; refuses wildcards (`*.example.com`), IPv4/IPv6 addresses, non-443 ports, trailing dots, Unicode/IDN look-alikes, single-label names, internal suffixes (`localhost`, `local`, `internal`, `arpa`, `cluster.local`, `svc`, plus local-store `example`, `test`, and `invalid`), every built-in provider host (`is_provider_host`: `FRONT_DOOR_HOSTS`, `CLAUDE_TOKEN_HOST`, `GITHUB_HOSTS`, `GEMINI_API_HOST`, `ANTIGRAVITY_HOSTS`, and `*.chatgpt.com`), and every deployment-owned name (`CODEWIRE_BOUND_HOST_RESERVED_NAMES` / `ReservedHosts`). |
| `presentation` | `header` (default) or `basic`. (`basic-user` stays on host-bound application secrets unless requested later.) |
| `header` | `header` only. `Authorization` by default; 1 or 2 distinct RFC 9110 token names (`BoundHeader`), matched case-insensitively. Refuses the exact `#4003` blocklist: `Host`, `Cookie`, `Set-Cookie`, `Content-Length`, `Content-Type`, `Content-Encoding`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Via`, `Max-Forwards`, `Early-Data`, `Forwarded`, `Origin`, `Referer`, `User-Agent`, `X-Request-Id`, `Traceparent`, `Tracestate`, every `X-Forwarded-*`, `Proxy-*`, and `Codewire-*`, and any HTTP/2 pseudo-header (`:…`). |
| `scheme` | `header` only. The word before the token, separated by one ASCII space (`0x20`): `Bearer` by default, or one explicit ASCII RFC 9110 token such as `token` (Forgejo and Gitea) or `ApiKey`, or `none` (the header carries the token value alone, such as `PRIVATE-TOKEN` on GitLab or `X-Api-Key`). Incoming scheme matching is RFC 9110 case-insensitive; the swapped outbound header sends the stored scheme spelling verbatim. |
| `prefix` | Optional (`header` only). At most 16 characters of `[A-Za-z0-9_-]`, never containing `cwp1_`, prepended to the projected placeholder for clients that check a token's prefix. |
| `username` | `basic` only. Non-secret fixed HTTP Basic user name (`[A-Za-z0-9._~-]`, 1 to 64 characters; default `x-access-token`), sent as `username:value` on swap. |
| `env_var` | `header` only. Environment variable projected inside the guest holding the placeholder (`[A-Z_][A-Z0-9_]*`). Defaults to an upper-snake-case name derived from the credential's name and may be chosen at profile selection; refuses OS, Codewire, and provider reserved names (`PATH`, `HOME`, `LD_*`, `SSL_CERT_*`, `NODE_EXTRA_CA_CERTS`, `ANTHROPIC_*`, `OPENAI_*`, `GH_TOKEN`, `GEMINI_API_KEY`, `CODEWIRE_*`, and any colliding variable name in the same environment). |

**Self-hosted forges: `header` API and `basic` Git over HTTPS.**

- Each `bound` credential carries one presentation (`header` or `basic`), not
  both. A self-hosted forge such as Forgejo, Gitea, or GitLab uses a `header`
  credential for its REST API (for example `Authorization: token <T>`,
  `Authorization: Bearer <T>`, or `PRIVATE-TOKEN: <T>` with `--scheme none`) and
  a second credential of the `basic` form bound to the same forge host for Git
  over HTTPS.
- **No `insteadOf` rewrite for non-GitHub hosts:** Preserving the invariant
  above ("other hosts are never rewritten"), a `basic` credential never adds
  `url.*.insteadOf` rules. Git over HTTPS uses the remote URL as written and
  authenticates through Codewire's per-host Git credential helper scoped strictly
  to `https://<host>`. SSH to a non-GitHub forge already works through the SSH
  signer (which has no host restriction) and `codewire.yaml` `known_hosts` pins;
  `bound` covers HTTPS API and Git over HTTPS only.
- **Same-host conflict rule (`bound_host_conflict`):** Saving a profile or
  binding an environment refuses two credentials (or a credential and a
  host-bound application secret) that name the same host, **with one explicit,
  unambiguous exception:** one profile may select one `header` credential whose
  presentation is not `Authorization` with scheme `Basic` alongside one `basic`
  credential on the same host so a forge serves both its API and Git over HTTPS
  in the same environment. Because each credential owns a distinct
  `bound/<credential_id>` slot and distinct `cwp1_` placeholder, and their
  request shapes are disjoint (`<scheme> <placeholder_A>` vs `Authorization:
  Basic base64(<user>:<placeholder_B>)`), the front door matches each request to
  at most one credential without guessing. Every other same-host overlap — two
  `header` credentials, two `basic` credentials, an `Authorization: Basic`
  `header` credential beside a `basic` credential, or any overlap with a
  `registry` credential, a built-in provider host, or a host-bound application
  secret — is refused (`bound_host_conflict`), and as a runtime backstop the
  front door refuses any ambiguous match (`400 credential_conflict`). The union
  of distinct bound hosts across an environment's selected bound credentials and
  host-bound secrets stays within `MAX_BOUND_HOSTS_PER_ENVIRONMENT` (16), so
  total bindings remain under `cw-egress`'s 32-binding limit.

**Placeholder derivation, hosts, and guest projection.**

- **Placeholder:** `<prefix>cwp1_` plus 43 base64url characters, HMAC-SHA256
  under its own domain (`codewire.bound-credential-placeholder/v1\0`) over the
  environment ID and `bound/<credential_id>`, keyed by the environment's
  `PlaceholderKey` (hosted `platform_placeholder_keys`, or local VM key /
  owner-local derived key). The separate HMAC domain keeps it disjoint from
  built-in provider placeholders, host-bound application-secret placeholders,
  and registry placeholders. It is derived, never stored, never printed in
  `Debug`, compared in constant time (`ct_eq`), and grants nothing outside that
  environment's own front door.
- **Front-door hosts:** `front_door_hosts` includes every selected `bound`
  credential's hosts in both local VMs and hosted Sandboxes. Adding a host to an
  environment's selection follows the standard rule: a managed restart locally
  or a replacement Pod hosted; a host is never added to a live front door.
  Deployment-owned names (`ReservedHosts`) are rechecked at first bind so a host
  reserved later is refused (`bound_host_reserved`) rather than served.
- **No unintercepted fallback:** A boot or Pod selecting a `bound` credential
  requires TLS front-door interception and a front door advertising bound-host
  support (`front_door_hosts_unserved` or `bound_credential_not_interceptable`).
  Codewire never falls back to projecting the real token or starting without
  interception.
- **`header` projection:** Injects the placeholder into the credential's
  `env_var` for managed processes and sessions. The real token never enters the
  environment, its disk, or durable configuration.
- **`basic` projection:** Configures Git's credential helper specifically for
  `https://<host>` (clearing any earlier helper for that URL, setting
  `http.https://<host>/.sslCAInfo` to trust the environment's interception CA,
  and adding no `insteadOf` rewrite). The helper answers `username` (the
  non-secret binding username) and `password` (`<placeholder>`) for that exact
  host and for no other host.

**The front-door swap and fail-closed refusals.**

The environment's network policy runs first; a `bound` credential never widens
the network policy (it must allow `<host>:443`). On a bound host:

1. **Lease and authority check:** Every swap evaluates the grant under the
   environment's admitted profile authority and rereads the credential record's
   status, expiry, and revocation generation (reusing decrypted material only
   within one epoch for at most two minutes as [Invariants](#invariants) allow,
   purged immediately on revoke, delete, or expiry).
2. **`header` swap:** The bound header must appear exactly once and carry
   `<scheme> <placeholder>` (or `<placeholder>` alone when `scheme` is `none`).
   The broker replaces it with `<scheme> <value>` (or `<value>`), sends
   `accept-encoding: identity`, refuses any non-identity `content-encoding`
   reply (`502 upstream_failed`), and redacts the real value in raw,
   JSON-escaped, percent-encoded, and base64 forms from response headers and
   body.
3. **`basic` swap:** `Authorization` must appear exactly once and carry
   `Basic <base64>` decoding to `<any user>:<placeholder>` (matching after the
   first `:`). The broker replaces it with
   `Authorization: Basic base64(<username>:<value>)` with the same
   `accept-encoding: identity` enforcement and response redaction.
4. **What fails closed (never forwarded with the real token):**
   - **Unbound host (different host):** Not in `front_door_hosts`; requests
     bypass the front door carrying only the worthless `cwp1_` placeholder, and
     the real token never leaves the broker.
   - **Another intercepted host (cross-host replay):** Presenting credential A's
     placeholder on another intercepted host (another bound credential's host,
     a bound secret's host, or a built-in provider host) is refused `403`
     (`credential_not_bound_to_host`) and never forwarded.
   - **Wrong header, wrong scheme, wrong presentation, query string, or body:**
     Presenting the placeholder on its bound host in any header other than the
     bound header(s), with a different scheme, inside `Authorization: Basic`
     for a `header` credential (or vice versa), in the URL query string (raw or
     percent-encoded), or in the first 64 KiB of the request body is refused
     `403` (`placeholder_outside_binding`) and never forwarded.
   - **Duplicate or conflicting credential headers:** Sending the bound header
     more than once (as separate lines or a combined list), sending two
     placeholders, or sending the placeholder beside any second credential
     header is refused `400` (`credential_conflict`) and never forwarded.
   - **Plain secret or non-Codewire credential on a bound host:** In a hosted
     Sandbox (and a local VM on a platform profile), any request to a bound host
     carrying none of the environment's placeholders — including a plain
     application secret or a user-supplied token — is refused `403`
     (`selected_credential_only`, #5555). Locally on a local profile, a request
     carrying no placeholder follows the network policy untouched and never
     receives the stored credential.
   - **Invalid binding at creation or bind:** Wildcards, IP addresses, non-443
     ports, internal/single-label names, built-in provider hosts,
     deployment-owned names, blocked headers, invalid schemes/prefixes/usernames,
     or values that are empty, non-ASCII, or over 8 KiB are refused before
     anything is stored or bound.
   - **Revoked, expired, unselected, or creator-departed credential:** Refused
     `403` (`credential_revoked`, `credential_expired`,
     `no_credential_selected`, `credential_owner_departed`,
     `credential_owner_disabled`) before any upstream connection.
   - **Refusal body hygiene (#5057):** Refusal responses never echo the token
     value, placeholder, internal IDs, or caller-supplied `Host`/SNI; they name
     only the canonical bound host and refusal reason.

**Audit and logs.** Each profile selection and each front-door swap or refusal
writes one closed audit line naming the credential ID, the acting user ID, the
canonical bound host, the presentation (`header` or `basic`), and the outcome —
never the token value, placeholder, request path, query string, or header
values.

**Delivery scope (#5043 vs follow-up).** `#5043` delivers the shared `bound`
credential model and binding validation, local and platform storage/proto/SDK
contracts, CLI management (`cw credentials --local|--cloud add bound …`) and
profile selection, guest variable (`header`) and Git credential helper (`basic`)
projection, front-door swap/redaction/audit for `header` and `basic`, and local
VM + Dev Sandbox acceptance walks. Dashboard management UI for `bound`
credentials is a separate follow-up after `#5043` (subject to the dashboard UI
review checkpoint).

### Registry (Docker/OCI) credentials (#5967)

A registry credential is a host-bound credential for Docker/OCI registries
(Docker Hub, GHCR, and private registries) so `docker pull`, `docker build`,
and `docker push` inside a Sandbox or local VM, and platform-side private image
pulls, work without real registry credentials or issued bearer tokens ever
entering the environment. The journey is
[`docs/journeys/registry-credentials.md`](../journeys/registry-credentials.md).

**Ownership and scope.** A registry credential belongs to a user or an
organization and reaches an environment only through a selected credential
profile (`bound/<credential id>` slot), never environment-wide by default.
Creating or changing an organization-owned registry credential requires an
organization owner or admin; its hosts, token endpoint and username are fixed
at creation (changing any of them requires re-entering the value). Any
organization member who can select a profile naming an organization registry
credential can use whatever operations the registry grants that credential,
including `docker push`. Every selection and every swap is audited with the
user it acts for.

**The binding (`RegistryBinding` in `crates/codewire-access/src/registry.rs`).**

| Field | Rule |
| --- | --- |
| `registry_hosts` | 1 to 16 exact DNS names serving OCI Distribution v2 (`/v2/...`), port 443 only. Uses the same `BoundHost` and `ReservedHosts` checks as host-bound secrets: no wildcards, IP addresses, single-label names, internal suffixes, built-in provider hosts, or deployment-owned names. |
| `token_endpoint` | Optional exact `https://<host><path>` of the OAuth/Bearer token realm (no userinfo, query, fragment, non-443 port, percent-encoding, or dot segments). Its host uses the same `BoundHost` and `ReservedHosts` checks, and the union of `registry_hosts` and `token_endpoint`'s host stays within 16 hosts. The proxy never follows a `realm` from a `WWW-Authenticate` challenge. |
| `username` | Non-secret fixed user name sent in HTTP Basic auth (`[A-Za-z0-9._~-]`, up to 64 characters). |

Built-in registry presets (`REGISTRY_PRESETS` in `codewire-access`) fill exact
bindings for `docker-hub` (`registry-1.docker.io`, token endpoint
`https://auth.docker.io/token`) and `ghcr` (`ghcr.io`, token endpoint
`https://ghcr.io/token`). Private registries without a separate token endpoint
omit `token_endpoint` and authenticate with HTTP Basic directly on their bound
registry hosts.

**The front-door swap and epoch token store
(`crates/codewire-credential-broker/src/runtime/registry.rs`).**

- **Static placeholder:** Derived per environment and credential ID under its
  own domain (`codewire.registry-placeholder/v1`), `cwp1_` plus 43 base64url
  characters. Never stored, never printed in `Debug`, compared in constant time.
- **On `token_endpoint` (exact bound host and exact bound path, `GET` only):**
  1. Only `GET` with an empty body and allowlisted OCI Distribution v2 query
     parameters (`service`, `scope`, `account`, `client_id` — rejecting
     `offline_token` and any other parameter) is admitted; `Authorization:
     Basic` must decode to `<any user>:<static placeholder>`. Any placeholder
     elsewhere (wrong method, disallowed query parameter, wrong path, wrong
     host, another header, query string, or first 64 KiB of body) is refused
     (`403 placeholder_outside_binding`), and any duplicate or extra credential
     header is refused (`400 credential_conflict`), never forwarded.
  2. The broker leases the real credential value, swaps in
     `Authorization: Basic base64(username:value)`, sends with
     `accept-encoding: identity` to the egress-admitted IP on port 443, and
     refuses non-identity `content-encoding` replies.
  3. On a 2xx JSON reply (bounded to 64 KiB), the broker extracts the issued
     token from `token` and/or `access_token` (refusing mismatched values if
     both appear), computes `ttl = min(expires_in, 300)` seconds (default 60 s
     when `expires_in` is omitted, never exceeding 300 s), stores the real
     token in zeroizing epoch-only memory (`EpochRegistryTokenStore` owned by
     `FrontDoorSession`, bounded and dropped with the epoch), mints a per-epoch
     `cwp1_` **token placeholder** bound to that environment, credential, scope
     and `registry_hosts`, constructs a fresh allowlisted JSON reply containing
     only `token` / `access_token` (replaced by the token placeholder), capped
     `expires_in`, and bounded `issued_at` (never forwarding `refresh_token`,
     `id_token`, or arbitrary upstream fields), and redacts every form of the
     static secret, issued token, and any discarded upstream secret fields from
     headers and body before replying.
- **On a bound registry host (`registry_hosts`):**
  - `Authorization: Bearer <token placeholder>`: looked up in the epoch's token
    store. Valid only for this environment/epoch, while unexpired, and only on a
    host in `registry_hosts` (never on a token-only host like `auth.docker.io`
    or another bound host; a wrong-host presentation is refused `403`, never
    forwarded). Before swapping, the broker rechecks that the underlying
    credential is still active and still binds the host; a revoked, expired,
    deleted or unbound credential immediately purges all held tokens for that
    credential and refuses the request. Otherwise the broker swaps in
    `Authorization: Bearer <real token>`, forces `accept-encoding: identity`,
    and redacts both the real token and static secret from response headers and
    streamed body.
  - An unknown or expired `Bearer <cwp1_...>` token placeholder is answered
    `401 Unauthorized` with `WWW-Authenticate: Bearer` (never forwarded) so
    `dockerd` re-authenticates via the token endpoint.
  - A Basic static placeholder on a registry host is swapped as `basic` only
    when `token_endpoint` is absent (Basic-only registry); when `token_endpoint`
    is configured, sending the static placeholder to a registry path is refused
    (`403 placeholder_outside_binding`).
  - Unauthenticated OCI Distribution v2 probes (`/v2`, `/v2/...`, and `GET` on
    `token_endpoint`) carrying no credential header pass through untouched
    (subject to network policy) so `dockerd` receives `401 WWW-Authenticate`
    challenges and anonymous public pulls keep working. Any request carrying a
    non-Codewire credential header (such as a guest's own `docker login`) on a
    bound host is refused (`403 selected_credential_only`) in a hosted Sandbox
    and follows network policy locally.
  - Blob redirects to CDN hosts carry no `Authorization` header and stay
    ordinary unintercepted traffic.
- **Audit:** Each token issue, token swap, Basic swap and refusal writes one
  closed audit line naming the credential ID, host, presentation (`registry`),
  optional sanitized repository scope (parsed from `scope=repository:<repo>:...`,
  never raw query strings), and outcome — never a value, token or placeholder.

**Guest Docker projection and trust.**

- `~/.docker/config.json` (`crates/codewire-daemon/src/docker_config.rs`):
  symlink-safe `O_NOFOLLOW` + atomic rename merge adding `"credHelpers"` entries
  pointing to `"codewire"` for each bound registry host (`https://index.docker.io/v1/`
  for Docker Hub `registry-1.docker.io`), tracking managed keys in a sibling
  state file so user-owned `auths`, `credsStore` and other `credHelpers` stay
  untouched and stale Codewire entries are removed on unselection/revocation.
- `docker-credential-codewire` helper protocol (`crates/codewire-daemon/src/docker_config.rs`):
  answers `get` with `{"ServerURL","Username","Secret":"<placeholder>"}` only
  for bound registry hosts and refuses `store`, `erase` and `list`.
- Per-host TLS trust (`crates/codewire-vmm-guest-probe/src/guest/egress_trust.rs`):
  installs the environment's interception CA only at
  `/etc/docker/certs.d/<host>/ca.crt` for each bound registry host (and token
  endpoint host), never globally, removing stale host directories when unbound.

**Platform-side pulls (follow-up slices).**

- **Standard `oci-pull` (#6893–#6896):** private custom-image pulls obtain
  registry authority through `codewire-credential-service` without the
  credential entering the workspace guest; any shared private-image disk cache
  keys by organization, host, repository and digest and runs an exact manifest
  `HEAD` under the requesting environment's own credential before every reuse
  (any error, timeout or non-2xx refuses reuse; results are never shared across
  environments).
- **Kata (`commodity`) custom images:** a per-Pod `kubernetes.io/dockerconfigjson`
  Secret for one host only, owned via `ownerReference` by the Pod, created just
  before the Pod and deleted with it; sandbox namespace RBAC denies sandbox
  identities read access to Secrets (only controllers/operator roles can read
  them, and etcd encrypts Secrets at rest); admission pins `imagePullPolicy:
  Always` for every image on a bound registry host so a second Pod on the same
  node cannot reuse a cached private image without its own credential.

### Refusals an agent or a person can read (#5057)

Codewire refuses some of an agent's traffic itself, on every managed route:
an intercepted host's front door, the loopback ingress of the base-URL
route, and Git's route. One rendering serves them all. This section is the
one list of those refusals: what the agent receives, the `Codewire-Refusal`
reason, and what the guest's refusal list (#4015) and the owner's
`cw policy log` (#5058) show. A new refusal is added here first.

The guest's bridge, the TLS front door,
the local VM's credential forwarder and the broker answer with this
rendering (#5057), and the bridge protocol carries the reason
(`CredentialBridgeRefusal`). The broker sends `credential_revoked`,
`credential_expired`, `credential_needs_reconnect` and
`no_credential_selected` from the credential's lifecycle and the bound
profile, and `credential_owner_departed` and `credential_owner_disabled` from
the Sandbox's creator; any other denial stays `denied` (403) and names no
cause.

**Two kinds.** Only a request the TLS front door has taken (an intercepted
host, its connection handed off) can be answered in HTTP. Everything refused
at the connection gets no answer from Codewire: the agent sees its lookup
fail or its connection reset, and the reason appears only in the refusal
lists. Codewire never terminates TLS for a host it refuses just to explain
it.

**Answered refusals.** A plain-text body (`text/plain; charset=utf-8`,
`cache-control: no-store`) of the sentence below, then one line
`Fix: …` where the row has a fix, and the header
`Codewire-Refusal: <reason>`. Claude Code shows the body as it is.

One exception: where the client parses the answer as a protocol's error, the
body keeps that protocol's shape. The OAuth token endpoints
(`platform.claude.com/v1/oauth/token`, and Codex's
`auth.openai.com/oauth/token`) answer an RFC 6749 error, which Claude Code
and Codex act on (`invalid_grant` ends the login,
`temporarily_unavailable` keeps it running): `invalid_request`
(`request_not_forwarded`), `invalid_grant` with the description "Codewire:
this environment's Claude sign-in needs to be renewed", or "Codex sign-in"
on Codex's (`credential_needs_reconnect`), and `temporarily_unavailable`
(`upstream_failed`). The same header and body rules apply. Its rows come
with #4971.

| Reason | Status | When | Body |
| --- | --- | --- | --- |
| `credential_revoked` | 403 | the slot's credential was revoked or deleted | "Codewire: the PROVIDER credential this environment uses was revoked." Fix: in a local VM, run `cw credentials --local list` on the computer that runs it; in a hosted Sandbox, run `cw credentials --cloud list` wherever you're signed in to Codewire; then connect it again |
| `credential_expired` | 403 | the credential passed its hard expiry | "Codewire: the PROVIDER credential this environment uses has expired." Fix as for `credential_revoked` |
| `credential_needs_reconnect` | 403 | the credential is marked for reconnecting: the provider refused it, or a refresh was refused or its outcome is unknown, which is terminal | "Codewire: the PROVIDER credential this environment uses needs reconnecting." Fix as for `credential_revoked` |
| `credential_owner_departed` | 403 | in a hosted Sandbox, its creator is no longer a member of its organization, so none of its credentials is used (#6406) | "Codewire: this Sandbox's creator is no longer in its organization, so its credentials aren't used." |
| `credential_owner_disabled` | 403 | in a hosted Sandbox, its creator's account is disabled, so none of its credentials is used (#6406) | "Codewire: this Sandbox's creator's account is disabled, so its credentials aren't used." |
| `no_credential_selected` | 403 | a request carries this environment's placeholder for a slot its profile no longer fills. Without a placeholder the request isn't a credential request at all and follows the network policy (interception design, 3a) | "Codewire: this environment's profile no longer has a PROVIDER credential." Fix: `cw credentials --local profiles list` on the computer that runs the VM, or `cw credentials --cloud profiles list` for a hosted Sandbox |
| `credential_unavailable` | 503 | the credential authority or the broker doesn't answer now | "Codewire: the PROVIDER credential can't be used right now; try again." |
| `credential_conflict` | 400 | the placeholder is sent beside another credential header, or more than one placeholder | "Codewire: this request carries the Codewire placeholder and another credential; send only one." |
| `path_not_served` | 404 | a routed host whose routes don't cover this path (for example `chatgpt.com` outside `/backend-api/codex`, #4898); a host with no route at all is `route_not_served` | "Codewire: this path on HOST isn't one Codewire forwards." |
| `websocket_not_served` | 403 | a WebSocket the route doesn't carry yet (#3999 changes 9 and 10) | "Codewire: WebSockets to HOST aren't carried yet." |
| `route_not_served` | 403 | an intercepted host the front door has no route for at all: a host whose route isn't built, or one whose route the Pod's current cw-egress no longer has after the first bind (#6421). The host stays bound, so the request is refused here and never reaches the provider. A front door whose every bound host is unrouted still starts and refuses each. It logs a warning per host at most once a minute, with the count since | For a route the Pod's cw-egress lost: "Codewire: requests to HOST can't use this environment's credentials until it restarts." For a route that isn't built: "Codewire: requests to HOST can't use this environment's credentials yet." |
| `request_not_forwarded` | 400, 403, 408 or 421, as today | a request the front door or bridge won't forward as it is: CONNECT, a malformed target, a host that isn't this connection's (421), a bad upgrade, an unsafe path, a method outside GET, HEAD, POST, PUT, PATCH and DELETE, an oversized query, a header it can't carry, or a streamed body the client broke off (400) or stopped sending (408) | "Codewire: this request to HOST isn't one Codewire forwards." |
| `placeholder_outside_route` | 403 | a request to `github.com` or `api.github.com` carries a placeholder-shaped value and is not one the GitHub route serves with the managed credential: anything but Git fetch and push and the API operations the route grants (Git LFS, for one). The API host answers JSON with `message` and `code`, which `gh` shows, and the Git host plain text, as `network_policy_refuses_github` does | "Codewire's GitHub connection serves Git fetch and push and a fixed set of GitHub API operations. This request is not one of them, so it was not sent. Git LFS is not served." Fix: use your own GitHub token for this request |
| `body_too_large` | 413 | a body over 32 MiB on a multimodal LLM API host (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`), a body over 4 MiB on any other host that doesn't stream, or a GitHub API request over 4 MiB that carries the placeholder | "Codewire: this request's body is over the 32 MiB Codewire forwards to HOST." (or `4 MiB` on other hosts) |
| `busy` | 503 | the bridge's limits on requests or WebSockets in flight | "Codewire: too many requests are in flight; try again." |
| `upstream_failed` | 502, or 504 when no answer came in time | PROVIDER couldn't be reached, or answered in a way Codewire won't pass on. In a local VM that includes a provider whose name did not resolve when the VM's credential broker started (#5286) | "Codewire: PROVIDER couldn't be reached; try again." |
| `name_not_allowed` | 403 | a request on an intercepted host without a Codewire value, which the network policy refuses (design 3a) | "Codewire: this environment's network policy doesn't allow this request to HOST." Fix: to send it, select a network policy with a rule that allows HOST on port 443; for a Codex workspace host one label under `chatgpt.com`, the rule it names is `*.chatgpt.com`, since a rule for one such name doesn't count until #4931's signed decision. A local VM's owner sees it in `cw --local policy log` (#5058) |
| `selected_credential_only` | 403 | where the platform's credential service serves the request, a hosted Sandbox or a local VM on a platform profile: a request on an intercepted host that carries none of the environment's placeholders, such as the user's own key, another environment's placeholder, or no credential. The credential service forwards nothing untouched, so it is never sent, whatever the network policy, until such a request can leave through the environment's own egress (#5555). A local VM on a local profile follows its network policy instead | "Codewire: requests to HOST from this environment must carry its Codewire credential." No fix line |
| `placeholder_outside_binding` | 403 | (#4003, #5043, #5967) on a bound secret's, `bound` credential's, or registry credential's host, this environment's placeholder for it is sent in another header, with a mismatched scheme or presentation, on a disallowed path/method, in the query string, or in the body | For a bound secret: "Codewire: KEY is bound to HEADER on HOST; this request sent it elsewhere, so it was not sent." Fix: the exact `cw secrets … set KEY --host HOST --header NAME` that binds it there (it asks for the value again); for the query string or body, no command: Codewire can't protect a value sent there, and a plain secret is readable by every process in the environment. For a `bound` or registry credential: "Codewire: this credential is bound to a specific presentation on HOST; this request sent it elsewhere, so it was not sent." No fix line |
| `credential_not_bound_to_host` | 403 | (#5043, #5967) a `bound` or registry credential's placeholder sent to an intercepted host that credential's binding does not name | "Codewire: this credential is not bound to HOST." No fix line |
| `secret_not_bound_to_host` | 403 | (#4003) a bound secret's placeholder on an intercepted host its binding no longer names, or never named for this environment | "Codewire: KEY is not bound to HOST." Fix: bind it with `cw secrets … set KEY --host HOST`, then restart the environment |
| `secret_binding_changed` | 403 | (#4003) a bound secret's placeholder from before its binding changed (another header, scheme, prefix or presentation) | "Codewire: KEY's binding changed since this environment started." Fix: restart the environment |
| `secret_deleted` | 403 | (#4003) a bound secret's placeholder after the secret was deleted | "Codewire: KEY was deleted." No fix line |
| `bound_secret_record_stale` | none: a launch is refused, not a request | (#4003) a local VM's delegated projection, for a platform secret plain now that its boot's sealed record recorded plain at another `binding_generation`, or one missing from the record and ever bound | No body; the refused launch names the key. Fix: restart the environment so its boot records the secret again |
| `credential_refresh_rate_limited` | 429 | a sign-in that waits out its provider's rate limit on a refresh, for a request whose access token has expired; it carries `Retry-After` with the wait left, 60 to 600 seconds, and is never Reconnect needed (#4975) | "Codewire: the provider is rate-limiting the refresh of the PROVIDER credential; try again in N seconds." No fix line |
| `unavailable` | 503 | the request can't be checked against the network policy now: the signed policy decision is missing or doesn't match | "Codewire: this request to HOST can't be checked against the network policy right now; try again." |

A response that has already started when its stream fails can't change its
status or headers; the stream ends with an error, and the refusal lists
record `upstream_failed`.

**Not on this list: the provider's own answers.** A provider's response
passes through unchanged and isn't a Codewire refusal. That includes a 401
the provider gives a managed credential after Codewire's one forced refresh
failed (#4972); "never 401" below is about Codewire's own refusals, and the
next request gets `credential_needs_reconnect`.

**Refused at the connection** (no answer; the agent sees a failed lookup or
a reset): `name_not_allowed`, `port_not_allowed`, `address_not_allowed`,
`lease_expired`, and, when the front door itself is down, `unavailable`. A UDP
datagram other than DNS to the environment's resolver gets no answer at all
and is `udp_not_carried`, the same in both views: every such datagram is
refused, so it says nothing about where it went.
These are the guest reasons of the egress broker's `RefusalReason`
(`protected_answers_only` and `protected_address` fold into the matching
not-allowed reason, `intercept_unavailable` into `unavailable`), so a refusal
never tells an environment which names or ranges are protected. The owner's
`cw policy log` shows the raw reason; the credential and request reasons
above are the same in both views.

**Why these statuses.** Never 401: an agent answers a 401 by starting its
own token refresh, with a placeholder it can't refresh. 403 for what a retry
won't change, 503 for what it may, 502 for the provider's side, and the
request errors keep the status they have today (400, 404, 413, 421).

**What a body may say** (cw-security's ruling of 2026-11-16, recorded on
#5057):
- always: the provider (PROVIDER: Anthropic, OpenAI, GitHub, Gemini or
  Antigravity), HOST, PORT,
  the kind of failure and the kind of fix. HOST is the canonical bound name
  from the interceptable-host table that took the connection (for a suffix
  binding, the suffix itself), never the request's Host, SNI or `:authority`,
  which the sender chooses; PORT is the bound port. On the loopback ingress
  no host was bound, and the sentence leaves out "to HOST" or "on HOST".
  Before a request's route is known, or where the answer is written before
  the request is read, no provider is known either, and the sentence says
  "the credential" or "the provider";
- the owner's labels (a credential's or a profile's name) only where the
  environment can already read that exact label through a channel this spec
  names. None does today, so bodies say "the PROVIDER credential this
  environment uses" and point to the owner's own `cw`, where the names are;
- never: internal ids (credential, binding, lease, environment), an
  organization's name, another member's name, an email or a provider account
  name; nothing from the provider's answer or the request is ever echoed.

`Codewire-Refusal` carries exactly one reason from the two lists above, or
`denied` (below), never free text. The set is versioned by this table: a
reader that meets a reason it doesn't know, from a newer broker, treats it as
`unavailable`. A refusal from an older broker that sends no reason at all
keeps today's status (403 for a denial) with the body "Codewire: this request
was refused." and `Codewire-Refusal: denied`, never a 503, which would invite
an agent to retry a refusal that won't change.

Git's route keeps the statuses it has today (Git treats 401 and 403 itself)
and never answers 401; its body is the same sentence, at most two lines,
since Git prints it after `remote:`. Tests match every body
against its fixed template, check that no label appears, and place a canary
in the request, including one in a Host subname under a suffix binding, that
must never come back.

### A provider that can't be looked up when a local VM starts (#5286)

A local VM's credential broker looks up its providers' addresses once, at
its start, before it confines itself, and dials only those addresses for as
long as it serves. A request can then never be steered by a second lookup,
and the confined broker does no DNS. So whether a provider's name resolves
is settled at a broker's start. It never settles whether the VM starts:
reaching a provider is the workload's business, and a VM with a credential
profile boots offline as one without does.

- **The broker starts whatever resolves.** A name that does not resolve, or
  resolves only to addresses Codewire will not dial, is a host this broker
  has no address for; the broker still starts and serves the VM. That
  covers every lookup a broker makes at its start, the GitHub App's refresh
  endpoint among them, which is looked up apart from the others. The
  lookups run at the same time, each on a thread that has ended before the
  broker confines itself, so the start waits for them at most one resolver
  timeout in all, whatever the number of providers: five seconds with the
  released `cw`, whose own resolver sends each lookup to the system's.
- **Which providers are unserved.** A slot's provider is unserved by a
  broker when any host its requests or its refreshes go to has no address
  there, not only the host a request names. A Claude sign-in needs
  `api.anthropic.com` and its token host `platform.claude.com`; a ChatGPT
  sign-in needs `chatgpt.com` and `auth.openai.com`; the GitHub connection
  needs `api.github.com` and `github.com`. With one of a slot's hosts
  missing the whole slot is unserved, so a request is never let through to
  an API host only to need a refresh at a token host the broker cannot
  dial.
- **A request to an unserved provider** is refused as `upstream_failed`
  (502) before any credential is leased. No refresh is begun for it either,
  whatever would begin one: a lease whose token is due, a provider's 401
  that forces one, or the front door's token endpoint. A refresh that fails
  in transport is recorded as an attempt of unknown outcome, which ends a
  sign-in, so one is never begun toward a host the broker cannot dial. The
  profile's other providers, and its SSH key, are served.
- **It mends by itself.** While a broker has an unserved provider, the
  credential service starts a replacement, first after five seconds and
  then at intervals that double up to a minute. A replacement takes over
  only if it resolves every name the serving broker has and at least one
  more; otherwise it ends before it opens the guest's bridge, and the
  serving broker goes on. So the provider's requests work again within
  about a minute of its name resolving, with no restart of the VM. The
  broker it replaces finishes the requests already sent to it for at most
  90 seconds, as after a regular replacement.
- **The regular replacement** every 600 seconds takes over only if it
  resolves every name the serving broker has. When it cannot, the serving
  broker goes on to the end of its lifetime, as before, and a new broker
  then starts with whatever resolves.
- **What is recorded.** The credential service's broker log names the
  unresolved hosts on a broker's `broker_ready` line (`unresolved=`, the
  hosts joined by `/`, or `-` when every one resolved), and again when a
  replacement has them back. Each `broker_spawned` line says which start it
  was (`lookup=first`, `regular` or `early`). An `early` broker that got no
  host back ends without becoming ready: its `broker_not_ready` line is
  expected, not a fault.

Released v0.4.22 and earlier fail the VM's create or start instead, with
`create_failed` or `start_guest_start_failed` and no cause, each broker
ending `CW_BROKER_EXIT stage=provider.resolve` (#5286). The journey step is
`cred-provider-unresolved` in `docs/journeys/credentials.md`.

### Diagnosing delivery in a local VM

`cw --local daemon logs ENV` is the one place to see why a credential did not
reach a local VM (#4882). It prints three parts: the supervisor's operation
lines, the guest daemon's recent log and the credential leases. Each part has
a heading line, and a part that cannot be read says why in one line instead.

- **Guest daemon.** The guest daemon keeps its most recent log lines in
  memory, at most 32 KiB with the oldest dropped first, and nowhere else: not
  on a guest disk and not on a console. They are the lines a hosted daemon
  writes to its Pod log, so a login writer appears as a closed state such as
  `claude_login=Written` or `claude_login=Denied`, never a token, a file's
  content or a path. The host reads them over the daemon connection the
  supervisor already holds, authorized as every daemon call is; nothing
  inside the VM gets a new way to read them. The guest is not trusted with
  the owner's terminal:
  - the supervisor accepts at most 32 KiB, within a deadline; a larger or a
    late answer shows the part as unavailable, and the other parts still
    print;
  - every line is prefixed `guest: `, so none can pass for `cw`'s own output;
  - bytes that are not UTF-8 are replaced, and so is every control character
    except the line break: the C0 controls (carriage return included), DEL,
    the C1 controls (U+0080 to U+009F), and the bidirectional overrides and
    isolates.

  A stopped VM has no lines, and a restarted one starts empty.
- **Credential leases.** The authority's recent decisions for this
  environment, oldest first. A line holds the time, the environment
  generation, the slot, the operation, the route, the decision (`admitted`,
  `denied` or `unavailable`) and whether a credential was selected, and
  nothing else: no credential's id, name or value. A denial reads `denied`
  only: the reason names of
  [Refusals an agent or a person can read](#refusals-an-agent-or-a-person-can-read-5057)
  are not in the authority's record yet (#5211 adds them to the broker). The
  list is the
  authority's bounded in-memory record, so it is empty after the authority
  starts (#1922 owns durable audit). The supervisor reads it through its
  material-free client, and only from an authority that is already running;
  the command never starts one.

A hosted Sandbox's daemon lines are in its Pod log, which `cw daemon logs ENV`
already prints.

### Front-door session through a relay

A front door reaches the broker that holds an environment's credentials
through a relay in two placements: a hosted Sandbox, and a local VM on a
platform profile. Both use one mechanism: a second stream that joins a relay
epoch already admitted, by that epoch's handle, never a second way in.

**Hosted (#4001, #4002).** `EgressService.FrontDoorSession` is the hosted TLS
front door's way into the credential broker, beside a Sandbox's loopback
ingress. It is served whenever hosted broker egress is configured; otherwise it
answers `UNIMPLEMENTED` to an authenticated caller, and no relay epoch takes a
session. Its only client is `cw-egress` (**The client** below):

- **Who opens it:** only `cw-egress`, with its own projected token (audience
  `codewire.internal.egress-node.v1`, its ServiceAccount and namespace), for
  an admitted Pod on its own node. Orchestration reads the node from the
  caller's live Pod, and refuses with `PERMISSION_DENIED`, before any relay
  work, a Pod that is on another node, is not admitted, has another UID or has
  no live binding. The Sandbox's workspace binding token cannot open one: a
  loopback session never becomes a front-door session.
- **The environment** comes only from that Pod's live workspace binding, never
  from a request field.
- **It joins the binding's current relay epoch.** The relay epoch that the
  broker admitted most recently for that binding (environment, Pod UID and
  generation) opens the broker's `FrontDoorBridge` with its own relay token,
  the daemon's workspace authorization and the epoch's handle; none of them
  reach `EgressService`. Orchestration answers `attached`, then the host Open,
  which lists exactly the capabilities the broker listed for that first
  stream; they are pinned for the session.
- **One session across renewals.** The session holds cw-egress's stream for
  its whole life while the relay epochs behind it renew; each epoch it joins
  is an upstream. New requests go to the binding's current epoch, joined at the
  session's next frame after it is admitted, and every later frame of a request follows it to
  the upstream it opened on. So a renewal ends no request in flight, unless
  the epoch that request started on expires first. An older upstream is
  closed once it holds no request. A session holds at most two upstreams, so
  a third epoch waits until the draining one is gone. A successor listing
  fewer capabilities than the pin is not used, and one whose join fails is
  tried again after 1 second, doubling to 30. At most 256 requests are open
  at once, and an id over 128 bytes is a malformed envelope. The routing is
  `codewire-credential-bridge`'s `front_door_router`, which the
  platform-profile carrier shares:
  - an id opens once, and cannot be opened again while it is live or within
    60 seconds of finishing;
  - a frame for an id never opened, or forgotten, gets the bridge's own error
    answer for that id;
  - a frame racing a finished request's answer is dropped;
  - at most 4,096 finished ids are remembered;
  - a response for an id an upstream does not hold ends that upstream, and its
    requests get the error answer;
  - a frame needing a capability outside the pin is answered.

  Only a bad frame, an unreadable envelope or a second Ready ends the
  session. The session reads each message's frame type and `request_id`,
  never a payload, and refusals are counted by reason with no id.
- **Ready.** The broker reads a stream's Ready before it answers, and the
  front door sends its own only after the Open written from that answer. So
  the relay opens each upstream with the Ready of the binding it
  authenticated: the protocol version, the environment id and the
  generation, never anything the front door claims. The front door's own
  Ready, its first frame, is checked once per session and must equal it byte
  for byte. It is consumed, never sent upstream, including after a renewal;
  a mismatch, any frame before it, or none within 30 seconds ends the
  session, counted by a fixed class. So a `cw-egress` on another bridge
  protocol version fails every hosted front-door session closed: cw-egress
  and orchestration roll out together. The broker still checks the Ready
  against the workspace authorization.
- **The frames** are carried unchanged: each `bridge` field is exactly one
  front-door.v1 frame, a four-byte big-endian length and then that many
  protobuf bytes, at most the bridge's maximum message size. Orchestration
  reads only that length and refuses a length of zero, over the maximum, or
  not equal to the bytes that follow, which ends that session. Injection,
  redaction, refresh and every authority check stay in the broker.
- **Bounds.** Each upstream's frames toward the broker hold a stream budget
  of their own inside the environment's, and a broker that takes none for 30
  seconds ends that upstream. A `cw-egress` that takes no frame for 30 seconds
  ends its session; one whose socket is out of credit is not stalled, since
  the broker then sends nothing. The loopback session keeps serving either
  way.
- **It ends** when cw-egress closes it, when the token cw-egress opened it
  with expires, or on a stall. With no epoch left, new requests get the error
  answer. After 60 seconds with no epoch and no upstream, the session ends
  `UNAVAILABLE`, so cw-egress opens it again and the Pod's binding is read
  again: after an unbind or a new generation, this binding's epochs do not
  return. Each upstream ends with
  its epoch, so the epoch's reuse limits above bound everything sent on it.
  An epoch serves one upstream at a time; a second is `ALREADY_EXISTS`.
- **`UNAVAILABLE` means no epoch is running for the Pod's current binding on
  this process yet:** the environment is not admitted, a rebind is replacing
  its relay, or this is not the orchestration replica whose relay holds it.
  The relay is leader-gated, and orchestration runs one replica; scaling it
  out needs the session routed to the leader first. `cw-egress` retries
  `UNAVAILABLE` and `ALREADY_EXISTS` with bounded, capped backoff.
- **Idle.** The broker ends the joined front-door stream once nothing has
  been in flight or received for 120 seconds (#4963; the joined stream in
  "Runtime boundaries" above), which frees the epoch's place for the next
  one; `cw-egress` opens another on demand.
- **The client** (`codewire-egress-node`'s `front_door_session`). `cw-egress`
  keeps one session open for each
  Pod whose front door runs, from the front door's start until the Pod's
  egress pair ends:
  - **Opening.** It reads its token again for every open, never caching it,
    and sends `open` with the Pod's name and UID from that Pod's own
    admission. After `attached` it writes the credential-session tag on its
    own end of a fresh socket pair, then hands the front door the other end;
    the front door admits only a connected stream socket whose tag arrives
    within 2 seconds, so nothing from the network decides that read. The
    hand-off has its own socket, at descriptor 5 in the front door, which
    carries nothing else: `CWHF1 credentials` with that one descriptor,
    answered `CWHF1 session serving` or `CWHF1 session dropped` and a fixed
    code (`kind`, `tag` or `busy`). The front door's syscall filter doesn't
    change: it already receives the descriptors it is handed, and its own
    denials are pinned by a test. A sessions socket that closes or carries
    anything else ends the front door, so the Pod's egress pair restarts
    rather than serving on with no session; a `busy` answer, which one relay
    at a time never causes, ends the pair too.
  - **Relaying.** Toward the front door, each `bridge` payload is written
    unchanged. Toward orchestration, the front door's bytes are cut into
    whole frames, each one `bridge` message; a length of zero or over the
    bridge's maximum ends the relay. It holds at most one frame each way and
    reads no further until that frame is taken, and when either side ends,
    the other is ended at once. The relay parses nothing else, the front
    door's Ready included, and logs only fixed reasons and counts.
  - **One at a time.** When a session ends, its socket closes and the front
    door drains it; only then is the next one opened. So the front door holds
    at most the session draining and the new one.
  - **Reopening.** A Sandbox can end its own session by what it sends, so
    the reopen rate is bounded: the backoff starts at 1 second, doubles to a
    cap of 30, and resets only once a session has stayed attached for 60
    seconds. A clean end of a session that stayed that long, as at the
    token's expiry, reopens within 2 seconds, at a random point, so a node's
    sessions don't all return at once; an earlier end of any kind takes the
    next backoff. `UNAVAILABLE`, `ALREADY_EXISTS` and a transport error take
    that backoff. `PERMISSION_DENIED`, `FAILED_PRECONDITION` and
    `INVALID_ARGUMENT` wait 60 seconds, and `UNIMPLEMENTED` 5 minutes. Every
    wait but the healthy reopen is drawn from the upper half of its interval,
    so none comes out near zero, and each refusal is logged at most once per
    interval and counted.
  - **A second session for the same Pod**, from the same node: orchestration
    ends the first, counted, and the second takes its place in the epoch
    rather than getting `ALREADY_EXISTS`. One from another node is refused
    before any relay work, as above. So a `cw-egress` restarted before its
    old session stalled out is served at once.
  - **Meanwhile,** with no session attached, the front door fails every
    intercepted request closed and the Sandbox's other egress carries on.

**A local VM on a platform profile (#4909).** Such a VM has no local
credential engine: its confined local relay forwards the guest's bridge to
the platform's broker over the owner-local delegation channel, one
delegation epoch at a time. Against an authority that joins the platform's
front-door session, on Linux and macOS alike, the supervisor intercepts such
a boot and the front-door session crosses the delegation; the relay pairs
with the front door before it confines (#6191). Such a boot never starts
without interception, which would hand its agents the platform's real logins
(#6270, #6280). Where the supervisor would skip it, for an authority that
does not join the platform's front-door session or that predates boot
secrets, its log says the skip and its start is refused with the named error
`platform_placeholders_unsupported` and the step that
`credential_service_outdated` gives. An authority the supervisor can't reach
to ask refuses it with `platform_placeholders_unavailable` and `UNAVAILABLE`:
start again once it is reachable. Both are logged as `platform_seed_refused`
with their reason and status, as for the seed call ("Its seed placeholders"
below), and no VM is started. These rules hold:

- **Who opens it:** only the boot's own front door, paired with the local
  relay exactly as with a local broker: the boot's pairing secret, then the
  `C` role tag. The relay joins `DelegateFrontDoor` on its own inherited
  channel, which accepts it only for that channel's admitted delegation and
  only while it lives. The authority keeps the platform's epoch handle (the
  32 bytes of `front_door_epoch`, never logged; any other length is refused)
  and joins `CredentialDelegationService.FrontDoorDelegation` with it, so the
  handle never reaches the relay. An unknown, ended or other owner's handle
  is refused the same way for each, and counted. The guest's loopback
  session can never open a front-door session or name an intercepted host
  (#4221).
- **The environment** comes from the delegation's admitted selection, never
  from a frame.
- **The guest's bridge opens only after the delegation is admitted** (#5957).
  The relay delegates with a Ready it builds from its own environment and
  generation, then sends the guest its Open, and refuses the guest's Ready
  unless every field equals that Ready's. So a relay the platform refuses
  activates no guest epoch: the guest's startup launch waits, within its
  own deadline, for the successor relay rather than ending the boot, and no
  request is ever sent twice. The relay keeps its daemon client through
  confinement for this one call, which consumes it; the bridge stream is
  all that is left on that connection.
- **The platform's broker serves it** as `BridgeEntry::FrontDoor` on the
  same broker as the loopback session: one lease set, one refresh, the swap
  rule (#4722). The entry is decided by the method called,
  `FrontDoorDelegation`, never by a frame. The relay adds no engine, lease,
  decision or material of its own.
- **Its logins carry placeholders.** A delegation epoch whose Open declared
  a front door is paired, so its broker seals Claude and Codex logins with
  placeholders, never the sign-in's tokens. Each one is the lease's
  placeholder, derived by the platform's broker under the owner-local key
  ("Per-environment placeholders"), exactly as a hosted epoch's leases derive
  theirs under their environment's key, whatever the hosted placeholders
  switch says. The local front door
  never swaps: it forwards over the front-door session to that same epoch,
  whose leases carry the placeholder the login delivered. A delegation that
  declared no front door delivers logins as before (#4909).
- **The relay writes the session's Open itself, from a fixed pin.** The
  runner reads the pairing secret within 2 seconds of the connect, before
  the relay's delegation can be admitted, so the relay pairs at once, before
  confinement: the secret, then the role tag. Its Open lists a fixed set,
  `CREDENTIAL_BRIDGE_DELEGATED_FRONT_DOOR_CAPABILITIES` (the front door,
  streamed request bodies, and `websocket.v1`, matching what the platform's
  front-door entry serves). The relay holds that Open until its first
  join is accepted, or 8 seconds after the tag, inside the front door's 10:
  the front door gives all new work to the newest session as soon as it
  opens, so a session opened before its join would answer every new request
  unavailable at each rotation while its predecessor still served. The
  front door's first frame must then be exactly this binding's Ready, byte
  for byte as on hosted, within 30 seconds. The relay checks each frame's
  length against the bridge's limit in both directions.
- **A join is used only when it admits at least the pin.** The relay joins
  only after its delegation is admitted, through the authority, which allows
  one live join per channel, bounded by 10 seconds and never on the
  loopback session's path. An admission that lands after the Open's hold
  (its own bound is 15 seconds) is picked up by the next request, which
  joins then. A join admitting less than the pin is never used:
  the relay logs the missing capability, intercepted requests are answered
  unavailable, and it tries again only after a backoff.
- **An older platform** returns no `front_door_epoch`. The relay then has no
  session to attach, and the boot's logins stay refused: it fails closed.
- **One session per relay process.** A delegated relay is one delegation
  epoch: the authority replaces it with an overlapping successor before 600
  seconds, as it replaces a local broker. Each relay pairs with the front
  door when it starts, writing the credential role tag before its bridge
  Open. The front door gives all new work to the newest session, and the one
  it replaces finishes only the requests already sent on it (#4884). A relay
  never moves a request to another epoch, and once replaced it opens no new
  upstream stream.
- **Within its epoch** the relay keeps at most one upstream stream. The
  platform ends a joined stream after 120 idle seconds; the relay then holds
  the next request while it joins again, bounded by 10 seconds and spaced by
  a backoff from 1 second doubling to 30, so the pause costs the agent no
  failed call. Every join is spaced: one that is accepted but ends sooner
  than the backoff counts as failed, so a guest's frames can't drive joins
  faster than that, and only a join that lasts the backoff resets it. A
  request that arrives while no join can be made is answered unavailable.
  Each join is a new upstream, so a late frame from an ended
  stream never reaches the next one. When an upstream ends with requests
  open, one still waiting for its response gets the bridge's error response,
  and a response already streaming ends early. Every upstream ends with its
  epoch, so the 60-second authority and 2-minute material limits hold, and
  no cache outlives an epoch.
- **Rotation fails closed, and its drain is bounded.** The authority pairs
  the successor before it ends the predecessor, and a predecessor runs until
  its open requests have answered or its epoch expires. With no session
  paired and none draining, a request waits at the front door for the next
  one, at most 10 s, and then fails closed; it is never queued past that or
  sent twice (#6099). While a predecessor still drains, the front door keeps
  serving it and refuses a new request at once instead of waiting. When an
  orchestration replica's drain begins, its relays move to the next leader,
  so it ends every front-door session `UNAVAILABLE` and refuses new ones;
  cw-egress opens the session again on the next replica after its first
  backoff, about a second (#6099). The front door keeps at most two
  sessions, so a third pairing ends the oldest. A request that outlives two
  rotations, or its own epoch, is cut: one still waiting for its response
  gets the error response, and a response already streaming ends early. A
  long streamed response is the case this reaches.
- **Logins are placeholders from the first request.** The relay of an
  intercepting boot sets `front_door` in its delegation's Open, which the
  admission echoes exactly. The platform then seals that epoch's agent
  logins with placeholders from admission, before any front door joins, and
  issues the epoch's handle. A front door that never joins leaves the agent
  with placeholders that work nowhere: it fails closed. Unset, logins are
  delivered as for a boot without interception, and no front door can join.
- **Without a front door the boot fails closed:** a request to an
  intercepted host is refused by the egress broker and counted, never dialled
  directly.

**The relay's router (both carriers, agreed with cw-security on #4909 and
#4001, 2026-11-15 and 2026-11-16).** The relay routes each request to the
upstream it opened on: the local relay within its own delegation epoch (an
idle reopen, or an upstream that ended), and the hosted relay, once it
routes, across epochs as well. It does so as follows:

- **It reads one field.** Each guest frame's request id, only after the
  frame's length is bounded. It never decodes a payload, and nothing from a
  payload reaches a log or a metric.
- **Opening:** a guest `Request` or `Upgrade` with an id that isn't live opens
  it on the current upstream. A live id, or one finished within the last 60
  seconds, can't be opened again: the reuse is dropped and counted, never
  answered or forwarded, since the id's own request would read the answer.
  So is a frame of the other kind for a live id (a `Cancel` on a socket, say);
  the id goes on as it was.
- **Frames the front-door entry never serves** (`EnvironmentProjection`,
  `Ssh`, `CodexLogin`, `ClaudeLogin`) are refused by the router with the
  error response for their id, so no SSH or login flow crosses this carrier.
- **Following:** a request's later frames (body, end, cancel, stream data,
  credit, close) go to the upstream its id opened on.
- **What it can't route gets the bridge's own error response for that id,**
  counted by reason, and the session stays open: an id never opened, an id
  whose upstream has ended, and a frame that needs a capability outside the
  pin. A frame for an id finished within the last 60 seconds is dropped and
  counted, since it races that id's answer. That memory is capped by count
  as well as time, and an id it forgot is treated as never opened.
- **A live request's own frame outside the pin ends that request:** it is
  answered once, its upstream is sent a `Cancel` (a socket's reset), and the
  upstream's later frames for it are dropped for 60 seconds without ending
  that upstream; one later still ends it, failing closed.
- **Responses stay with their upstream.** A response for an id its upstream
  doesn't own is dropped, and that upstream is ended: its open ids get the
  error response, and the session continues on the others.
- **Draining** an old upstream is bounded by its epoch's expiry. Requests
  still open then get the error response.
- **Capabilities are pinned** from the first upstream's admission
  (`front-door.v1`, `request-body-stream`, and `websocket.v1` only where
  served), advertised exactly in the session's one Open, which the relay
  writes itself. A successor that lists fewer is not used: new requests stay
  on the current upstream until it expires, then get the error response
  until a pinned-equal upstream is admitted.
- **Only an unreadable frame ends the session:** a bad length, a length over
  the bridge's frame limit, an envelope that can't be parsed, or a second
  `Ready`, which has no id to answer. Every other refusal is per id.

### Hosted interception (#4001, #4002)

Hosted interception is always on for non-confidential broker-mode Sandboxes
(#4002): a hosted Sandbox's agent credentials go through the front door as a
local VM's do, and the Sandbox holds no real token (owner, 2026-11-19 and
2026-11-21, #4001, #4002). Confidential Sandboxes (`isolation_tier =
confidential`) default to egress TLS interception OFF (passthrough, no
`EnvironmentCa`) so confidential VMs do not have outbound HTTPS terminated at
`cw-egress` unless explicitly opted in with
`CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED=true`. The temporary
`CODEWIRE_HOSTED_INTERCEPTION_ENABLED` and
`CREDENTIAL_HOSTED_PLACEHOLDERS_ENABLED` rollout switches are retired. Each
broker-mode Pod first gets a trust record, written once by whichever comes
first, its first egress admission or its first bind: whether its guest trusts
an interception CA. Every admission of the Pod gives it a CA exactly when its
record says so, so the guest's trust never changes during its life (#5006).
Orchestration then decides interception once, at the Pod's first bind (the
record, the Pod being a broker-mode Sandbox, and for `confidential` Sandboxes
the explicit opt-in switch), and stores it on the binding (#6200; observed on
Dev, 2026-11-24). Every new non-confidential broker-mode Sandbox stores `true`;
direct (non-broker) Sandboxes and non-opted-in `confidential` Sandboxes store
`false`. The stored column stays so pre-cutover Pods keep their decision until
they are replaced. The bind, every
rebind and every credential relay epoch of that Pod read the stored decision,
and so does orchestration's egress service for the Pod's interception CA, its
assignment's host bindings and its leaves, so none can disagree (cw-security,
2026-11-19, #4001). A Pod stored as not intercepted stays so until it is
replaced and gets no agent logins (#4002). A Pod with no stored decision has no
credential epoch, and while hosted egress is on its egress admission is refused
until a first bind decides or it is replaced. An unbound warm member has no
decision yet, and its trust record decides its CA. A Sandbox's next start is a
new Pod with a new record. A record is never changed, and is deleted only when
the API server's complete list of Pods confirms its Pod is gone. That list is
of the sandbox namespace, the one namespace where admission and the bind accept
a Pod, so a live Pod is always on it.

- **The path.** The Sandbox's egress broker in `cw-egress` sends each agent
  host on 443 to the Sandbox's front door. The front door decrypts with a leaf
  of the Pod's interception CA (below) and hands the request, holding only
  the placeholder, through orchestration's credential relay to the
  credential service as a front-door session joined to the Sandbox's
  admitted epoch. The credential service checks authority, swaps in the real
  token, redacts the reply and refreshes, exactly as a local broker does.
  `cw-egress` holds certificates and no credential, and a front door never
  acts for another Sandbox.
- **Which names `cw-egress` serves.** Exact names, plus one-label
  `*.chatgpt.com` for the Codex slot (#6195), where Codex's account routing
  names its workspace origin. The suffix comes only from Codewire's
  interceptable-host table in code (`codewire_access::FRONT_DOOR_HOSTS`), and
  only a binding that selects the Codex slot binds it; no other credential's
  binding gains a suffix, and nothing a profile, a frame or a response says
  adds one. `x.chatgpt.com` is served. These fail closed, never getting the
  credential: `a.b.chatgpt.com`, an empty label (`.chatgpt.com`) and a
  trailing dot are refused, and `chatgpt.com.example`, `xchatgpt.com` and an
  IDN or punycode look-alike of `chatgpt.com` are not under the suffix, so
  they are never intercepted. Mixed case is normalised where the client
  chooses the name (DNS, SNI, Host) and then matched; past the front door
  only the canonical name travels, and anything else is refused. The egress
  broker hands every name under the suffix to the front door, so a deeper
  name fails its handshake there rather than leaving as ordinary egress. The
  front door's leaf, the bridge's route and the credential service's
  routed-origin check each take exactly one label, so no layer is looser
  than the one before it. The swap is unchanged: the placeholder is replaced
  only where it is replaced for `chatgpt.com`, on Codex's model path at the
  origin the session's `accounts/check` recorded, and the agent's
  `chatgpt-account-id` is dropped and the credential's inserted. Any other
  suffix, or the suffix on another port, starts no egress for the Pod.
- **Every connected agent credential.** The Claude sign-in, with `/usage` and
  the plan display working; a Claude subscription token; an Anthropic API
  key; the Codex sign-in, with Codex's account routing; an OpenAI API key;
  a Gemini API key and an Antigravity sign-in (both front-door-only, #6555);
  and GitHub's App login, for Git over HTTPS and `gh` (the GitHub provider
  takes an OAuth login only; a personal access token is not a GitHub
  connection). A credential the Sandbox's profile does not select is not
  bound.
- **GitHub, hosted.** Built and on (`GITHUB_INTERCEPTED`, #4001). With
  GitHub's hosts bound, the broker's rule for them is the local one above,
  with two differences:
  - A request with no placeholder-shaped value is never forwarded untouched,
    with two narrow `github.com`-only exceptions when the binding selects the
    `github` slot:
    1. **Git smart-HTTP challenge (#4001).** A Git request on `github.com`
       (never `api.github.com`) gets GitHub's own challenge: 401 with
       `WWW-Authenticate: Basic realm="GitHub"` and a fixed body, built by the
       credential service, with no lease and no upstream call. Git then asks
       its credential helper, which answers with the placeholder. The challenge
       is given only when all of these hold:
       - the host is `github.com`, never `api.github.com`;
       - the request is on Git's smart-HTTP grammar: `GET …/info/refs` with
         `service=git-upload-pack` or `service=git-receive-pack`, or
         `POST …/git-upload-pack` or `POST …/git-receive-pack`;
       - the binding selects the `github` slot.

       The image's Git predates `http.proactiveAuth`, so without the challenge
       its first `info/refs` request would fail. An anonymous clone of a public
       repository therefore uses the GitHub connection in a Sandbox.
    2. **Unauthenticated public release downloads (#7612).** Because every
       personal credential profile attaches GitHub, `github.com` is always
       intercepted and installers (`curl -fsSL`, `cargo-binstall`, `mise`,
       `asdf`) download public release tarballs without credentials. A request
       is forwarded unauthenticated to `github.com` — with no lease, no
       credential read or injected, and no redirect followed by the broker —
       only when all of these hold:
       - the binding selects the `github` slot and `cw-egress` has already
         admitted `github.com:443` under the Sandbox's network policy;
       - the host is `github.com`, never `api.github.com`;
       - the method is `GET` or `HEAD`, with an empty body (and no streamed
         body) and no query string;
       - the request carries zero credential headers (`Authorization`,
         `x-api-key`, `x-goog-api-key`, `Proxy-Authorization`, `Cookie`);
       - the path matches one of the public release download forms with safe,
         non-traversal segments: `/<owner>/<repo>/releases/download/<tag…>/<asset>`,
         `/<owner>/<repo>/releases/latest/download/<asset>`, or
         `/<owner>/<repo>/releases/latest`.

       GitHub answers with a `302 Found` to `release-assets.githubusercontent.com`
       or `objects.githubusercontent.com` (or `404` for a private repository,
       since zero credentials are sent). The guest client follows the redirect
       through the Sandbox's own egress under its network policy, so no private
       repository credential is leaked or over-scoped and asset bytes do not
       stream through the credential service. Any request on those paths
       carrying a foreign credential or cookie stays refused
       (`selected_credential_only`), and any request carrying a placeholder
       stays refused (`placeholder_outside_route`, zero lease).
    Every other request with no placeholder is refused as now
    (`selected_credential_only`).
  - Network policy: hosted policies are not enforced yet, and the loopback
    route serves GitHub whatever the policy says. The bound hosts serve it
    the same way, so binding them widens nothing. When hosted enforcement
    lands, the credential service asks the same decision (does the policy
    allow both hosts on 443 by rule) before it serves the GitHub slot.

  A lease whose placeholder key could not be read is refused on GitHub's
  hosts as on Anthropic's (#5087), whatever the request carries. Leaves are
  signed for GitHub's hosts once they are bound, from the same selection
  `cw-egress` binds.

  A Sandbox keeps the daemon it started with. A daemon older than the
  `github` slot refuses an Open that carries it, so every credential epoch
  of that Sandbox ends, not only GitHub's: every agent credential, Claude,
  Codex and OpenAI included, stops working there until the Sandbox is
  recreated with a current daemon. That fails closed: nothing is sent and
  no placeholder leaves the credential service (owner decision,
  2026-11-24, #4001).
- **Placeholders, in the local shape.** Each placement carries a
  per-environment placeholder derived as above, under a key the credential
  service holds for that environment (#5017), never stored. The Anthropic
  placements carry their provider prefix before `cwp1_` (#5159), as the local
  guest's do: `sk-ant-oat01-cwp1_…` in Claude Code's login file (and token
  refresh answers), `CLAUDE_CODE_OAUTH_TOKEN`, and `ANTHROPIC_AUTH_TOKEN`, and
  `sk-ant-api03-cwp1_…` only in `ANTHROPIC_API_KEY`. `ANTHROPIC_API_KEY` is
  never set by Codewire, because the swap rule refuses a placeholder sent
  beside a second credential header. Codex's login keeps its unsigned JWT
  shape, and GitHub its own grammar (#5149). A placeholder is recognised by
  its whole value's exact length and charset (with a one-release changeover
  accepting bare `cwp1_…` from earlier releases), never by "starts with", and
  one sent outside the route table is refused, never forwarded. Accepted
  scanner costs: secret scanners will flag a committed prefixed placeholder,
  GitHub push protection may block a push containing one, and partner scanning
  may report it to Anthropic; all are harmless because the placeholder grants
  nothing outside its environment's front door.
- **What the Sandbox projects.** Exactly what a local guest's seed carries:
  the placeholder of the `anthropic` slot (which the API-key and
  subscription-token forms take as a variable), the `openai` slot (which
  `OPENAI_API_KEY` takes with `OPENAI_BASE_URL` retired, #4002), and the
  `gemini` and assistant-channel slots. The sign-in form's and Codex's
  placeholders travel in their delivered logins. With GitHub's hosts
  bound, the set also carries the `github` slot's placeholder, which the
  daemon projects to Git and `gh` as a local guest does; while they are not
  bound, GitHub keeps today's hosted route (Git and `gh` go through the
  loopback ingress as before). The credential service derives the set
  at the intercepted epoch's admission, from the grant the binding gives
  that slot, as that epoch's leases derive theirs, so it arrives with the
  epoch's admission and never apart from it (cw-security, 2026-11-19,
  #4001). A grant evaluation that fails, or a placeholder key the
  credential service can't read, refuses the admission, so no Open is sent
  at all. The admission's response carries the set to orchestration's relay
  in one header value, `x-codewire-credential-bridge-placeholders`, only
  for an epoch the relay said is intercepted; the relay copies it into the
  daemon's `CredentialBridgeOpen.placeholders` whole, or leaves the epoch
  unadmitted, and never logs or forwards the header. A client of credential
  delegation never sets the field, and an Open from one that does is
  refused. The daemon refuses placeholders on an Open when its bind is not
  intercepted, and an unknown, repeated or malformed slot refuses the whole
  Open, never a partial projection. With its bind's interception on, the
  daemon projects as a local guest does with its front door: no loopback
  base URL, and the form's variable holding the placeholder of the active
  epoch. Every process the daemon starts for a user gets this projection
  from one path, whatever started it: a session (`cw run`), `cw exec`, a
  PTY, and the shell SSH serves (#6179; observed on Dev, 2026-11-25). A launch waits for an active epoch, the first or the next after
  one was lost, as long as it waits for its host, so a launch in that gap
  is delayed, never started without its placeholder. Every epoch of one
  environment gives the same slot-only placeholder (#6736), since neither the
  epoch, the profile revision nor the credential ID is a derivation input:
  swapping one credential for another in the same slot keeps already-running
  processes working on their next request, while unsetting a slot leaves its
  placeholder refused with 403 `no_credential_selected`.
  With no placeholder granted, it projects no Anthropic bearer at all, never the
  loopback routes. Before it serves, the daemon installs
  its first egress session's trust (#6072): the CA alone at
  `/codewire/run/egress-trust/ca.pem`, and the container's own system
  bundle followed by it at `/codewire/run/egress-trust/ca-certificates.crt`;
  without a CA, the first file holds a comment and the bundle is absent. A
  trust that is not a CA certificate, or a file it can't write, stops the
  daemon before it serves. Every launch (a session, `cw exec`, the SSH it
  serves) then names the CA as `NODE_EXTRA_CA_CERTS`, the bundle as
  `REQUESTS_CA_BUNDLE` (#7611), and the bundle as `CODEX_CA_CERTIFICATE` while
  the Codex client is selected, never over an image's or the project's own
  value. No placeholder appears in a log.
- **Delivery follows the front door.** A hosted epoch that serves the
  Sandbox's front door delivers Claude and Codex logins with placeholders
  only, or refuses them; it never delivers a real login beside a front door,
  and an epoch that would is refused at admission. A Sandbox whose binding
  turns interception on has its earlier real login file removed.
- **The relay says it on every epoch.** Orchestration's relay sends the
  binding's stored decision as `x-codewire-credential-bridge-intercepted`,
  exactly `true` or `false`; a missing, repeated or other value refuses the
  epoch (#4001, #4002).
- **No real sign-in in a hosted Sandbox** (#4002). A hosted epoch never
  delivers the sign-in's own tokens. One whose Pod is stored as not
  intercepted delivers no Claude, Codex or Antigravity login at all (it is
  refused, `hosted_not_intercepted`, before any lease), so the daemon removes
  Codewire's earlier login file at that denial. Such a Pod keeps its loopback
  routes, without the agents' sign-in features, until it is replaced.
  [Direct delivery exceptions](#direct-delivery-exceptions) has no active rows.
- **Codex's own refresh** (#6197). With the Codex slot selected,
  `auth.openai.com` is one of the Sandbox's exact bound names, and its leaf
  is signed beside `chatgpt.com`'s, for the same grant. Codex's refresh
  there carrying Codewire's managed marker is answered by the credential
  service exactly as a local broker answers it ("Codex's own token refresh"
  above): placeholders and the marker, never a real token, and nothing sent
  to OpenAI. The managed sign-in's real refresh is the credential service's
  own. Any other request to `auth.openai.com` is the user's own and is
  refused before anything is sent, as every own key on a bound host is
  (below), with 403 `invalid_request` as on Claude's token host. So on a
  hosted Sandbox with the Codex slot selected, a user's own ChatGPT sign-in
  inside it does not reach OpenAI.
- **Own keys** (#5555). A request to a bound host that carries
  none of the Sandbox's placeholders (the user's own key, another
  Sandbox's placeholder, or no credential) is refused
  `selected_credential_only` before anything is sent, whatever the network
  policy, until such a request can leave through the Sandbox's own egress.
  The credential service would otherwise send it from the platform's side,
  past the Sandbox's policy and `cw-egress`. Only a host something selected
  names is bound (#5215): on a host nothing selected
  names, the user's own key leaves through the Sandbox's own egress under
  its network policy. To use their own key for a provider, a user leaves
  its managed credential unselected. An own key on a host a selected
  credential names stays refused; serving both is a later decision with
  its own issue.
- **The request id** (#6181). Every answer the front door gives an
  intercepted request, its own refusals included, names the request's id
  in `codewire-request-id`. The id is a v4 UUID from the OS CSPRNG, minted
  per request: never a counter, and derived from no environment, Pod,
  binding, credential or epoch id. The bridge frame for the request carries
  the same id, and so does the credential service's `proxied_request`
  timing line, so a check can pick out its own request's line. A refusal
  given before the request has a frame names a fresh id. A client's own
  `codewire-request-id` is dropped with Host before the frame is built, so
  it reaches neither the credential service nor the provider. The answer's
  header is always the front door's, never the client's or the provider's.
  Knowing an id grants nothing: the agent never speaks the bridge protocol,
  and no frame, cancel or route takes an id from it. The loopback ingress
  and local VMs answer without the header.
- **What the front door serves** (#6290). At each admission, `cw-egress`
  reports every name its own front door has a route for: each exact host on
  443, and the `chatgpt.com` suffix route. The report comes from that
  build's built-in route table, never from an assignment it was sent, so it
  says what this `cw-egress` actually serves. Orchestration keeps the
  latest report per Pod (`sandbox_pod_front_door_hosts`). A first bind that
  would intercept waits (UNAVAILABLE) until a report exists, and is refused
  (`front_door_hosts_unserved`, FAILED_PRECONDITION) when a host its
  selection needs is missing from it, so nothing is stored or delivered.
  The refused names stay on the Pod's row, and the create or start waiting
  for that Pod ends with them: a create fails with code
  `front_door_hosts_unserved` and one sentence naming only the missing
  hosts of the creator's own selection. A host-bound secret's hosts (#4003)
  are in no table a report could list, so the report also says, as
  `bound_routes`, whether the front door serves bound-secret routes at all;
  a first bind whose selection binds a secret's host is refused
  `front_door_hosts_unserved`, naming that host, unless it does. Current
  `cw-egress` reports `bound_routes: true`
  (`crates/codewire-egress-node/src/orchestration.rs`). A later admission
  that reports fewer names (or `bound_routes: false`) for an
  already-intercepted Pod, as when its `cw-egress` rolls to a build that
  lost a route (#6421), keeps every binding: unbinding would send the
  request, placeholder and all, straight to the provider. Instead
  orchestration logs and counts it (`front_door_hosts_shrank`, naming the
  environment, the Pod and the hosts), and that front door answers each lost
  host 403 `route_not_served`, so nothing leaves for the provider. The next
  start is a new Pod, whose first bind is checked as above. Not covered yet:
  a host the `bound` credential kind names (#5043) isn't checked against the
  report.

**Shipped status.** Hosted interception (#4001) is always on for broker-mode
Sandboxes (#4002; the temporary `CODEWIRE_HOSTED_INTERCEPTION_ENABLED` and
`CREDENTIAL_HOSTED_PLACEHOLDERS_ENABLED` switches are retired): the front-door
stream joining an admitted epoch (#4934), `EgressService.FrontDoorSession` (#4906),
the per-Pod CA and its admission to the guest's trust frame (#5051, #5603), the
placeholder keys and their failed-read refusal (#5017, #5087), the bindings
and stored decision with delivery following the front door (#5013, #5023, #5496),
the relay session and its router (#5021, #5439, #5056),
the credential service's CA ensure, leaf signing and sweep (#5170, #5071), the
idle end (#5125), `cw-egress` asking for its front doors' leaves (#5669), the
Open's placeholders with the daemon's projection of them (#5530), one
per-client host selection for local and hosted (#5463), orchestration's egress
service reading each binding's stored decision and asking for leaves through
the Pod's relay epoch, the Anthropic placeholder in `cw exec` and every PTY as
in a session (#6179), GitHub interception (#6237, #6245), Gemini and
Antigravity (#6555), host-bound secrets (#4003, #6794), and the
provider-prefix placeholder form (#5159). `cw-egress` keeps each front door's
session open and reopens it (**The client** above). The journey is
`agent-hosted` in `docs/journeys/network-and-egress.md`.

### Hosted interception CA

With hosted interception on (#4001), each Sandbox Pod has one interception
CA, and only the credential service holds its key.
These rules, ruled by cw-security on #4001, hold from the start. The
`agent-hosted` journey walks them: a rollout, a restart, a warm claim and a
signer outage (#5032).

- **One per Pod, preserved across `standard` hibernate/restore (#7009).** It's a
  random ECDSA P-256 key pair, generated by the credential service at the Pod's
  first admission, bound or not, and never derived from a root. The guest keeps
  the trust of its first session (#5006), so the same CA serves the Pod across
  every `cw-egress` that serves it. When a `standard` Sandbox hibernates, its
  frozen VM memory still holds in-memory trust stores (such as Node.js
  `NODE_EXTRA_CA_CERTS` loaded at process startup), so releasing the
  hibernating Pod's binding parks its CA row (`hibernated_at` set, refused for
  signing while hibernated) rather than deleting it, and the restoring Pod's
  binding insert hands that single environment-bound row over to the new Pod
  UID (`key_pod_uid` keeping the originating Pod's DEK and AAD scope). A
  restoring Pod (`CODEWIRE_VM_RESTORE_GENERATION`) never mints a fresh unbound
  CA before its binding attaches. The CA is never shared across Sandboxes,
  organizations, snapshots or forks, and is deleted on plain stop, failed
  hibernate, expired fallback, resize, or destroy.
- **Its certificate** is a CA with path length 0, keyCertSign and crlSign. A
  critical name constraint excludes every IPv4 and IPv6 address and permits
  no DNS subtree, since the signer's binding record is the host limit. It's
  valid for 400 days. Status shows a Pod within 30 days of its CA's end, and
  past the end interception fails closed.
- **Sealed per Pod.** The private key is sealed in `platform_interception_cas`
  under a DEK in the `platform` scope for that Pod UID. Its AES-GCM
  associated data names the Pod UID, so a row copied to another Pod doesn't
  open. Only this table uses the `platform` scope. The certificate is stored
  in the clear, with the Pod's namespace and name, by which the sweep reads
  whether the Pod still exists.
- **Its environment** is empty while the Pod is unbound. The credential
  service always inserts it empty, or filled from the Pod's live binding if
  one exists. The bind's own transaction attaches it, once; a second attach
  is refused.
- **Who gets what.** Orchestration's `EnsureInterceptionCa` creates the CA
  and returns its certificate only, for the Pod's first session. It's
  idempotent by Pod UID and refuses a Pod whose binding was released. The key
  is opened only to sign a leaf, and only for an attached row whose Pod UID
  and environment match what the Pod's relay epoch authenticated.
  Orchestration asks only for a Pod whose trust record carries a CA, the
  record its first admission or first bind wrote (#6200). A Pod stored as not
  intercepted gets no CA, and a bound Pod with no stored decision is refused
  while hosted egress is on.
- **Leaves** are signed for a public key the front door sends, for the hosts
  the signer passes: exact DNS names, or one `*.<suffix>` for a suffix in
  Codewire's interceptable-host table, which covers one label only. The
  table's one suffix is `chatgpt.com`, for the Codex slot. A leaf is
  serverAuth only, never a CA, and lives at most an hour, never past its CA.
  An unbound Pod gets none. The signer takes its hosts from the hosts the
  session's grants reach, never from the request, which names none. Since
  the CA permits every DNS name, that is the only host limit: an intercepting
  Pod whose selection names no host gets no leaf.
- **The Pod check.** Before a CA is created, the credential service reads the
  Pod by name in the sandbox namespace (`CREDENTIAL_SANDBOX_NAMESPACE`, its own
  setting, never a request's). It must be the named UID, carry
  `codewire.sh/egress=broker`, and not be terminating. A missing Pod or another
  UID is a denial; an unanswered read is unavailable, and worth a retry.
- **Gone with the Pod.** The binding's release deletes the row in the same
  transaction. Every 5 minutes, a sweep reads each unbound row's Pod by the
  namespace and name stored with it. It forgets the row 10 minutes after the
  first sweep that found the Pod absent. Absent means only a definite
  not-found, or another UID at that name. An API error, timeout or refusal
  neither starts nor advances that clock, because a wrongly forgotten CA
  strands a live Sandbox's interception (cw-test-health, #5030). Because hosted
  placeholders are always on (#4002), the credential service refuses to start
  without `CREDENTIAL_SANDBOX_NAMESPACE`: every intercepted admission would
  otherwise fail closed (#4001). The credential service's role can insert and
  read rows, but delete none.
- **Never logged:** no key, envelope or leaf key appears in a log or an error.

### Hosted interception leaves

How the CA above reaches `cw-egress`, and how its front door gets leaves
(#4001 N2). `cw-egress` holds only leaves and their keys, never a CA key or a
credential, and never serves under a CA it made itself.

- **The CA at admission.** At every `Admit` of a Pod that intercepts, bound
  or not, orchestration calls the credential service's
  `EnsureInterceptionCa` with its relay identity, for the Pod `Admit`
  authenticated. It returns the certificate, which
  `AdmitResponse.ca_certificate_der` carries and `cw-egress` sends unchanged
  as the stream's trust frame, so a later bind changes nothing the guest
  sees. The frame carries the CA exactly when the Pod's trust record says
  so, written once by its first admission or its first bind (#6200); a bound
  Pod intercepts only when its binding recorded that at its first bind (#5496),
  which follows the same record. The field is empty only for a Pod that does
  not intercept. An
  intercepting Pod whose CA can't be had is refused `UNAVAILABLE`, never
  admitted with an empty frame: the guest keeps its first session's trust
  for the Pod's life (#5006), so an empty one would refuse every later
  session that carries the CA. It redials instead, and `cw-egress` likewise
  refuses a stream whose certificate the frame cannot carry. `EnsureInterceptionCa` is the one method that takes
  orchestration's relay token alone; every other method still demands the
  whole chain below. It is rate-limited per caller (the relay Pod) and per
  Pod, since the Pod check's API reads cost even when the Pod is real
  (cw-security, #5071).
- **Where.** Both methods are on `broker.v1.CredentialBrokerService`, served
  only on the credential service's private TLS listener.
- **Asking for leaves.** `cw-egress`'s half of the node calls
  `EgressService.SignInterceptionLeaves` with the Pod and the front door's
  P-256 public key, and nothing that names a host. Orchestration
  authenticates the caller as every `EgressService` method does: a bound Pod
  on the caller's node, with interception on. It then asks the credential
  service through that Pod's current relay epoch, authenticated exactly as a
  front-door stream is: the relay token, the Pod's workspace authorization,
  then the epoch's handle. So the environment and Pod UID come only from that
  authentication, and orchestration's own identity alone gets no leaf. Before
  the epoch is admitted, the call answers `UNAVAILABLE`. `cw-egress` asks once
  the guest's self-check passes, and relays only a P-256 key: any other key
  fails the pair's start at the node. It installs every leaf of an answer at
  once and asks again at `renew_at_unix`. A failed ask or a refused install
  is retried after half a second, doubling to a minute, never past the end
  of the leaves installed; a `renew_at_unix` already past or more than an
  hour ahead is retried the same way, never slept on. A freshly bound Pod's
  epoch is admitted within seconds of its bind, so its first set arrives
  that soon too. Until its first set is installed and its first credential
  session is open, the front door holds a stream for a bound host for up to
  8 seconds and serves it once both are, or accepts it then and fails it
  closed as before. Once each has happened it is never waited for again: a
  host no leaf covers fails closed at once, and a gap between credential
  sessions is the request's own short wait for the next. At most as many
  streams wait at once as the front door serves connections; one beyond
  that isn't held and fails closed as before. The asking ends with the pair
  (#6267). The hold is proven by its tests and not yet seen on Dev, where
  `cw create` returns only after the first leaves are in.
- **Which hosts.** Only those in Codewire's interceptable-host table that
  the route of a credential this session is authorized for reaches; a caller
  cannot name one. A session with no such credential, and so an unbound Pod,
  gets none. The table's one suffix is `chatgpt.com`, so a session whose
  grants reach the Codex slot's route gets a leaf naming `chatgpt.com` and
  `*.chatgpt.com` beside that route's exact hosts, and no other session gets
  a wildcard. The signer refuses any other wildcard. The key must be a P-256
  public key.
- **Lifetime.** A leaf ends with its epoch, after an hour, or with its CA,
  whichever comes first. `renew_at_unix` is its half-life. A rebind reissues
  the leaves on the next call. One live set per Pod, epoch, key and host set:
  a repeated call returns that set until `renew_at_unix`, and a grant that
  changes mid-epoch gets a new one at once.
- **Rates.** Per Pod, each limit is 10 calls per 60 seconds; per relay Pod,
  which every Sandbox admission on that orchestration replica shares, 600, so
  a burst of starts fits. Each is held in memory by each credential-service
  replica, so the effective bound is the replica count (two) times that. Shared limits replace them if replicas grow past a
  handful (cw-security, #4001).
- **Records.** Each issuance records the Pod UID, the key's SHA-256
  fingerprint, the hosts and the expiry, and nothing secret.
- **Failing closed.** A signer that cannot issue answers `UNAVAILABLE`, and
  `cw-egress` refuses those hosts with the reason `interception_unavailable`.

### Provider matrix

| Provider | Operations |
|---|---|
| Codex/OpenAI | ChatGPT OAuth and OpenAI API key, the transparent route: every API request, streaming, account header, serialized refresh/recovery and bounded early-401 retry |
| GitHub | OAuth enrollment, protected HTTPS clone/fetch/push, stock gh API/repository/issue/PR workflows through admitted routes |
| Anthropic | API key, Claude subscription token or Claude sign-in (refreshed by the broker), the transparent route: every Claude Code API request, including enterprise accounts using the same API |
| Google | Gemini API key and Antigravity sign-in (front-door-only, #6555): Gemini API requests, Antigravity Cloud Code `POST /v1internal:` calls, local userinfo and managed refresh |
| SSH | Ed25519 generation, standard Ed25519/RSA OpenSSH import, initial private checkout, ssh/scp/sftp/Git-over-SSH |

A Codex sign-in's request, or its WebSocket handshake through the front door,
that the provider answers with 401 forces one refresh and one resend only of a
sign-in last refreshed ten minutes ago or more, by the time stored with the
sign-in, as for a Claude sign-in (#4974): a process in the environment shapes
the request, and every forced exchange rotates the refresh token. The 401 of a
sign-in refreshed more recently is returned as it is, and so is the provider's
401 when the forced refresh fails.
A retry Codewire refuses to lease again, or whose refresh the authority
refuses to begin, is Codewire's denial of the request, as on the Claude route.

av-credential-proxy provides injection and redaction (and GitHub's closed HTTP
policy); Codewire owns the transparent routes and authorization, storage,
refresh, transport and lifecycle. Unsupported hosts and protocols fail closed. The Claude
subscription token is Claude Code's documented `CLAUDE_CODE_OAUTH_TOKEN` login,
proxied like an API key, and the Claude sign-in is Claude Code's own claude.ai
login, refreshed by the broker and delivered as a placeholder-only login file
beside the environment's front door (#3999, #4002; without a paired front door,
no login is delivered). The sign-in token the
route injects carries every scope the sign-in granted (`user:profile`,
`user:sessions:claude_code`, `user:mcp_servers`, `user:file_upload` and
`user:plugins` besides `user:inference`), and the route admits any
`api.anthropic.com` path, so a Sandbox process reaches the whole claude.ai
account through the route, not only inference, as the transparent route
intends. There is no other
subscription-OAuth workaround or raw provider fallback.

### Direct delivery exceptions

**None active (#4002).** Provider material stays behind the proxy, front door,
signer or executor in every placement. Both former direct delivery exceptions
(real Codex ChatGPT tokens in `auth.json` and real Claude sign-in tokens in
`~/.claude/.credentials.json` `claudeAiOauth`) are retired in hosted Sandboxes
and local VMs alike, and `LoginDelivery::Real` has been removed from the
credential broker:

- beside a paired TLS front door (hosted Sandboxes and local VMs), `codex_login`,
  `claude_login` and `antigravity_login` seal per-environment placeholders only
  (with an unsigned allow-listed placeholder ID token for Codex), never real
  provider tokens;
- without a paired front door (a hosted Pod stored as not intercepted, an
  unpaired local VM broker, or a local VM delegation that declared no front
  door), the broker refuses every agent login before any lease
  (`hosted_not_intercepted` or `front_door_not_paired`), and the daemon removes
  any pre-cutover Codewire-owned login file within 2 minutes while leaving
  user-owned logins untouched.

The daemon's removal rules and snapshot/state-disk scrubbing rules below remain
permanent (cw-security, #4002) so any home volume or local VM state disk
stopped before the cutover loses its pre-cutover real login file on its next
start, while a user's own `claude /login` or `codex login` is never touched.
The conditions below govern placeholder login delivery.

The broker delivers the login only when all of these hold: the environment
is a hosted Sandbox, or a local VM whose platform delegation is authenticated
by the creator's own OAuth login (`sub` equals the VM's pinned creator; never
a `cw_` API key) and selected a profile; its Codex selection comes from the
creator's own profile (for a hosted Sandbox, one whose personal-owner consent
the creator confirmed with a sign-in, never a user token (#5688); for a local
VM, the creator's personal platform profile); the Codex grant carries its
dedicated `codex-login` permission; and the credential is the creator's own
Active ChatGPT (OAuth) login, not an API key and not one that needs Reconnect.
Organizations never hold OAuth logins. The broker checks this around every
material read, again after any refresh, and before sealing. It refreshes first
unless the access token stays valid for 30 minutes (capped at half the token's
lifetime), through the same serialized refresh proxied requests use. It seals
the login to a fresh recipient key the daemon holds, bound to the environment,
its generation, the request, the recipient, a deadline of at most 30 seconds
and the exact credential version; the sealed format has no refresh-token
field. Orchestration's credential relay passes on only ciphertext. The daemon
asks only on a bridge epoch whose broker advertised `codex-login`, which the
relay copies into the epoch's Open, so a broker that does not serve it never
receives the request.

The broker delivers the Claude login under the same conditions, with the
Anthropic slot in place of the Codex slot: a hosted Sandbox, or the creator's
own local VM through its platform delegation as above; an Anthropic selection
from the creator's own personal platform profile (for a hosted Sandbox, one
whose personal-owner consent the creator confirmed with a sign-in) or, for a
local VM, from
its selected local profile as for Codex (#4714); the Anthropic grant's
dedicated `claude-login` permission;
and the creator's own Active Claude sign-in, never an Anthropic API key, a
Claude subscription token (`claude setup-token`) or one that needs Reconnect.
It refreshes, checks and seals exactly as for Codex, through the sign-in's own
rotation journal; the sealed format carries the access token, its expiry, the
granted scopes, the plan, the rate-limit tier and the refresh time, and has no
refresh-token field. The daemon asks only on an epoch whose broker advertised
`claude-login`.

A delivered placeholder login carries only this environment's placeholder,
never a real bearer token for the creator's ChatGPT or Claude account (#4002).
The broker still checks that a Claude sign-in carries only the six Claude Code
login scopes before sealing its placeholder login, and removes Codewire's login
file within 2 minutes on denial or ~14 minutes on lost authority (the permanent
removal rules above also scrub any pre-cutover real login file left on a stopped
disk or volume).

A local VM's delivered login lives on the VM's state disk: a stopped VM keeps
it until its next boot or its expiry (about 8 hours for Claude), and any copy of
that disk carries it too. At every boot the daemon removes Codewire's Codex and
Claude logins that no writer keeps for that boot and owner, whatever the reason:
the agent is not selected, there is no bridge, or the home is of another
placement. The guest also records which environment the disk last booted as
(`/state/codewire/login-environment`); when a disk boots as another
environment, such as a copy, it removes both before any writer or workload runs,
so a copy never serves the source's login, not even while a writer would keep
it. Each removal recognises only a file Codewire wrote; the user's own logins
stay. Whoever holds the creator's saved `cw` login on the host
can obtain the token, as they can by starting a local VM of their own.

A local VM's start returns once each agent login its profile delivers is in
the guest, or the guest has settled without it (not selected, the user's own
login, or refused), waiting at most 10 s; past that the start still returns,
and the login lands when it arrives (#6123). The guest daemon reports this as
the `agent-logins` health diagnostic: healthy once each of its login writers
has had a first outcome that doesn't retry soon. The supervisor asks for it
every 100 ms after the VM is running, so a settled login adds no visible
delay, and `cw` prints one note only when the bound was reached. A daemon from
before this reports no such diagnostic and isn't waited for.

A local disk snapshot (`cw snapshot create`, on Linux or a Mac) is a durable
copy of a stopped VM's disks, so it must never hold a delivered login. It holds
copies of the VM's state disk (`/workspace`, the workload user's home,
Codewire's native Codex home), its Docker data disk and its active image root;
never the seed, the host-side SSH host key, any Mesh state, or a Mac VM's
helper configuration and machine identifier. Capture clears its private copy of
the state disk, never the source, with e2fsprogs confined to that one copy: on
Linux the host's, under Landlock and seccomp; on a Mac the local VM runtime's
pinned build, admitted and re-hashed before each use, under a deny-default
Seatbelt profile. Capture finds every program it needs before it copies
anything:

- a settling `e2fsck -f -p` first, which also replays a journal a forced stop
  left, so no later replay can undo a removal;
- in the native Codex home, `auth.json`, and in the home's `.claude`,
  `.credentials.json`, each removed when it is Codewire's by the daemon's own
  rules (the same functions the daemon removes by): Codex's in ChatGPT mode
  with the refresh token `codewire-managed-no-refresh-token`; Claude Code's
  with the refresh token `codewire-managed-no-refresh-token-` and its
  32-character nonce, or an empty refresh token beside the `codewireManaged`
  marker (Claude Code's copy once Codewire's login was refused);
- beside each, the daemon's temporaries (`.auth.json.codewire.*` and
  `.credentials.json.codewire.*`): a write in progress (`.new`) removed
  unread, any other removed when it holds Codewire's login;
- each removed file's blocks are zeroed first; every debugfs call fails the
  capture on any error it reports, and a path is taken as absent only from its
  parent's own listing;
- a second settling `e2fsck -f -p`, then every free range in the block bitmaps
  is punched out of the copy (`FALLOC_FL_PUNCH_HOLE` on Linux, `F_PUNCHHOLE`
  on a Mac, which refuses a range that is not whole blocks of the host
  filesystem), and so is every unwritten extent and every block past a file's
  end (the guest reads neither), and samples of each range are read back as
  zeros, so a token an earlier rewrite or deletion left in a freed block, even
  one since given to another file without being written, is gone too. Every
  file is read from one confined debugfs session, which must answer each
  in-use inode exactly once; a file mapped by indirect blocks is handled as
  one mapped by extents. An fs-verity file keeps its Merkle tree and
  descriptor from its size rounded up to 64 KiB, where ext4 puts them and the
  kernel reads them to verify every page; its blocks between its end and
  there, and its unwritten extents, are punched like any file's.

Punching changes only the copy. Where the copy is a clone (btrfs, XFS,
APFS), the source VM's disk keeps its own blocks, and blocks the host frees
keep their data until reused, protected only by the host's disk encryption
(FileVault on a Mac).

A recognised Claude Code store is removed whole: any other member Claude Code
kept in it, such as an MCP sign-in, is not in the snapshot. The user's own
logins, and anything else the VM wrote (a `.env` file, shell history, the
command lines of its sessions), stay in the snapshot, which is private to the
creator on that host. A snapshot that cannot be cleared is not kept. An
environment created from a snapshot boots as a new environment: the guest
clears both agents' Codewire logins at its first boot, before any writer or
workload runs, and the new environment's own selection delivers a fresh login
under its own authority. Its credential profile and sources are resolved again
from its own create request. Capture records the platform account the `cw` is
signed in to (server, organization and user), read from its saved login
alone, or none when that cannot tell (an API key, a server override, no saved
login); a create from the snapshot is refused when both it and the snapshot
record an account and the two differ. This guards against an accidental
mix-up of accounts on one host; it is not an authorization boundary: the
supervisor's socket is the owner's alone, and the client supplies the account.
`cw login` and `cw setup` keep the verified account in `account.json` beside
the platform config: they remove the old record before saving the new login,
then write the new one atomically, so a failed login leaves no account rather
than another user's. A value the supervisor would refuse (empty, over 256
characters, surrounding space or a control character) records no account. A
login saved before this record existed records no account until the next
`cw login`, and a re-login with an older `cw`, which does not know the file,
can leave a stale one beside the new login; `cw logout` removes it.

**Clearing a local VM's state disk (#6277).** A local VM's own state disk is
cleared by the same steps, in place, before a boot that intercepts when the
disk may still hold a pre-cutover delivered login. Direct delivery of real
sign-in tokens is retired (#4002), so new boots never write a real login to
disk; however, a pre-cutover boot that did not intercept (such as one made by
`cw` v0.4.31 and earlier, or before #4002 retired direct delivery and the
`egress-intercept` `off` rollback) could have written a real login onto the
disk, and each rewrite of it left the earlier copy in a freed block. A root
process in a later guest can read the raw disk, so that copy would be a real
token within an agent's reach: the user's own sign-in, or, on a platform
profile, an organization's credential. A reader that doesn't replay the journal
sees more: a disk copied while its guest runs, as a VM checkpoint's is, shows
the old login as the current file until the journal is replayed (measured on
#6277).

- **The marker.** The supervisor keeps `state-disk-cleared` in the VM's
  directory beside its disks. It is written when the VM's state disk is made
  and after each clearing. It is removed before the runner starts any boot
  that doesn't intercept. A VM created from a disk snapshot gets one, since
  capture cleared the snapshot; a VM restored or forked from a VM checkpoint
  gets one only when that checkpoint recorded it (below), never from its
  source VM's marker. Each write and removal fsyncs the file and the
  directory before the boot goes on.
- **The clearing.** When a boot will intercept and the marker is missing, the
  supervisor clears `state.raw` before the runner starts, holding the VM's
  `vm.lock`, with its VMM proven dead and no process holding the disk open:
  - the first `e2fsck -f -p` must exit 0 or 1 (1 is its journal replay or a
    preen fix); anything higher stops the clearing before any other write;
  - Codewire's logins and temporaries are zeroed and removed by the rules
    above; the guest's cw runtime selection stays, since the disk boots as
    the same environment;
  - a second `e2fsck -f -p`, which must also exit 0 or 1, or the clearing
    has failed and nothing is punched; then every free range in that final
    check's bitmaps is punched out of `state.raw`, and samples are read back
    as zeros.

  Only then is the marker written, and the boot goes on. A crash part-way
  leaves no marker, so the next start clears again.
- **A clearing that fails refuses the boot** with `state_disk_not_cleared`.
  The supervisor's log records the step that failed (`state_disk_clear
  outcome=failed step=…`), and the message points to that log. It gives the
  ways out: start again;
  sign the provider out (`cw credentials`, or the provider's own page), then
  start once with `--start-with-uncleared-disk`; or recreate the VM. That
  override applies to one start, is logged as `state_disk_clear
  outcome=overridden`, and leaves the marker missing, so the next start
  clears again. It is refused for a VM on a platform profile, whose
  credentials are not the user's to accept that risk for: only a successful
  clearing or a new VM starts it.
- **An older supervisor.** One below protocol 27 never clears and ignores the
  override, and a `cw` update replaces it only once none of its VMs runs.
  So `cw` refuses a start, restart, restore or fork that may intercept (the
  VM, or a checkpoint's source, has a credential profile or secrets)
  through one, naming its protocol and the way out: stop the local VMs it
  serves so `cw` replaces it, then run the command again. The same
  one-command override goes ahead with a note, except on a platform profile.
  A boot the supervisor starts by itself, such as a session's start, isn't
  guarded until the supervisor is replaced.
- **The host's limit.** Clearing changes only this VM's image. A VM
  checkpoint that shares its blocks by reflink keeps its own copy (below).
  Host blocks the punching frees keep their data until reused, protected only
  by the host's disk encryption: FileVault on a Mac, LUKS or similar on Linux.
  An unencrypted Linux host has the same limit as a Mac without FileVault. A
  token already copied elsewhere, by an agent or into a backup, is fixed only
  by signing that provider out.

A hosted disk snapshot (`cw --cloud snapshot create`) is a kept copy of a
stopped hosted environment's workspace volume, private to its creator. Capture
never edits the source. It restores a raw snapshot of the volume into a clearing
Sandbox, a Kata VM with no network, credentials, service-account token or
binding, whose only process is a fixed `cw` command. That command recognises
Codewire's files by the daemon's own rules, as local capture does: in `~/.codex`,
`auth.json` and `.auth.json.codewire.*`; in `~/.claude`, `.credentials.json` and
`.credentials.json.codewire.*`. Each is overwritten with zeros, flushed, then
unlinked, and a recognised Claude Code store goes whole. It also unlinks, without
zeroing, the source's sessions (`~/.codewire/daemon/sessions`, with their command
lines and output), managed agents' books and temporary files (`~/.codewire/tmp`,
where a Block workspace keeps `/tmp` and `/var/tmp`). A symbolic link at any of those paths,
or at an agent's home, and a login file over 1 MiB, fail the capture: the daemon
delivers through neither, but clearing can't show that nothing is there. Any error
fails the capture, and the capture then deletes the raw snapshot, the clearing
volume and anything else it made, retrying until they are gone. Only after the
clearing Pod is gone is the kept snapshot taken. Only the environment's creator may
capture it, because the exception below assumes the snapshotter owns the
credentials on the disk.

`cw --cloud create --snapshot` makes a new environment from a kept snapshot, and
only the snapshot's creator may. Its disk is restored from the snapshot, its guest
starts identity-free and binds as any cold create does, so its environment id,
daemon token and Mesh node are its own, and its credential profile and sources
come from its own create request. Before any login writer starts, a bound hosted
daemon reads the environment id recorded in `~/.codewire/login-environment`. When
that isn't its own, it removes both agents' Codewire logins by the daemon's own
rules, as a local guest does at its first boot as another environment, then records
its id. The environment's own selection delivers fresh logins under its own
authority.

**Exception, owner, 2026-10-30 (#3046):** unlike local capture, which punches every
free range, hosted capture clears the current token files only, so an older copy
of a delivered token that an earlier rewrite left in a free block of the volume
stays in the kept snapshot and in every environment made from it, and so may the
blocks of the unlinked sessions and books. The owner's
reason: "if someone's snapshotting something, then they should expect for those
credentials to be in it. I don't think that we need to spend, like, super long
time to zero it out." This holds because of three properties, and a change to any
of them reopens the decision:

- a guest reaches a commodity volume only over virtio-fs, as files, so it can't
  read a free block;
- the snapshot stays on its volume's own LUKS key at rest, private to its creator
  (its fork shares that key);
- no copy of it leaves as raw blocks: the planned R2 copy copies files, and block
  backups (#2238) aren't enabled for it.

A left-over copy stays valid at the provider until it expires: about 8 hours for
Claude. OpenAI publishes no lifetime for the Codex token. One measured token lived
10 days (`exp - iat` = 864000 s), read on 2026-10-31 from a workstation Codex CLI
sign-in whose file was last written on 2026-10-24. It was not a Codewire-delivered
token, whose lifetime may differ, so the code reads each token's own `exp` rather
than assuming one. Neither is shortened by this path.
Confidential environments are never snapshotted.

**Intercepted `standard` live-checkpoint direct keep (#7140, #7242):** a live
capture (snapshot, checkpoint, or ephemeral fork) of a running or VM-paused
`standard` Sandbox whose live `workspace_bindings.interception` is `true` never
held real provider credentials in guest memory or `state.raw`, and offline ext4
clearing would corrupt the Cloud Hypervisor memory image. When trusted host
`cw __pod-runtime` seals `checkpoints/snapshot` and `snapshot-checkpoint/`,
strips any stale `runtime/hibernate`, `checkpoints/in`, and `checkpoints/out-*`
trees while the VM is paused, verifies exact directory entries, `O_NOFOLLOW`
regular-file identities, `config.json`/`state.json` SHA-256 digests, and
`memory-ranges` length, fsyncs their parent directories, and emits host-observed
`vm-snapshot-record {"event":"captured",...,"verified_clean":true}`,
orchestration takes the kept `VolumeSnapshot` directly from the paused source
volume without spawning a separate Kata clearing Pod or second `VolumeSnapshot`.
Any capture that is stopped, non-intercepted, disk-only, or lacks host-observed
`"verified_clean": true` (including older `pod-runtime` Pods during rolling
upgrades) fails closed onto the raw-snapshot plus Kata clearing Pod path.

A Block workspace volume (#3718), which the guest formats and reads block by
block, breaks the first of those properties, so the exception does not apply to
it. Its raw snapshot records the source's volume mode, and its restore reaches
the clearing VM as a device. Inside that VM, never on the host, the clearing
command settles the filesystem with `e2fsck -f -p`, clears its files by the
rules above through `debugfs` on the unmounted device (zeroing each removed
login's blocks and proving each removal from its directory's listing; a symbolic
link at an agent's home, at a login or on the way to a cleared tree fails the
capture, as does a name in a cleared tree holding `"`, `\`, a control character
or bytes that are not UTF-8, which `debugfs` can't be handed back, and a cleared
tree of more than 100,000 entries), settles it again, and then wipes every block a guest cannot read through the filesystem:
each free range, and each file's unwritten extents and blocks past its end. A range
is discarded, and its discard proven by canaries written over its first and last
aligned granule beforehand. A range whose canary survives, a range too small to
hold a whole granule, a range's unaligned edges and a device that takes no
discard are overwritten with zeros instead, and every byte written is read back
from the device as zeros. Nothing mounts the device, so the container holds no
`SYS_ADMIN` (#4013). An `e2fsck` that cannot fix the filesystem without asking,
a removal that can't be proven, and any wipe or read-back failure fail the
capture; nothing is retried
with `e2fsck -y`. The Filesystem path, and with it the exception, goes when the
virtio-fs workspace path is removed at the Block cutover.

A VM checkpoint (`cw checkpoint create`, Linux or a Mac) is a running local VM's
memory, device state and disks at one instant. Memory cannot be cleared the
way a disk copy is, so a checkpoint may hold the creator's own delivered Codex
or Claude Code sign-in: in the daemon's memory, in the page cache of its
files and in any agent process that read it. The owner accepted that on
2026-10-25: a checkpoint holds it until the provider's expiry (about 8 hours
for Claude), is private to the creator, stays on the creator's host
(`locations` is always `local`) and is never exported. Its disk half is not
scrubbed either: the memory refers to the disks exactly as they were. When a
checkpoint is restored or forked, the guest resumes with its workload frozen,
reseeds its RNG with host entropy, and moves to the new boot's identity before
anything runs: the daemon's token and credential bridge identity, the network
key and the machine-id are re-keyed, every connection admitted with the old
token ends, and the old token is refused. A fork is a new environment: before
it thaws, the guest removes Codewire-written logins, as a disk's first boot as
another environment does, and the fork's own selection delivers fresh ones
under its own authority. An in-place restore keeps its environment's logins,
and the writer rechecks them under the new generation. Agent processes that
were running at capture keep the copy they held until it expires. The
manifest records only references and hashes, never resolved values.

A checkpoint records whether the VM's state disk was cleared when it was taken
(`state_disk_cleared`, from the marker above). Its disk half is never cleared
afterwards and a checkpoint is never removed automatically: it is the user's
data. `cw checkpoint ls` and `cw checkpoint inspect` flag one that may hold an
earlier real sign-in, and name `cw checkpoint rm`. That is a pre-cutover
checkpoint taken without interception, which may hold a real sign-in written
before #4002 retired direct delivery, and one whose
`state_disk_cleared` is absent or false: absent on every checkpoint taken
before #6277, false on one taken after a start with the override below, which
intercepts with no marker. While interception is
on, a restore or fork of a flagged checkpoint is refused by name, because a
restore can't be cleared first: its memory refers to its disks as they were.
One taken without interception stays refused outright. One taken with
interception whose record is absent or false is refused unless that one restore or
fork passes `--start-with-uncleared-disk`, which a platform profile can't, as
above. A VM restored or forked that way has no marker, so its next cold start
clears its disk.

On a Mac (#4654) the saved state `state.vzsave` holds the same memory. It
and the helper's `vz.json` are sealed 0400 and pinned by their sha256, and
the host never parses the state. Three things differ from Linux:
- Virtualization.framework has no VMGENID device, so the guest's resume step
  is the only RNG barrier: Codewire's guest services must draw nothing secret
  between the resume and its reseed.
- So that guest memory does not leave the Mac through backups, the snapshot
  store and each VM's `checkpoints/` carry Time Machine's exclusion; that is
  what keeps their contents off a backup disk. Spotlight reads no saved state:
  no importer handles `state.vzsave`, and its never-index marker is ignored
  on macOS 27, so none is written. Every guest-written file (VM disks, console
  logs, checkpoints, the snapshot store and the OCI layout) lives under
  `engine.noindex/`, and host diagnostic logs live under `logs.noindex/` (and
  `logs.noindex/` under the credential root for `brokers.log`), which Spotlight
  skips even when the state root or `CW_MESH_DATA_DIR` sits in a visible folder
  (#5830). Top-level files in the state root are `.db`, `.lock` or `.json`, none
  of which has a Spotlight importer. Measured on macOS 27.2.1 with `.raw` disks
  and token files under `engine.noindex/vms/sub/`: `mdfind` found none on
  Spotlight's own indexing or after `mdimport`, whereas a plain folder in the
  home folder was indexed both ways. Time Machine excludes the whole
  `engine.noindex/vms/` tree (#5900), as it excludes `checkpoints/` and the
  snapshot store (an existing root gets the exclusion on its next start,
  including after migrating `engine/` to `engine.noindex/`). A
  capture is refused when the local VM state root is inside a folder a sync service copies (iCloud Drive,
  `~/Library/CloudStorage`), and warned about under `~/Desktop` or
  `~/Documents`, which iCloud may sync.
- APFS clones share blocks, so a removed checkpoint stays readable on the
  disk, and in Time Machine's local snapshots for about a day, unless
  FileVault is on. With FileVault off, the host's first checkpoint says so.

The platform broker admits a local VM's login for any delegation
authenticated by the creator's own OAuth login (`oauth_bearer_only`; never a
`cw_` API key) that selected the creator's personal profile: the platform
cannot tell which process holds that login. That the login reaches only the
creator's own VM is enforced by the host's `cw`, which opens a VM's
delegation only with the saved OAuth login whose `sub` is the VM's pinned
creator, never with an API key. The host's broker lists both logins on the
VM's bridge epoch and passes each request through that delegation to the
platform broker. The VM's guest daemon (root) writes Codex's login in
Codewire's native Codex home and Claude Code's in the workload user's
`~/.claude/.credentials.json`, giving every file it creates to that user
before anything is written, and only ever reading or replacing that user's
files. A local profile serves the store owner's own Codex sign-in and Claude
sign-in: the local authority admits each only as the owner's Active login in
its slot (Codex, Anthropic) of the VM's selected local profile, and the local
broker checks the same again before leasing it
(`codewire-local-credentials` `broker_channel/login.rs`).

The workspace daemon writer follows these rules for
the files it owns:

- Your own login wins. An `auth.json` whose refresh token is not Codewire's
  placeholder is never touched.
- `codex logout` stays logged out until Codex is re-selected or the Sandbox
  restarts.
- While Codex is selected, Codewire's `config.toml` is always there and
  sets `sandbox_mode = "danger-full-access"`, so Codex started any way
  (`cw run codex`, `cw exec … codex`, a shell) runs without its own inner
  sandbox: the environment is the boundary, as for managed Codex, and Codex's
  sandbox would otherwise deny the SSH agent socket and the network (#4956).
  So the agent can sign with the SSH agent (for example, to push) and reach
  what the network policy allows, as any process in the environment can.
  It leaves `approval_policy` at Codex's default, so a person in Codex's
  terminal UI keeps its approval prompts; managed Codex's `never` stays in
  its own launch. Codex flags such as `--sandbox` still override the file.
- When no login is delivered, the same file also names the proxy as Codex's
  provider; with a delivered login it holds only the sandbox line, so Codex
  uses its built-in provider. Codewire owns that file only while its first
  line is `# Managed by Codewire. Delete this line to manage this file
  yourself.`
- A denied delivery (an API key, a credential needing Reconnect, a revoked or
  organization-owned credential, Codex not selected) removes Codewire's
  `auth.json` at the next check, within 2 minutes.
- When the whole runtime loses credential authority (the creator leaves the
  organization, consent is withdrawn, the environment stops running), the
  broker ends each bridge epoch instead of answering, so the daemon sees only
  unavailability. It therefore deletes Codewire's `auth.json` after 10 minutes
  of failed checks while the bridge keeps failing, about 14 minutes at most
  after authority is lost (the first failed check comes within 2 minutes and
  the removing one within 2 minutes after the 10), and at once when the
  delivered token has expired. A brief unavailability changes nothing.
- A crash or revocation in the middle of a write can leave a temporary copy
  beside the file. The daemon removes such Codewire temporaries when it
  starts; a file set aside because it was yours stays.

For Claude Code's `~/.claude/.credentials.json` the writer applies the same
rules to `claudeAiOauth`:

- Codewire's part of the file is `claudeAiOauth` and a top-level
  `codewireManaged` marker. Every other key in the file (for example
  `mcpOAuth`) is read and kept; the file is replaced atomically with mode
  0600, never through a symlink.
- Your own login wins. A `claudeAiOauth` whose refresh token is not
  Codewire's placeholder (after `claude /login` in the Sandbox, for example)
  is never touched.
- Beside the paired TLS front door, the delivered `claudeAiOauth` carries the
  environment's `sk-ant-oat01-cwp1_...` placeholder access token and a managed
  placeholder refresh token. Each newly delivered placeholder login keeps at
  least about 25 minutes of life and gets a new placeholder refresh-token
  nonce, because Claude Code remembers a refused refresh token for the life of
  its process. When Claude Code refreshes on its own within 5 minutes of
  `expiresAt` (or when Anthropic answers one of its own account calls such as
  profile, settings or `/usage` with 401), the front door terminates
  `POST https://platform.claude.com/v1/oauth/token`, validates the managed
  refresh token, refreshes upstream if needed, and returns the same
  environment placeholder without exposing a real token. Claude Code rereads
  the file when it changes, so a running session picks up updates without a
  restart.
- `/logout` (which deletes `claudeAiOauth`) stays logged out until Claude is
  re-selected or the Sandbox restarts.
- A denied delivery (an API key, a setup token, a credential needing
  Reconnect, a revoked credential, Claude not selected in its sign-in form)
  removes Codewire's `claudeAiOauth` at the next check, within 2 minutes, and
  the same lapse, expiry and leftover rules as for Codex apply.
- The broker delivers only the six scopes above. If a refresh ever stores a
  scope beyond them, delivery is denied (and Codewire's login removed) until
  that is reviewed.

A Claude sign-in selects the Anthropic client's sign-in form: with interception
active (all local VMs and intercepted hosted Sandboxes, #4002),
`ANTHROPIC_BASE_URL`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY` and
`ANTHROPIC_AUTH_TOKEN` are all reserved and removed, because they would outrank
the placeholder login file. Claude Code talks directly to `api.anthropic.com`
and `platform.claude.com` through the TLS front door, where the broker swaps
the placeholder bearer for the real access token.

### Accepted exception: the README download URL token

The retired direct delivery exceptions above covered provider material that
Codewire held (none remain active; #4002). This one is different: a value
GitHub mints, which reaches a Sandbox through an admitted GitHub API request.
It is accepted so that plain `gh repo view` works.

- **What:** `GET /repos/{owner}/{repo}/readme` on `api.github.com`, GET only and
  with no query (no other ref or directory), is admitted for stock `gh`. For a
  private repository GitHub's answer includes a `download_url` carrying a
  short-lived token that GitHub minted for that one file. Anyone holding the URL
  can download that file from anywhere until the token expires.
- **How it arrives:** in the README response body, through the GitHub API
  route. The broker does not rewrite response bodies; it redacts only the
  credential it injected (the owner's GitHub login), which never appears.
- **Why it is accepted:** the token reads only that one file, which the
  checkout already holds through Git, and it expires quickly. It grants
  nothing else: no other file, no write, no other repository, and not the
  owner's login.
- **Nowhere else:** no other admitted route returns such a token. The contents
  API is not admitted, and the pull request files listing returns `raw_url`
  and `contents_url`, which carry none. Whether GraphQL (admitted as one
  family) or an HTML body media type exposes signed attachment URLs has not
  been checked.

The policy entries in the credential-bridge ingress classifier and the
broker's GitHub grammar cite this section.

### Actions reads and the one redirect the broker follows

An agent reads why a check failed with `gh run list` and `gh run view --log`
(#5737). A job's log is repository data the agent may read; nothing here
writes.

- **What is admitted:** GET only, on any repository the GitHub connection
  reaches, as the pull request paths are: a repository's workflow runs, one
  run, its jobs and an attempt's jobs, one job, its workflows and one
  workflow, a check run's annotations, and the two log downloads (one job's
  log and one run's logs). No re-run, cancel, dispatch, artifact, cache,
  secret or variable path. The query names `gh` sends for runs (`branch`,
  `event`, `status`, `actor`, `created`, `head_sha`, `exclude_pull_requests`
  and `filter`) join the existing bounded list.
- **The log redirect.** GitHub answers both log downloads with a 302 to a
  short-lived signed URL on another host. Anyone holding that URL can read
  the log until it expires, so it is a credential, and it never reaches the
  guest. The broker follows that one redirect itself:
  - only from a 3xx answer to GET on the two log paths, and only once: a
    redirect from the second request is refused;
  - only to `https` on port 443 with no userinfo, to a host matched exactly
    from a fixed list of GitHub's log hosts. Azure blob storage hosts are
    listed by their exact account names, the ones GitHub was seen
    redirecting to, never by a pattern or the `blob.core.windows.net`
    suffix: account names are first-come, so a pattern would accept an
    account anyone can register. A same-shape name outside the list is
    refused, and a test pins that;
  - as a fresh GET carrying no credential, cookie or header from the guest or
    the first request, on the same client settings as the first hop, to the
    address the broker pinned for that host at its start (below), and with
    its own deadline. TLS sends the redirect's own host and verifies the
    certificate for it against the normal roots, so the pinned address only
    chooses where to connect;
  - streaming the body back under the existing response cap and redaction.
    The guest gets the body, the final status, and `Content-Type` and
    `Content-Length` only, never `Location` or the signed URL, in a
    response, an error or a log line. The signed URL's query is never
    logged or put in a trace.
- **Where a log host's address comes from.** A broker that serves GitHub
  looks up every log host on the list at its start, before it confines
  itself, at the same time as its providers' hosts, as for #5286 above. The
  confined broker does no DNS, so no log host is ever looked up for a
  request.
  - Each name's addresses go through the same classification as every
    provider host's: a private, loopback, link-local or metadata address is
    refused. The admitted ones are pinned for the broker's life.
  - A log host that doesn't resolve, or resolves only to refused addresses,
    is dropped by name. It never fails or delays the start, and GitHub stays
    served.
  - A redirect to a dropped host, or to a pinned address that no longer
    answers, is refused for that redirect only. There is no second lookup.
    A long-running broker picks up GitHub's changed addresses only when it is
    replaced.
- **The list** is GitHub's own published one, pinned in code: the exact
  names in `domains.actions_inbound.full_domains` of
  `https://api.github.com/meta`, as fetched on 2026-11-21, that can serve a
  log. That is the 140 Azure accounts `productionresultssa0` to `19`, `30`
  to `49` and `100` to `199` under `blob.core.windows.net`, GitHub's
  `pipelines*` hosts under `actions.githubusercontent.com`, and its results
  receiver `results-receiver.actions.githubusercontent.com`, each written
  out. A run's log archive (`gh run view --log-failed`) redirects to the
  results receiver.
  It is never fetched at run time, and it changes only by a reviewed change.
  The match is exact on the parsed URL's host. The URL parser lowercases
  it, so an upper-case form is the same name and is admitted; a trailing dot
  is refused like any other name outside the list. The #4926
  walk records the hosts GitHub actually redirects to and checks that each
  is on the list.
- **A refused redirect** answers the guest `upstream_failed` (502), never
  the 3xx or its `Location`. The broker's log records one line for it with
  the host, never the URL, and the reason (an unlisted host, another scheme
  or port, userinfo, a dropped host, a second redirect, a refused status).
  Each line carries the broker's running count of such refusals.
- **Where it needs egress.** On a computer, the broker dials the log hosts
  from the host. A hosted credential service needs egress that names those
  hosts, since Azure's address ranges move.
- **The App permission:** `actions`: read, accepted once by each
  installation's owner, as above. The daily permission check expects it.
  Shipped and observed on Linux, macOS and Dev (#5737).

### A refresh the provider rate-limited

A refresh the provider answered 429, whose whole response was read within the
bound, was not processed: the sign-in keeps its refresh token and stays usable
while its access token lasts, and its next refresh waits for the provider's
`Retry-After`, at least one minute and at most ten. A refresh refused again
after such a wait, a 5xx, a timeout, a dropped connection or a response not
read in full stays uncertain and terminal, and the old refresh token is never
sent again (owner, 2026-11-18, #4975). This holds for a Codex sign-in, a Claude
sign-in and a GitHub App login, on demand and in the keep-alive, in both
placements.

- A 429 means the provider limited the request rather than processing it, and
  a response read in full rules out the transport doubt that makes the other
  failures unknown. If a provider did rotate the token and still answered
  429, the refresh after the wait sends a used refresh token, the provider
  refuses it, and the sign-in reads **Reconnect needed**: today's outcome, one
  step later. That is why one wait is allowed and any failure after it is
  terminal.
- The started refresh is closed by its exact attempt as rate-limited, with
  the time its wait ends: in the local authority's refresh journal, and on
  the platform as a `rate_limited` attempt. That record is the sign-in's, so
  every broker that serves it, and one that restarted, waits the same, and
  the refresh after the wait is the one retry: any failure of it, a second
  429 included, is terminal. A retry cancelled or lapsed before it started
  leaves the next refresh the retry; so does a revoke that fenced the waiting
  attempt and did not complete, which ends the wait early.
- While the sign-in waits, a request whose access token has not expired is
  sent with that token. One whose token has expired is answered 429 with the
  time left as `Retry-After`, saying the provider is rate-limiting Codewire's
  refresh of the sign-in; it is not **Reconnect needed**.
- No 429 is provoked to test this, since that means flooding a provider's
  token endpoint with a real sign-in. The broker logs
  `refresh_rate_limited`, with no value, and the outcome of the refresh after
  the wait; that record on Dev and Production is how it is observed (owner,
  2026-11-18, #4975).

**Built** (#4975). In a hosted Sandbox and a local VM, a Codex or Claude
sign-in's refresh, on demand and (hosted) in the keep-alive, is closed as
rate-limited and waits as above, and so is a GitHub App login's, in the
broker and in the credential service's repository access, where only its
token exchange's own 429 counts, never the user or installation reads after
it. During the wait a request whose access token has expired is answered
`credential_refresh_rate_limited` (429, with `Retry-After`). A guest older
than that answer, or a wait outside the bounds, reads it as
`credential_unavailable` (503).

### A refresh that never reached the provider

When a started refresh fails before any byte of the HTTP request was written to
the provider, the attempt is recorded as **not sent** (cancelled in the refresh
journal) rather than as an unknown outcome (#5290): the sign-in keeps its
refresh token and stays usable, the request that triggered it fails with an
upstream error (`upstream_failed` / 502), and a later request may try the
refresh again.

The transport distinguishes the two without guessing:

- **Not sent** — only when no request byte was written: the destination was
  refused locally (`DestinationDenied`, including request-build errors) or the
  connection failed before the HTTP exchange began (`Connect`: an unresolvable
  host, a refused TCP connection, a connect timeout, or a TLS handshake
  failure).
- **Unknown outcome** — every failure once a connection is open and request
  bytes may have been written: a whole-request timeout after connect, a reset
  or EOF while writing the request or reading the response (`Protocol`), an
  invalid response encoding, body or token payload, a non-429 provider
  rejection, or a publication failure. Any such failure remains terminal: the
  credential reads **Reconnect needed** and the old refresh token is never sent
  again.

Only the broker holding the `Started` refresh permit may record that exact
attempt as not sent; a crash mid-exchange still leaves a `Started` row in the
journal, which recovery fails closed as an unknown outcome. This holds for
Codex, Claude, Antigravity and GitHub App sign-ins, on demand, in the
keep-alive, and in the credential service's repository access, in both
placements.

### Idle OAuth keep-alive

The broker refreshes OAuth material on demand only when a request finds its
access token about to expire, so an unused connection could outlive its
refresh token. Credential-service therefore also keeps idle rotating OAuth
credentials alive. Every 30 minutes (jittered by a quarter either way) it
selects, without reading material, active and unexpired OAuth credentials of a
live owner that have no live reservation and no started, staged or unknown
refresh attempt.
It then reads each candidate's protected material once per exact version and
refreshes it when the material's own refresh time is older than the provider's
keep-alive age: 7 days for Codex (inside Codex CLI's own 8-day `last_refresh`
habit), 30 days for an expiring GitHub App user token (GitHub refresh tokens
last six months), and for a Claude sign-in the earlier of 7 days and half of
the refresh token's lifetime when Claude reports one (it publishes none).
Non-expiring GitHub tokens are never touched. A Claude subscription token,
which has no refresh, is a different credential kind from a Claude sign-in and
is never selected or read. A sign-in whose refresh token has already expired is
never sent. A sweep reads at most 32 materials and starts at most 8 refreshes,
2 seconds apart.

A keep-alive refresh is an ordinary durable refresh: the same journal,
provider exchange, rotated-material validation, publication and closed
failure logging as on demand. PostgreSQL serializes it with other replicas and
with on-demand refresh, so a credential is never refreshed twice. Any failure
after Start is terminal exactly as on demand, except a refresh that never
reached the provider
([A refresh that never reached the provider](#a-refresh-that-never-reached-the-provider))
or a rate limit, as on demand
([A refresh the provider rate-limited](#a-refresh-the-provider-rate-limited)),
and Settings → Credentials then shows the credential as **Reconnect needed**
with its Reconnect action on the row. Shutdown stops new selection and waits for a started refresh to finish.
No material, token or provider response is logged; each sweep that does work
logs only counts.

Optional credential-service inputs, absent by default:

- `CREDENTIAL_OAUTH_KEEPALIVE_ENABLED`: `true` (default) or `false`.
- `CREDENTIAL_OAUTH_KEEPALIVE_INTERVAL_SECONDS`: 10 to 86400; default 1800.
- `CREDENTIAL_OAUTH_KEEPALIVE_CODEX_AGE_SECONDS`: 60 to 691200 (8 days);
  default 604800.
- `CREDENTIAL_OAUTH_KEEPALIVE_GITHUB_AGE_SECONDS`: 60 to 7776000 (90 days);
  default 2592000.
- `CREDENTIAL_OAUTH_KEEPALIVE_CLAUDE_AGE_SECONDS`: 60 to 691200 (8 days);
  default 604800.
- `CREDENTIAL_OAUTH_KEEPALIVE_ANTIGRAVITY_AGE_SECONDS`: 60 to 7776000 (90 days);
  default 2592000.

A present value must be a plain decimal in range, even when disabled; anything
else stops startup. Short values are for local observation only. The Kind
credential fixture reads the same inputs; its defaults never touch the gate's
freshly enrolled credentials.

For initial checkout into a local environment, a platform GitHub profile keeps
its OAuth credential on the platform. The local Git helper receives only a
short-lived capability for that one repository. The checkout uses the same
environment ID that creation will record; cancelling it discards its output.
The shared platform bridge limits each HTTP response to 256 MiB, so larger pack
responses fail closed. This is distinct from the local bundle-size limit.

A profile configures only its selected provider clients. The local VM also keeps
its existing fixed Codex home for skills and session history, even without a
profile. That directory is not a credential: provider configuration is installed
only when Codex is selected and removed when it is cleared. Native `CODEX_HOME`
is runtime-owned; other unselected provider settings remain ordinary values.

### Managed agents

A managed agent (`cw run --in ENV --agent codex` or `--agent claude`) runs in the
session environment an interactive terminal gets, from the same builder: the
GitHub route (`GIT_CONFIG_*`) and stock `gh` (`GH_TOKEN`, `GH_CONFIG_DIR`),
the SSH signer (`SSH_AUTH_SOCK`), the selected provider variables, and your `HOME`, `PATH` and declared environment. Git
therefore works for it as it does for you, over HTTPS and over SSH, with your
Git identity and `known_hosts`. Nothing is cleared, and it has no credential
route of its own.

It also receives the application-secret environment projection, exactly as a
session you start does, on a hosted Sandbox and a local VM alike. The daemon
starts the agent's driver through the same launcher as every session; that
launcher asks for the projection, with the full authority check, for this one
launch, and the driver, its guardian and the agent inherit the result. No
selected source means nothing is added. The projection is evaluated when the
driver starts and again at each managed Restart, never per turn. As for a
long-running shell, a changed secret value reaches the agent at its next launch
and the running one keeps what it inherited; a changed selection restarts the
Sandbox and ends the conversation's driver. Nothing resolved is stored by
Codewire: the values exist only in the launcher and the processes it becomes,
never in the session record, the driver's records or an argument.

Two consequences follow:

- **A denied, unavailable or late projection fails the managed launch.** The
  agent does not start, and `cw run --agent` or a managed Restart reports the
  failed launch, as starting a terminal session does in the same state. There
  is no fallback to an agent without the values.
- **What the agent prints from those values is kept.** The agent can read
  them, as any process in the Sandbox can. Anything it puts in a reply is
  stored in that reply's message record, which is durable, is kept in the
  Sandbox and is returned by `cw inbox` and the platform API; anything a tool
  it runs prints goes to the session output. A terminal
  transcript holds printed values in the same way. The broker's redaction
  covers provider credentials only, never application secrets.

Only a managed Codex agent's login is locked down, in a hosted Sandbox. It gets
its own private Codex home (`CODEX_HOME`) whose fixed configuration names one
broker route. With a Codex credential in the profile, that is the Codex route
(`/v1`), where the broker adds the ChatGPT sign-in or the API key. Otherwise
it is the OpenAI API-key route (`/_codewire/openai/v1`). The file is
`forced_login_method = "api"` and `cli_auth_credentials_store = "file"`
followed by the provider configuration every placement generates
(`codewire-access::CodexProviderProjection`), byte for byte, and the same
settings are passed again as `-c` overrides. It never reads the
delivered `auth.json`, and no credential reaches its home, arguments or
environment. A local VM applies no lockdown: its managed Codex agent uses the
guest's own Codex home.

A managed Claude agent has no lockdown on any placement. It runs as `claude`
does when you type it in that Sandbox: your `~/.claude` settings, MCP
configuration and permission rules, the repository's project settings, and
the API-key or subscription form the session has. As in your terminal, those
session variables outrank a login saved in the Sandbox (see
[Claude subscription token](#claude-subscription-token)), so by default it
uses the selected credential through the broker. That is a default, not a
guarantee. Your and the repository's Claude settings apply as they do for
`claude` in that Sandbox, so an `env` or `apiKeyHelper` entry there, or a
declared `CLAUDE_CODE_USE_BEDROCK`, can move it to another provider or
credential. No Codewire-held material is involved either way: the Sandbox
holds only the placeholder. On a Sandbox placement it starts with
`--permission-mode bypassPermissions` (#5813). See
[CLI-ORCHESTRATION.md](CLI-ORCHESTRATION.md) for what that argument outranks.

### Codex home in hosted Sandboxes

In a hosted Sandbox, Codex's home is Codex's own default, `~/.codex`
(`/home/codewire/.codex`), on the persistent home volume, as on a laptop:
sessions, history and your own settings survive Stop/Start. Codewire keeps no
Kubernetes object for it, and no init container touches it.

Before it listens, the workspace daemon writes Codewire's credential-free
`config.toml` there while Codex is selected (directory 0700, file 0600, never
through a symlink) and removes it when Codex is cleared. The file's first line
is:

```text
# Managed by Codewire. Delete this line to manage this file yourself.
```

Codewire writes, replaces or removes `config.toml` only when it is absent, or
when it is a regular file owned by the daemon's user whose first line is
exactly that header. Delete the line, or write your own file, and Codewire
never touches it again; Codex then uses your configuration. A symlinked
`config.toml` or `~/.codex` is also yours. While Codex is selected,
`CODEX_HOME` is set to the same path, so an image whose user has a different
home still reaches it.

Once it listens, while Codex is selected, the daemon asks the broker for the
creator's login, which holds the Sandbox's placeholder beside its front door
([Hosted interception](#hosted-interception-4001)); a Pod stored as not
intercepted is denied one (#4002). It asks
at start and every 2 minutes, sooner with jittered backoff while no bridge
epoch is admitted. It writes a delivered login as Codex's standard ChatGPT
`auth.json` (0600) and replaces Codewire's `config.toml` with one that holds
only the sandbox line (see below), so Codex uses its built-in provider and
reaches chatgpt.com through the front door; this holds even when
your own login is in `auth.json`, so your login is the one Codex uses. A
denial, an expired login or 10 minutes of bridge failure removes Codewire's
`auth.json` and brings back Codewire's `config.toml` with the provider. `auth.json` is
Codewire's only while it is a regular file of the daemon's user that parses,
has `auth_mode` `chatgpt` and holds exactly the placeholder refresh token;
anything else, including a file Codex is rewriting in place at that moment,
is yours. Every write and removal is relative to `~/.codex` opened without
following a symlink: a new file is created exclusively, synced and renamed
into place, and a removal renames the file aside, checks it is still
Codewire's and puts it back if a concurrent `codex login` replaced it. The
`codex logout` record lives in the container's `/tmp/codewire-codex-login`,
keyed by environment generation and credential, so a restarted daemon keeps
it and a restarted Sandbox or re-selected Codex starts fresh. The daemon logs
only closed states such as `codex_login=Written`, never a token or file
content. Nothing else in `~/.codex` is touched.

A managed Codex agent does not use `~/.codex`; see
[Managed agents](#managed-agents).

Every hosted tier uses the same daemon writer: commodity and confidential
(the daemon runs in the workspace container, which alone mounts the encrypted
disk). A Sandbox created with the earlier memory home converges on its next
start: the per-environment `cw-credential-codex-*` ConfigMap volume, the memory
home and its init copy leave its Pod spec, so the next Pod has none of them and
certifies as current. Destroying the environment removes its old ConfigMap.

SSH signing uses an isolated OpenSSH agent outside the sandbox that holds only
the selected key. The bridge supports bounded identity and sign operations and
rejects key management, unselected keys and unsupported extensions. Host
verification stays on: an unknown host needs public host-key configuration,
and a changed key fails. The public key is shown for registration with the
provider. Private keys are never mounted and ambient agents are never
imported. Revocation blocks new signatures, not established SSH connections.
The signer enforces no repository path, remote command or egress policy.

Initial SSH checkout needs the server's public host key before it can connect.
Platform creation also requires an explicitly selected credential profile with
an SSH key for SSH repositories, including repositories inherited from a
preset, except that a github.com source in an SSH form (`git@github.com:` or
`ssh://git@github.com/`) may instead use the profile's active GitHub
connection. A missing profile, or a profile with neither, is rejected before
creation, so nothing is recorded; ownership, revision and signing still pass
through the existing admission and signer checks. A github.com source needs no
pinned key in any form: GitHub's published keys are built in (see the hosted
initial checkout above). An SSH source at `github.com` on the default port
with no `known_hosts` is canonicalized to exactly those keys
(`codewire_project::canonical_repository_known_hosts`), so
`cw create --repo git@github.com:<owner>/<repository>` works without a
project file; explicit pins are kept as written. Every adapter that requires
already-canonical trust therefore receives GitHub's keys, never an empty list,
for such a source.
For any other SSH host, put that public trust in `codewire.yaml`, alongside the repository; it is not a
secret or another credential profile. Obtain the key through a trusted channel,
not from an unverified first connection. For example, replacing the placeholder
with the verified server public key:

```yaml
repositories:
  - source: git@git.example.com:team/app.git
    destination: /workspace/app
    known_hosts:
      - "git.example.com ssh-ed25519 <server-public-key>"
credentials:
  profile: platform:work
```

Use `cw create --local` or `cw create --cloud` from the directory holding
the file, or a subdirectory of its Git repository; `--file` selects another file.
SSH repository flags alone cannot provide host trust for a host other than
github.com; use the YAML form. Each
line pins that exact source host, or `[host]:port` for a nonstandard port.
Unknown or changed keys fail closed. HTTPS repositories reject `known_hosts`;
neither placement imports the owner's SSH configuration or trust files.

## macOS local storage

`cw secrets --local` and `cw credentials --local` store values on macOS as on
Linux: application secrets, API keys, Claude subscription tokens, SSH import
and generation, and profiles. List and get output stays metadata only.
`connect codex|github --local` works on macOS as on Linux: the native device
login writes no file, so it needs no private tmpfs, and the tokens go straight
to the selected store (the login Keychain or the file store).

macOS local VMs consume local sources and profiles as on Linux: the selected
application secrets reach launches through the sealed environment projection,
the per-generation broker proxies the selected HTTP providers, the authority
signs for a selected SSH key, and the repository executor checks out SSH
(and GitHub HTTPS) repositories on the Mac. Platform sources and profiles
use the same platform-to-local delegation, with the broker as a relay.

On macOS the SSH signer and the repository executor run Apple's OpenSSH and
`/usr/bin/git` with these differences from Linux:

- Each signature's agent stages in `signer` inside the credential root
  (macOS has no per-user tmpfs). Its 0700 directory holds only the agent
  socket and the passphrase FIFO: the key reaches `ssh-add` on stdin and the
  passphrase through the FIFO, so no key or passphrase byte is written.
- The repository executor is started like the broker and checks the same
  setup at entry (no root, no core files, a new session, an empty
  environment); it exits with the authority through kqueue and refuses
  debugger attachment. Darwin has no parent-death signal, so Git, its
  helpers and stock SSH stay in the executor's process group, and the
  authority kills and drains that group (stderr EOF from every member) for
  either transport. A GitHub executor receives its token in its lease and
  serves it once over a socket in the credential root; the
  authority removes such a socket directory left by a killed executor when
  it starts.
- A platform relay broker installs a deny-all Seatbelt profile where Linux
  installs Landlock and then seccomp: it keeps the guest bridge and
  authority channel it holds and reads no store.
- Every child the authority, executor or signer starts first marks inherited
  descriptors close-on-exec, because Darwin sets that flag in a second call
  for some descriptors.

The store is the `local_credential_store` key in the local config,
`~/.codewire/config.toml` (or `$CW_MESH_DATA_DIR/config.toml`), shown by
`cw config inspect`:

```toml
local_credential_store = "file"  # macOS: "keychain" (default) or "file"
```

Linux accepts `secret-service` (the default) or `file`; see
[Linux file store](#linux-file-store-5255).

- **keychain** — the login Keychain, as Claude Code uses it. Generic-password
  items have service `sh.codewire.credentials` and the exact entry ID as
  account. Codewire drives Apple's `/usr/bin/security` over stdin
  (`security -i`), never argv, and links no Security framework. Each item
  trusts that stable Apple tool, so a `cw` upgrade does not prompt again.
  Exposure equals Linux Secret Service: while the keychain is unlocked, any
  process of the same user can read these items. A locked keychain fails with
  "local protected storage is locked or inaccessible; unlock it and retry"
  (an SSH session cannot show the unlock prompt). The unlock belongs to the
  security session that unlocked the keychain: an authority started from
  another session, such as a separate SSH login, sees it locked and refuses
  to start, and its brokers read through the authority's session. `security -i` reads one
  4095-byte line per command, so a larger value is stored as base64 split
  across `ENTRY`, `ENTRY:1`, ...; the head item records the chunk count and
  SHA-256, and a torn or foreign item reads as corrupt.
- **file** — one 0600 file per entry in `protected-v1` (0700) inside the
  credential root, written by atomic replace, opened without following links
  and excluded from Time Machine. At-rest protection is FileVault and file
  permissions, not a login-password key, like Codex's and Claude Code's file
  stores.

The authority records its store in its metadata. When it starts with a
different configured store it copies each entry the metadata references,
reads it back and compares it, records the new store, and only then deletes
the old copies; old copies it could not delete stay listed and are retried at
every start. A failure before that record changes nothing and is reported,
for example "local credentials could not move to the configured store (file):
operating-system protected storage is locked or inaccessible". A store that is
locked when the authority starts is reported the same way, at once. The next
local command
restarts an authority that was started under an earlier setting. Switching
back to a store whose old copies still await deletion is refused until they
are gone.

The authority starts through `posix_spawn` in a new session, with only
stdin/stdout/stderr open on `/dev/null` (`POSIX_SPAWN_CLOEXEC_DEFAULT`), an
empty environment and umask 077; it refuses to run as root and accepts only
same-user socket peers.

Its broker for a local VM generation is an owned child that keeps only the
authority channel (descriptor 3) and standard descriptors on `/dev/null`,
with an empty environment, a new session, no core files and umask 077. It
exits when the authority exits and refuses debugger attachment
(`PT_DENY_ATTACH`). It resolves its providers' addresses, opens the guest
daemon's credential bridge over the VM's hybrid vsock socket, and then
installs one Seatbelt profile before any lease: outbound TCP 443 only when an
HTTP provider is selected, and reads of exactly the authority's store. For
the file store that is the `protected-v1` directory; for the keychain it is
running Apple's `/usr/bin/security` with read access to the system libraries,
that keychain (or, for the login keychain, `~/Library/Keychains` and the
keychain search list) and the security server and user database services.
Every other file, program, network destination and Mach service is denied. As
on Linux, the broker reads the value of each lease from the store itself; the
authority sends only the exact entry reference. A broker that can run
`security` can read every Codewire item in an unlocked keychain, as a Linux
broker can read the unlocked Secret Service collection. Tests and synthetic acceptance set
`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN` to a throwaway keychain file for the
keychain backend; it must not be under `Library/Keychains` or reached through
a symlink, and the recorded store includes that path.

## Linux file store (#5255)

A Linux credential root can keep its credentials inside itself, as on macOS,
so a scratch root does not write to the desktop keyring and deleting the root
deletes them. cw-security agreed this design on #5255 (2026-11-18).

- **The setting.** `local_credential_store = "file"` is accepted on Linux,
  beside `secret-service`. The store is the same `file` backend as on macOS:
  one 0600 file per entry in `protected-v1` (0700) inside the credential
  root, owned by the user, written by atomic replace and opened without
  following links. A wrong mode, owner or file type is refused, never
  repaired. A `file` root needs no session bus or keyring.
- **Not encrypted by `cw`.** Entries are plaintext; at-rest protection is file
  permissions and disk encryption. `cw credentials --local list` and `get`
  say so on stderr for a `file` store, on Linux and macOS alike (`Store:
  files in ROOT/protected-v1, not encrypted by cw (protected by file
  permissions and your disk encryption)`), and their `--output json` gives
  each credential `"protected_store": "file"`. `cw doctor` reports the store
  with its local store check (#5271) as `file, not encrypted by cw`.
- **Only where it is set.** There is no automatic default: every root, from
  a released or a development build, uses Secret Service unless its
  `local_credential_store` says `file` (cw-security, 2026-11-18, #5255).
  Scripts and smokes that make a scratch root set it themselves. No upgrade
  moves anyone's credentials from the keyring into files.
- **Changing it.** Setting it switches a root's store by the copy, read-back
  and compare described above for macOS.
- **The keyring warning.** A `--local` command that writes credential or
  workload-secret material (`cw credentials --local` or `cw secrets --local …
  set`) from a root that is not the account's own, while that root's store is
  Secret Service, first prints one line on stderr: `Saving to your desktop
  keyring (Secret Service), not inside ROOT. Set local_credential_store =
  "file" to keep this root's credentials with it.` With `--output json` it is
  still on stderr, so stdout stays JSON. A root is the account's own when it
  is `~/.codewire/credentials-v1` under the account's home directory, whatever
  `HOME` says, links included.
- **Children.** The authority names its store on every broker's command
  line, on Linux as on macOS (`--protected-store`, and for `file` its
  `protected-v1` directory), and a broker opens exactly that store,
  read-only: a child's store refuses every write, since the authority alone
  writes.
  - **An executor's value (#4984).** The repository executor and the provider
    revocation executor open no store: no store argument, and no Secret
    Service address in their environment. Each refuses to start when it is
    given a store argument. The authority sends each one its leased value:
    - **only to the executor it spawned for that lease,** on its inherited
      lease channel, never on a connection a later process could make, and
      never for a permit another channel holds;
    - **once:** a repeated lease call for the same permit gets no value;
    - **for the current generation of an active credential only,** checked
      before the store is read;
    - **through the material connection** (#5413), never under the metadata
      connection or an IMMEDIATE transaction;
    - **bounded** by the channel's message limit and the store's 1 MiB, and
      never logged, error text included.

    The executor makes itself non-dumpable before the lease, keeps the value
    a `ProtectedValue` (never a `String`, argv or environment copy, Git's
    helper answer and the revoke body included), and zeroizes it as soon as
    the checkout or revocation call is made. An executor that predates this
    is never given a value (repository lease protocol 6, revocation lease
    protocol 2), and an executor against an authority that predates it gets
    none and refuses.
  - **A refresh's bundle** is written by the authority alone too (#5539):
    - **The child sends it in Commit, and the authority stages it.** The entry,
      the generation and the deadline come from the authority's own Started
      record; the request names only the refresh. The bundle is written into
      the credential's next material generation before the refresh's
      execution deadline, only into an empty entry or one already holding the
      same bytes, then promoted. Other bytes already there are refused and left
      to the refresh journal.
    - **The write holds no database lock** (#5413). The credential's refresh
      ownership keeps reconcile away meanwhile: a Begin or delete for it is
      refused as in progress, and a channel releases its refreshes only after
      its writes have returned, even when the child has gone.
    - **A locked or slow store is answered `unavailable`**, and the child sends
      the same Commit again until the execution deadline. A Commit the
      authority answered and refused hands the refresh back to be failed; one
      that timed out may still be writing, so its channel ends instead and the
      journal settles it.
    - **Every root refreshes this way**: Secret Service, a macOS keychain,
      which the broker's Seatbelt profile only reads, and a `file` store, which
      its Landlock domain only reads. A rotated refresh token is lost only if
      the child or the authority stops between the provider's answer and the
      authority's write.
    - **The bundle is bounded** by the channel's message limit (320 KiB on a
      broker's, 128 KiB on a repository executor's) and again by the store's
      1 MiB, before anything else is read; an empty one is refused.
    - **What it doesn't close, locally:** a child holding a started refresh
      still chooses the bytes of that credential's next generation, so a
      compromised local broker can replace a credential it is refreshing, for
      every environment that uses it. Closing that needs the authority to make
      or check the provider call. A hosted refresh has no such gap: the
      credential service's own broker makes the exchange, and no Sandbox-side
      process chooses the next generation.

  A `file` store's broker gets no session bus address
  (`DBUS_SESSION_BUS_ADDRESS`), and the executors get none on any root; a
  GitHub repository executor keeps `XDG_RUNTIME_DIR` for its runtime
  directory. A Secret Service root's broker keeps the bus address its
  authority has.
- **The broker's Landlock domain** gains, for a `file` store only, one rule
  allowing reading files and listing directories beneath that
  `protected-v1` directory, and nothing else: no write, and no other path.
  Seccomp is unchanged. As on macOS, the broker only reads the store; the
  authority writes it.
- **Admission.** A `cw` that admits an already running authority uses the
  configured store, so a `file` root is never reopened on Secret Service.

## Store calls and the metadata lock (#5413)

The local authority never calls its protected store while it holds its
metadata connection. That connection is held only for SQL, so a keyring
that stops answering, behind an unlock prompt nobody sees, holds up only the
request that called it. Listing, profiles, environment admission and a
running VM's lease never wait on it. cw-network and cw-security agreed this
on #5413 (2026-11-20).

**What keeps a credential from being `ready` without its material** is three
things together. It used to be one lock held from the checks to `ready`.
- **A `pending_write` row that nothing reads or changes.** Listing and
  leases see only `ready` rows, deletion refuses a pending one, and only
  start-up recovery, which runs before any request and only deletes, removes
  one.
- **The checks made again at publication.** An SSH enrollment's checks
  (its admission, shutdown, its 30-second deadline and its caller still being
  there) run when the pending row is created and again in the same hold that
  marks it `ready`. An enrollment whose checks fail then is not published:
  its material is deleted, then its row. So a caller told it failed never
  finds the credential afterwards. Two things follow:
  - an enrollment whose caller has gone by publication is undone;
  - its deadline now covers the store write, so a keyring that answers after
    it (an unlock prompt answered late) saves nothing, where it used to
    publish.

  An ordinary add has no such checks: it publishes once its write succeeds,
  even during shutdown.
- **Final updates guarded by the state they expect,** and the refresh-owner
  lock for every path that changes a credential's material.

**An add:**
- **Its id.** The authority makes the credential's id, so its entry is fresh,
  and the collision check needs no lock.
- **Its steps.** It inserts the pending row, writes the store, and marks the
  row `ready` (or undoes it), with no lock held across the write.
- **Its outcome.** It ends in exactly one of: `ready`; its material and row
  deleted; or, when the store doesn't answer, its row left for start-up
  recovery (#5271). The service runs it on a blocking worker, so a caller
  that goes away doesn't stop it.
- **A second add during the write.** While one add is writing, a second add
  of the same name or of a second GitHub connection is refused at once: the
  refusal says another add is still saving, and to wait for it
  (`LOCAL_CREDENTIAL_ADD_IN_PROGRESS`). The authority knows which adds are
  writing. A pending row that none is writing (its write and its cleanup
  both failed, #5271) is refused as an earlier add that never finished
  (`LOCAL_CREDENTIAL_ADD_UNFINISHED`), never as one to wait for. Only the
  authority's next start removes that row.

**The store probe** (`cw doctor`'s write check) is ordered only against
other probes.

**This behaviour has its own authority protocol step,** so a `cw` with it
replaces a running authority from before it once no local VM runs.

**The material paths' connection.** The paths that change a credential's
material run on a second connection to the same database:
- rotation, deletion, the journal's reconcile, refresh admission
  (`prepare_credential_refresh`), refresh abort
  (`abort_environment_credential_refresh`) and refresh promotion;
- one function opens both connections with the same flags and pragmas.

These rules hold on it:
- **Its own exclusion.** Each path takes that connection only while holding
  the refresh-owner exclusion it already had: the refresh-owner mutex for
  rotation and deletion, and its own refresh entry for a refresh. It never
  takes it while holding the metadata connection.
- **No store call inside a transaction.** Its store calls go through one
  wrapper, which refuses any call made inside an open transaction
  (`StoreCallInTransaction`). So no store call holds the database's write
  lock, and nothing on the metadata connection waits on a keyring.
- **Every write transaction is IMMEDIATE,** on both connections, so a write
  that meets the other's waits its turn within the busy timeout instead of
  failing at once. Busy past that timeout is a failed step: an admission or
  a lease refuses, and a material path rolls back as below.
- **One change, one transaction, one connection.** A check and the change it
  permits share a transaction: deletion's check that nothing references the
  credential, with its move out of `ready`; and refresh admission's grant,
  with its reservation.
- **A revoke wins.** It runs on the metadata connection and never waits. A
  rotation whose guarded update then changes no row rolls back what it
  wrote:
  - only its own next entry, never the current one;
  - the entry first, then its journal row, and the row only once the entry
    is gone, so a row left behind is start-up recovery's;
  - it returns `StaleCredentialRevision` when the revision moved and
    `CredentialUnavailable` when the credential left `ready`.
- **Material changes queue.** Every material path holds the one material
  connection across its store calls, so changes to different credentials'
  material now wait behind one another's store calls, and a deletion also
  waits behind a rotation through the refresh-owner mutex. A metadata
  request never waits on them.

**The material connection has its own authority protocol step too,** so a
`cw` with it replaces a running authority that has only the add's step once
no local VM runs.

**Workload secrets** follow the same rule:
- **Writers on the material connection.** Setting, deleting and a secret
  project's delete run on the material connection, under its mutex, with
  their store calls outside any transaction. Each first finishes what an
  earlier write left, so a write cut short is cleaned up by the next one, or
  by start-up recovery.
- **Reads touch no store.** Listing, metadata resolution and rename run on
  the metadata connection and make no store call. A listing reads one
  snapshot and shows only `ready` secrets: during a first set its key is not
  listed until the value is stored, and during a delete it is already gone.
  A rename of a secret being written or deleted is refused as not found.
- **A launch's projection reads one generation.** Sealing a VM's workload
  secrets runs on the material connection: it captures the selection in one
  read transaction, ends it, then reads each winner's value through the
  store. Secret writers hold the same connection, so no winner's generation
  is retired or replaced during the read. The selection is a launch-time
  snapshot: a change after it applies to the next launch. If any winner's
  value can't be read, nothing is sealed, never a partial set.
- **Any later value read** follows the same rule: no metadata connection held
  across its store call, and it fails closed if the generation it read was
  retired in between.

**Workload secrets on the material connection have their own authority
protocol step,** so a `cw` with them replaces a running authority that has
only the material connection's step once no local VM runs.

**An exec whose launch values don't arrive** (#5866). On a local VM with a
credential profile, each launch asks the VM's credential broker for its
sealed projection before the program starts. A broker that doesn't answer
within the projection's lifetime (about 30 s), or refuses, leaves the
command unstarted. `cw exec` then says the VM didn't start the command because
its credentials and secrets didn't arrive, with `→ cw doctor`, never a bare
`Failed_precondition`. The guest reports this failure, so the message gives
no advice on its word: `cw doctor`'s own checks name a keyring that isn't
answering.

## KEK rotation and batch rewrap (#7042)

Platform credentials and application secrets are sealed with two distinct
OpenBao Transit `tenant-dek` keys:

- **Credential KEK** (`CREDENTIAL_BAO_TRANSIT_MOUNT` / `CREDENTIAL_BAO_ROLE`):
  wraps DEKs in `platform_credential_material`,
  `platform_credential_refresh_material` (staged rows),
  `platform_placeholder_keys`, `platform_local_placeholder_roots`, and
  `platform_interception_cas` (migration `0090` lets
  `codewire_interception_ca_immutable` accept strictly advancing `key_version`
  and `wrapped_dek` with every other column unchanged).
- **Application KEK** (`CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT` /
  `CREDENTIAL_APPLICATION_BAO_ROLE`): wraps DEKs in `tenant_secret_deks` and
  `tenant_secret_kek_canary`.

`codewire-credential-service rewrap-keks` runs a one-shot, strictly value-blind
batch rewrap across all seven tables:

- Refuses any extra arguments or flags (`usage: codewire-credential-service
  [rewrap-keks]`) and hardens the process (`PR_SET_DUMPABLE=0`, zero core
  limit) before reading configuration.
- Requires only `CREDENTIAL_DATABASE_URL` (using a maintenance/owner login with
  `UPDATE` privileges on the envelope tables, since the serving
  `codewire_credential_broker` role intentionally lacks `UPDATE` grants) and
  the two distinct OpenBao Transit authority settings (`CREDENTIAL_BAO_*` and
  `CREDENTIAL_APPLICATION_BAO_*`). Ambient `PG*` and proxy variables are
  rejected.
- Never reads `ciphertext` or `nonce` bytes, never calls `KekProvider::unwrap`,
  and never brings plaintext secret material into memory. Each matching row is
  sent only to OpenBao Transit `/v1/<mount>/rewrap/tenant-dek`.
- Updates each row atomically with compare-and-swap (CAS) predicates so
  concurrent online writes are never clobbered. Already-current rows,
  non-matching providers/keys (such as `local-keyring`), and in-flight
  `reserved`/`started` refresh attempts (`ciphertext IS NULL`) are skipped
  cleanly.
- Emits one single-line, value-blind JSON summary (`event`, `totals`, `tables`
  with integer `scanned`, `rewrapped`, `skipped`, `already_current`,
  `skipped_non_matching`, `skipped_in_flight`, `skipped_concurrent`, and
  `failed` counts) to stdout, and exits non-zero if `failed > 0`.

### Rotation -> rewrap -> `min_decryption_version` sequence

Run these steps in order (for either the credential Transit mount, the
application Transit mount, or both):

1. **Rotate the Transit key** in OpenBao from version `N` to `N + 1`:
   ```sh
   bao write -f <transit_mount>/keys/tenant-dek/rotate
   ```
   New writes immediately wrap DEKs under version `N + 1` while version `N`
   remains decryptable.
2. **Run the batch rewrap job** using the `codewire-credential-service` binary
   with the exact `rewrap-keks` subcommand:
   ```sh
   codewire-credential-service rewrap-keks
   ```
   Inspect the JSON report on stdout and verify exit status `0` and
   `totals.failed == 0`.
3. **Confirm convergence** if any rows were skipped due to concurrent writes or
   in-flight OAuth refreshes (`skipped_concurrent > 0` or
   `skipped_in_flight > 0`): re-run `codewire-credential-service rewrap-keks`
   until a pass completes with `rewrapped == 0`, `skipped_in_flight == 0`,
   `skipped_concurrent == 0`, and `failed == 0` (and confirm in Postgres that
   no `openbao-transit` row across the seven tables remains below `N + 1`).
4. **Retire the old key version** by raising `min_decryption_version`:
   ```sh
   bao write <transit_mount>/keys/tenant-dek/config min_decryption_version=$((N + 1))
   ```
   Do not raise `min_decryption_version` if any pass exited non-zero or left
   `failed > 0`.

## Dashboard

The dashboard uses the same platform services as `cw --cloud`, and its forms
are write-only: a stored value is never shown again. It never reads local
stores.

- **Settings → Secrets** and the organization's secrets pages list, set
  (plain or host-bound, #4003), rename and delete application secrets in the
  personal and organization scopes and in secret projects and their
  environments (#6314), and manage the organization's secret projects. Only key
  names, delivery bindings and update times are readable.
- **Settings → Credentials** adds credentials (**Connect Codex**,
  **Connect GitHub**, OpenAI, Anthropic and Gemini API keys, a
  [Claude sign-in](#claude-sign-in), a Claude subscription token, an
  [Antigravity sign-in](#gemini-api-keys-and-antigravity-sign-in-6555), and a
  generated or imported SSH key) and shows each one's status.
  A credential's menu renames, rotates an API key, replaces a token,
  reconnects, revokes and deletes it; an SSH key offers **Copy public key**.
  **Profiles** creates, renames and deletes identity-only profiles and edits
  their identities (live-syncing personal profile edits with direct-delivery
  confirmation and reach counts, #6736, #6339).
- **Create Sandbox** and **Edit Sandbox sources** select and clear the
  application-secret sources and the credential profile at an exact revision.
  The Sandbox list shows its sources, the bound profile revision and any
  credential that needs attention. Changing selections restarts a running
  Sandbox after confirmation and keeps its workspace data; a stopped Sandbox
  stays stopped.

## Acceptance

The acceptance journeys cover local runtime with local sources, local runtime
with platform sources, platform runtime with platform sources, and the
platform's refusal of local sources. Synthetic HTTP-provider success stays in
isolated local and Kind fixtures; a live provider journey needs a fresh
enrollment by the account's owner and never reads a saved login.

### Composed acceptance runner

Use the checked-in dispatcher for the final Linux/Dev evidence instead of
combining manual command results:

```sh
make accept-secrets-credentials
```

It serializes the existing native-local, local-with-platform-sources, Dev
all-scope application, Dev generated-SSH and disposable named-Mesh journeys.
The baseline `local-platform` journey explicitly disables named networking;
`local-platform-mesh` is the separate network journey. Each child retains its
own auth, topology, assertion and cleanup contract. The dispatcher reports the
final exit of each child after cleanup; a nonzero child stops later work because
its cleanup state is unknown. Retry one child independently, for example:

```sh
ACCEPTANCE_NORMAL_CW_BIN=/absolute/normal/cw \
LOCAL_PLATFORM_ARTIFACT_ROOT=/absolute/prepared/artifacts \
LOCAL_PLATFORM_ARTIFACT_LOCK=/absolute/prepared/artifacts.lock.json \
LOCAL_PLATFORM_IMAGE='registry.example/workspace@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
CODEWIRE_SERVER_URL=https://codewire-dev.sh \
EXPECTED_CODEWIRE_DEV_SERVER_URL=https://codewire-dev.sh \
EXPECTED_CODEWIRE_ADMIN_EMAIL=owner@example.com \
EXPECTED_CODEWIRE_ORGANIZATION_ID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
XDG_RUNTIME_DIR=/run/user/1000 \
SMOKE_TMP_PARENT=/var/tmp \
scripts/runtime/dev/run-secrets-credentials-acceptance.sh --only local-platform
```

The full matrix additionally requires separate explicit
`ACCEPTANCE_NORMAL_CW_BIN` and `ACCEPTANCE_SYNTHETIC_CW_BIN` paths; the native
`ACCEPTANCE_NATIVE_DATA_PLANE_SMOKE_BIN`,
`ACCEPTANCE_NATIVE_CREDENTIAL_BRIDGE_SMOKE_BIN`,
`ACCEPTANCE_NATIVE_STATE_PROBE_BIN` and
`ACCEPTANCE_NATIVE_WORKSPACE_IMAGE_IMPORT_BIN`; and
`ACCEPTANCE_NATIVE_ARTIFACT_ROOT`,
`ACCEPTANCE_NATIVE_ARTIFACT_LOCK` and `ACCEPTANCE_NATIVE_SCRATCH_PARENT`.
Actual Dev children require `CODEWIRE_SERVER_URL` and
`EXPECTED_CODEWIRE_DEV_SERVER_URL`. The Dev provider-SSH child also uses the
existing topology variables required by
`scripts/ci/verify/runtime-dev-smoke.sh`: `KUBECONFIG`, `KUBE_CONTEXT`,
`CODEWIRE_SERVER_NAMESPACE`, `SANDBOX_NAMESPACE`, `EXPECTED_NODE`,
`EXPECTED_TAILNET_PATH_TRANSPORT`,
`EXPECTED_TAILNET_PEER_RELAY_ENDPOINT`, `EXPECTED_UDP_RELAY_BIND_ADDRS`,
`EXPECTED_UDP_RELAY_ALLOCATOR_URL`, `EXPECTED_TAILNET_DIRECT_UDP_LB_IP`,
`EXPECTED_TAILNET_DIRECT_UDP_TRANSPORT_ZONE` and
`EXPECTED_RUNTIME_TRANSPORT_REGION`. The all-scope child receives no Kubernetes
identity or topology inputs and also needs
`EXPECTED_CODEWIRE_ADMIN_USER_ID`; all owner-login children need
`EXPECTED_CODEWIRE_ADMIN_EMAIL`, and the scope/local children need
`EXPECTED_CODEWIRE_ORGANIZATION_ID`. Supply `XDG_RUNTIME_DIR` and
`SMOKE_TMP_PARENT` explicitly. The named-Mesh child additionally requires a
canonical executable `LOCAL_PLATFORM_MESH_PROBE_BIN`. `--help` lists the same
runner and child input names.

Run the all-scope child only after the operator has separately authorized the
dedicated personal and organization scope access. The dispatcher cannot infer
conversation or Program authority; the child enforces the exact expected
account, organization and initially empty dedicated scopes. The provider-SSH
child requires
`ACCEPTANCE_PROVIDER_SSH_FRESH_OAUTH_CONFIG_DIR` to name its own canonical,
owner-0700 fresh OAuth login directory under the caller's tmpfs
`XDG_RUNTIME_DIR`. The dispatcher inspects only directory identity and mode;
it never reads login contents or reuses the temporary logins owned and deleted
by other journeys.

The `initial-private-checkout` journey uses the same isolated Linux VM/login
lifecycle, with a newly generated platform SSH identity and a host-loopback
synthetic Git server. Build its non-installed test fixture once:

```sh
cargo build --locked -p codewire-workspace-access --example initial_private_checkout_fixture
```

Set `LOCAL_PLATFORM_CHECKOUT_FIXTURE_BIN` to the canonical absolute path of that
executable, alongside the local-platform inputs above, and run the dispatcher
with `--only initial-private-checkout`. The normal `cw create --local`
consumes a `repositories` entry with pinned host trust and an exact commit;
there is no `--path` copy or later clone. The install command checks that the
private checkout already exists. Missing profile/trust must be rejected, and
the server must observe authentication using the selected public key. Only
the public key reaches this fixture; platform signing material stays remote.
The fixture listens before host-side repository preparation, needs no guest
network or tunnel, and drains its connections and Git processes at cleanup.

The `live-codex` journey uses the same local-platform inputs and isolated VM
lifecycle. Select it with `--only live-codex` (or pass `--live-codex` directly to
the local-platform smoke). After fresh Codewire login, approve the fresh Codex
device login started by `cw credentials --cloud connect codex --name NAME`.
No saved provider credential is read or imported. The journey creates a unique
one-credential profile, attaches it to the VM, and invokes the stock pinned
Codex CLI through Codewire's managed configuration. It does not override the
provider, model or authentication. The fixed request asks for one harmless
marker and no tools; unexpected tool activity or provider failure fails the test.

Guest output stays in private, size-capped tmpfs files under a fixed timeout;
only a validated public receipt reaches the host. Overall success requires VM
deletion and absence, profile/credential deletion and fresh Codewire logout.
The command timeout alone does not prove all guest descendants have exited;
deleting the VM owns that boundary. This proves one actual Codex request via
platform credentials in a Linux-local VM, not forced refresh, other providers,
hosted placement or enforced egress mediation.

The `live-anthropic` journey uses those same local-platform inputs and isolated
VM lifecycle. Select `--only live-anthropic` (or `--live-anthropic` directly).
After fresh Codewire login, enter a newly supplied Anthropic API key through
`cw credentials --cloud add anthropic --name NAME`; input goes directly to
the CLI's protected prompt, not a smoke capture or environment variable.
The journey creates one exact revision-1 profile and runs the guest's Claude
Code client using its generated Anthropic routing and public placeholder.
It reuses the native smoke's bounded, tool-disabled Claude request contract.
Private output reduction and parent cleanup must complete before its named PASS.
This is a separate owner-operated provider test, not permission to read saved
keys or proof of hosted placement, other providers or complete acceptance.

The `live-openai` journey reuses the same isolated VM and public API-key enrollment
with `add openai`. Set `LOCAL_PLATFORM_OPENAI_MODEL` to an exact model snapshot
available to the freshly supplied key; there is no default or model substitution.
Missing or malformed input is `NOT RUN` before login. Select `--only live-openai`
(or `--live-openai` directly). This sends one ordinary non-streaming
[Responses HTTP request](https://developers.openai.com/api/reference/typescript/resources/responses/methods/create)
through the generated OpenAI endpoint and public placeholder. Tools, background
execution and response storage are disabled; response bytes stay bounded in
memory and only a fixed result escapes. The response must acknowledge that exact
model and contain the expected assistant text. This is not SDK, streaming or
agent compatibility proof; the existing synthetic streaming test remains separate.
Cleanup must finish before the named PASS.

The bounded synthetic stock-`gh` transport test runs in CI's Rust feature-graph
shard whenever the daemon is selected, against the `gh` that
`scripts/ci/setup/fetch-pinned-gh.sh` fetches from the workspace image's own pin
(`images/base/Dockerfile`). Run it locally with the absolute path to that `gh`:

```sh
CODEWIRE_TEST_GH_BIN=/absolute/verified/gh cargo test -p codewire-daemon credential_bridge::tests::stock_gh_rest_and_graphql_use_authenticated_unix_ingress -- --ignored --exact
```

This uses isolated public Unix-socket configuration and synthetic REST/GraphQL
responses through the authenticated daemon ingress. It does not prove automatic
selected-profile configuration, provider authorization, Git subprocess support,
or live/hosted GitHub acceptance. Missing or mismatched binaries fail this entrypoint.

The hosted `dev-initial-private-checkout` journey uses the same generated
platform SSH identity and normal repository/install path, with a temporary
synthetic Git server in Dev. Set `DEV_CHECKOUT_WORKSPACE_IMAGE` to the existing
published workspace image's immutable digest; the fixture and environment use
that same image, without package downloads or a separate build. Supply the
dedicated browser-auth inputs, explicit Dev Kubernetes context and sandbox
namespace. The checked-in public `scripts/runtime/dev/testdata/acceptance-identity.json`
must separately admit the actual test account and organization before any
authentication or fixture mutation. Caller-supplied expected IDs are not admission.
The fixture-only additive policy permits workspace Pods in that dedicated test
organization to reach only the nonce fixture on TCP22222 during its bounded
lifetime. Existing production policies remain unchanged. The journey requires
initial checkout before install, exact pinned host trust and commit, setup
completion, managed execution and owned-resource cleanup before PASS. Local
checkout does not prove hosted checkout.

`--only live-github` runs the GitHub journey with a fresh GitHub device
approval. The default matrix needs fresh Codex approval and fresh
OpenAI/Anthropic API-key input, and always ends with `aggregate result:
INCOMPLETE; full acceptance: NOT CLAIMED`. A passing `--only` run reports
`selected result: PASS` and proves only that named journey; local checkout
does not prove hosted checkout.

For unattended Dev testing, the same runner accepts
`DEV_SMOKE_BROWSER_AUTH_CREDENTIAL_FILE`, `DEV_SMOKE_BROWSER_AUTH_BUN_BIN` and
`DEV_SMOKE_BROWSER_AUTH_CHROMIUM_BIN`. These are canonical file paths, not
credential values. Also provide the exact expected account ID, email and
organization ID. Do not supply a saved OAuth directory in this mode.

The credential file is owner-0600 JSON with `version` equal to
`codewire-dev-smoke-browser-auth-v1` and keys `userId`, `email`,
`organizationId`, `password`, and `totpSecret`. It belongs to the dedicated Dev
test account, is supplied by the protected runner, and must never be committed
or uploaded with test artifacts. One-time account/2FA provisioning and its
protected-store integration are operational prerequisites, not implemented by
the acceptance runner.

Each journey opens a fresh normal CLI device grant, signs in through the normal
Dev browser password/2FA flow, approves that grant, checks the exact account and
organization, and signs the browser out. The journey owns the resulting CLI
login and logs it out during cleanup. Browser and login state stay in private
tmpfs; failure to revoke a session fails the run even when local files have
been removed. No shared refresh-token store or alternate authentication grant
is used. This automates Codewire login, not real provider enrollment.

The helper lives under `apps/dashboard/scripts/` so it uses the existing pinned
Playwright and OTPAuth dependencies. Install the locked workspace dependencies
before running; the CI contract tests use a fake browser and synthetic CLI,
not Dev or the dashboard E2E database seeders. Run the real helper only through
the smoke entrypoint, which disables ambient Bun configuration and dotenv
loading. The automated device interaction requires the current eight-input UI
to be deployed.

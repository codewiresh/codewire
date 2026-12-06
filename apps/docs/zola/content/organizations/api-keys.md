---
title: API keys
description: Run cloud sandboxes, checks, and agents from CI or scripts with an API key, JSON output, and exit-code checks.
updated: 2026-12-06
weight: 3
aliases: ["/use-cases/ci-and-scripts", "/guides/scripts-and-ci"]
---

Drive cloud sandboxes from CI or scripts using an organization API key instead of browser sign-in.

```sh
# 1. Create a key once from a signed-in terminal (prints the secret once)
cw api-keys create ci --expires 90 --permission write:environments   # --expires never (or 0)

# 2. Export in your CI job (no cw setup needed)
export CODEWIRE_API_KEY=...
export CODEWIRE_API_URL=https://codewire.sh   # CODEWIRE_SERVER_URL also works
```

Manage keys with `cw api-keys list` and `cw api-keys delete KEY_ID`. Every key can run commands, files, and agents in reachable environments; pass repeatable `--permission` flags (`write:environments`, `delete:environments`, `write:snapshots`, `delete:snapshots`, `write:presets`, `delete:presets`, `write:network_policies`, `delete:network_policies`, `manage:secrets`, `manage:mesh`, `manage:hosts`) to restrict mutations, `--no-permissions` for none, or omit for all permissions your role allows.

## Run checks and fail on error

`cw wait` streams output and exits `0` only when the remote command exits `0`:

```sh
cw run --in pr-42 --name check --no-tty --detach -- npm test
cw wait pr-42 --session check --timeout 5m
```

If the command fails or times out, `cw wait` exits non-zero and fails the CI step. Re-read output anytime with `cw logs pr-42 --session check`.

## Machine-readable JSON output

Pass `--output json` to any command (`cw ls`, `cw run`, `cw info`, `cw inbox`) for structured output:

```sh
cw run --in pr-42 --name check --no-tty --detach --output json -- npm test
cw ls pr-42 --output json
```

## Run an agent from CI

```sh
cw run --in pr-42 --name review --agent claude --detach \
  --prompt 'Review the diff and summarize any risks.'
cw wait --message MESSAGE_ID --timeout 10m
```

{% aside(kind="note") %}
An API key is organization-scoped and cannot attach your personal profile. For CI jobs, create the sandbox with `--profile` from a signed-in terminal (or a preset), then let CI launch agent sessions in it. For SDK programs or scripts that need to attach your personal profile, issue a user token with [`cw auth token`](@/reference/cli/organizations.md#cw-auth-token) and set `CODEWIRE_JWT_TOKEN` (see [SDKs](@/reference/sdks.md)).
{% end %}

## Related

- [SDKs](@/reference/sdks.md)
- [Preview environments](@/use-cases/preview-environments.md)
- [Run and orchestrate](@/agents/run.md)
- [CLI reference: Organizations](@/reference/cli/organizations.md)

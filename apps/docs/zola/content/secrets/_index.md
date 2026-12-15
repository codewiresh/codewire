---
title: Secrets and credentials
description: Provider credentials stay outside your VM behind a proxy; application secrets are env vars your app reads.
weight: 50
sort_by: weight
aliases: ["/concepts/secrets-and-credentials"]
---

Codewire separates **provider credentials** (which stay outside the VM behind a proxy) from **application secrets** (environment variables injected into VM processes). That way your agent can call Anthropic, push to GitHub, and query APIs like Stripe without ever holding or being able to `cat` your real keys:

- **[Provider credentials](@/secrets/credentials.md)** *(Anthropic, Codex/OpenAI, GitHub, SSH):* **stay outside the VM.** Your VM gets a `cwp1_` placeholder (or sign-only SSH socket), and the proxy swaps in the real key on the outside. Bundle them into a **profile** and attach it with `--profile work`.
- **[Application secrets](@/secrets/application-secrets.md)** *(`DATABASE_URL`, app tokens):* **env vars your app reads.** Plain secrets are injected into VM processes. Pass `--host` to make any secret host-bound so it stays behind the proxy too.

Storing a secret or credential does nothing on its own. An environment only gets what you explicitly select (`--profile`, `--secrets`, `--user-secrets`, `--org-secrets`).

{% figure(source="credential-proxy", alt="Inside the VM, agents, apps, and Git hold only cwp1_ placeholders, host-bound placeholders, or SSH_AUTH_SOCK, while plain application secrets like DATABASE_URL are readable by VM processes. Outside the VM, the Credential proxy reads real API keys, tokens, and SSH keys from the Protected store (platform store, Keychain, or keyring), which never cross into the VM. Outbound HTTPS requests to bound providers like api.anthropic.com, api.github.com, or api.stripe.com swap the placeholder for the real key and redact the real key from responses. Requests to any unbound host bypass the proxy without swapping, so a leaked placeholder grants nothing.") %}
  Credentials and host-bound secrets stay outside the VM and are swapped in by the proxy only on bound HTTPS hosts. Plain application secrets are injected directly into VM processes.
{% end %}

## Try it

```sh
# Store a provider credential and bundle it into a profile
cw credentials --cloud generate ssh --name my-key
cw credentials --cloud --profile work set ssh my-key

# Store an application secret (read from hidden prompt or stdin)
cw secrets --cloud --user set GREETING

# Attach both to a new environment
cw create --name app --image workspace --profile work --user-secrets platform
cw exec --in app -- sh -c 'echo "$GREETING"'
```

## Cloud store vs local store

Every `cw secrets` and `cw credentials` command targets either `--cloud` (Codewire platform) or `--local` (your machine's Keychain or Secret Service). Cloud sandboxes use cloud stores only; local VMs can use either. Codewire never copies values between them.

## Next

- [Credentials](@/secrets/credentials.md): connect Codex, Claude, OpenAI, Anthropic, GitHub, and SSH, and build profiles.
- [Application secrets](@/secrets/application-secrets.md): store project, org, and personal env vars.
- [Credential proxy](@/secrets/credential-proxy.md): how placeholders, host-bound secrets, and response redaction work.
- [Sandbox identity tokens](@/secrets/sandbox-identity.md) *(preview, not yet released)*: short-lived OIDC tokens for your own infrastructure.

## FAQ

**What can an agent inside the VM actually see?** Your project files, any plain application secrets you selected, and `cwp1_` placeholders or signing sockets for the providers in its profile. It never sees your raw provider keys or sign-in tokens (see the [security model](@/reference/security.md)).

---
title: Organizations & teams
description: Accounts, two-factor sign-in, creating organizations, inviting members, roles, and sharing individual sandboxes.
weight: 70
sort_by: weight
aliases: ["/organizations/account", "/getting-started/account", "/guides/account", "/organizations/members", "/guides/members"]
---

Local VMs need no account. Cloud sandboxes, team members, shared secrets, presets, API keys, and billing all belong to an **organization**.

```sh
cw org create "Acme" --slug acme                  # or: cw setup --create-org Acme
cw org invite ana@example.com --role member --org acme
cw org invitation list --org acme                 # owner/admin lists pending org invites
cw org invitation revoke ana@example.com --org acme
cw org invitations                                # invitee lists pending invites
cw org accept acme                                # invitee accepts
cw org members --org acme
cw org member rm ana@example.com --org acme
```

## Accounts & sign-in

- **Sign up** at [codewire.sh/signup](https://codewire.sh/signup) (with an invite code for immediate access, or as an access request). Email sign-ups that never verify their address are automatically deleted after 7 days, freeing the address to sign up again.
- **Two-factor auth (TOTP):** prompted at sign-in; save your 10 one-time recovery codes (shown once). Manage authenticators, recovery codes, password resets, and active browser sessions under **Settings → Account**.
- **Delete account:** **Settings → Account → Delete account** deletes single-member orgs you own (and their data/credit), removes you from shared orgs, and deletes your personal credentials/secrets.

## Roles & sharing one sandbox

Every org member can view org sandboxes. Org roles control administration: **Owner** (full control + billing + org deletion), **Admin** (manage members, secrets, presets, sandboxes), **Member** (create and use sandboxes).

Grant extra permissions on a single sandbox with `cw share`:

```sh
cw share grant my-app --user USER_ID --permission operator   # viewer | operator | owner
cw share list my-app
cw share revoke my-app --user USER_ID
```

Leave or delete an organization with `cw org leave SLUG` or `cw org delete SLUG` (owners only; the last owner must promote another owner or delete the org first).

## Next

- [API keys & CI](@/organizations/api-keys.md): drive cloud sandboxes from scripts and CI.
- [Usage & billing](@/organizations/usage.md): per-second metering, `cw cost`, and top-ups.
- [Quickstart](@/quickstart.md#2-sign-in)

---
title: Organizations
description: "The account boundary for hosted sandboxes: members, roles, sharing, secrets, presets, API keys and billing."
weight: 70
sort_by: weight
aliases: ["/concepts/organizations"]
---

An organization owns hosted environments, their application secrets, presets,
API keys and billing, and has members with roles. Local VMs and trusted hosts
belong to no organization. You can belong to several organizations with
different roles; `cw org set SLUG` chooses the current one.

## Roles

| | Owner | Admin | Member |
| --- | :-: | :-: | :-: |
| See and create environments | yes | yes | yes |
| Delete any environment | yes | yes | own, or with an owner grant |
| Invite members, revoke invitations | yes | yes | no |
| Change roles, remove members | yes | yes, except owners and other admins | no |
| Organization secrets, presets, API keys, billing | yes | yes | no |
| Delete the organization | yes | no | no |

The creator is the first owner; an owner can make other owners, and the last
owner cannot be demoted. Ownership is not transferable from the dashboard or
the CLI. Deleting an organization is `cw org delete SLUG` and asks you to type
its name.

## Members and invitations

Owners and admins invite from the organization's **Settings → Members**, or
with `cw org invite EMAIL --role member|admin --org SLUG`. An invitation is a
link shown once, valid for 7 days, that must be accepted while signed in with
the same email address. See [Members and sharing](@/organizations/members.md).

## Environment access

Every member sees the organization's environments. Deleting one is for its
creator, an owner or admin, or someone with an `owner` grant on it:

```sh
cw share grant my-app --user USER_ID --permission viewer|operator|owner
cw share list my-app
cw share revoke my-app --user USER_ID
```

Removing a member removes their access to the organization and its
environments.

## Secrets, presets, API keys

- **Secrets**: the organization scope and named secret projects, managed by
  owners and admins. See [Application secrets](@/secrets/application-secrets.md).
- **Presets**: creation defaults (image, commands, resources, TTL) with a
  slug: `cw preset list`, `cw preset create SLUG --image ...`,
  `cw create --preset SLUG`.
- **API keys**: `cw api-keys create NAME [--expires DAYS|never]
  [--permission NAME]...` prints a `cw_` key once. Set `CODEWIRE_API_KEY` to use it instead of a browser sign-in; it acts
  in the organization it was created in.
- **User tokens**: `cw auth token` prints one that acts as you. **Settings →
  API keys** lists yours, with when each expires and was last used, and
  **Revoke** ends one at once.

## Billing

The platform meters running compute per second and bills the organization
monthly. Owners and admins manage the payment method from the organization's
**Billing** page; `cw cost` shows usage. See
[Usage and costs](@/organizations/usage.md).

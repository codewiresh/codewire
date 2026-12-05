---
title: Statuses and errors
description: Environment states reported by cw info and the dashboard, plus platform error codes and fixes.
updated: 2026-12-05
weight: 10
aliases: ["/reference/environment-statuses"]
---

When the platform refuses a request, `cw` says why in a sentence, with the
command that helps on a `→` line, and exits with status 1:

```sh
cw create --name err-demo --preset no-such-preset
cw info no-such-sandbox
```

```text
✗ Create environment: preset not found: no-such-preset
✗ No cloud environment is named "no-such-sandbox"
→ cw --cloud ls
```

Behind each message the platform's API returns a stable code, listed below
with what to do. Code that calls the API should branch on the code, never on
the message text, which can change.

## Sign-in and permission

| Code | Means | What to do |
| --- | --- | --- |
| `session_expired` | Your saved sign-in has expired | `cw login` |
| `bearer_refused` | The token or API key sent with the request isn't accepted: it expired or was revoked | `cw login`, or use a current API key |
| `forbidden` | Only organization owners and admins may do this | Ask an owner or admin |
| `access_denied` | Only the environment's creator, or someone it is shared with, may do this | Ask the creator to share it; see [Members and sharing](@/organizations/_index.md) |
| `insufficient_scope` | The sign-in lacks the API scope | `cw login` again |
| `api_key_scope_violation` | An API key cannot do account-level or global operations | Use your own sign-in for this |
| `user_token_not_allowed` | A user token can't make API keys or delete the account | Use `cw login` or the dashboard for this |
| `api_key_permission_denied` | The API key lacks the required permission, or no key may do this | Create a key with that `--permission`, or use your own sign-in |

## Not found

| Code | Means | What to do |
| --- | --- | --- |
| `env_not_found` | No environment with that name or ID in this organization | `cw ls` |
| `org_not_found` | No such organization, or you are not a member | `cw org list` |
| `preset_not_found` | No such preset in the organization | `cw preset list` |
| `secret_project_not_found` | No such secret project | `cw secrets list` |

## State

| Code | Means | What to do |
| --- | --- | --- |
| `invalid_state` | The environment is in a state that does not allow this, for example resizing while it starts | `cw info ENV`, then retry when it is `running` or `stopped` |
| `environment_protected` | The environment is protected from deletion | `cw unprotect ENV` first |
| `preset_in_use` | An environment created from the preset still exists | Remove those environments first |
| `storage_shrink_forbidden` | A disk can only grow | Choose a size at least as large as the current one |
| `missing_input` | A create named neither a repository, an image nor a preset | Add `--repo`, `--image` or `--preset` |

## Limits

| Code | Means | What to do |
| --- | --- | --- |
| `quota_exceeded` | The organization already has as many active sandboxes as its plan allows | Stop or remove one (`cw stop`, `cw rm`), or upgrade the plan |
| `resource_limit_exceeded` | The new sandbox's CPU or memory would take the organization past its total | Stop a sandbox or make one smaller |
| `disk_limit_exceeded` | A hosted sandbox's disk is at most 200 GiB, at create and when it grows | Choose 200 GiB or less |
| `confidential_disk_limit_exceeded` | A confidential sandbox's disk is at most 50 GiB | Choose 50 GiB or less |
| `rate_limited` | More than 10 creates, or 10 starts, in a minute | Wait a moment and retry |

Stopped sandboxes do not count toward either limit. See
[Resources and limits](@/environments/resources.md) for the numbers.

## Organizations being changed

| Code | Means | What to do |
| --- | --- | --- |
| `organization_write_blocked` | The organization is being deleted | Wait for the deletion to finish, or retry the failed deletion |
| `organization_deleting` | The organization's deletion has started or failed, so the API opens no new stream into its Sandboxes, such as an exec or a log follow | Nothing reopens them; a failed deletion stays this way until it is retried to the end |
| `organization_mutation_lease_conflict`, `organization_mutation_barrier_not_drained`, `organization_deletion_stale_generation` | Another change to the organization is still in flight | Wait, reload, and retry |

## Environment statuses

`cw info ENV` and `cw ls` report these states (`cw ls --state STATE` filters by state; `cw prune` removes stuck environments):

| State | Meaning | What to do |
| --- | --- | --- |
| `pending`, `creating`, `starting`, `resizing` | Provisioning or transition in progress | Wait (`cw logs ENV --setup --follow` on cloud) |
| `pending_build`, `building`, `pulling_snapshot` | Fetching or building image layers | Wait (`build_failed`: check setup logs and recreate) |
| `running` | Ready for sessions, SSH, previews, and agents | — |
| `stopping`, `stopped` | Compute released; disk kept (`stopped (credit)` = out of credit) | `cw start ENV` |
| `archiving`, `archived`, `restoring` | Long-term storage states | `cw start ENV` restores archived environments |
| `destroying`, `destroyed` | Deletion in progress or complete | Protected environments refuse deletion |
| `error`, `unknown` | Last operation failed or state unreadable | Check `cw info ENV`, `cw daemon repair ENV`, or [Troubleshooting](@/reference/troubleshooting.md) |

## Related

- [Troubleshooting](@/reference/troubleshooting.md)

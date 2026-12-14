---
title: Organizations
description: setup, login, logout, whoami, server, auth token, org, api-keys and cost.
updated: 2026-12-14
weight: 7
aliases: ["/cli/account"]
---

## cw setup

```sh
cw setup [-s NAME_OR_URL] [--as NAME] [--org ID_OR_SLUG | --create-org NAME [--org-slug SLUG]] [--skip-ssh]
cw setup --local [--from DIR] [--replace]
```

The hosted wizard: choose the server (`--server`, `CODEWIRE_API_URL`, `CODEWIRE_SERVER_URL`, `CODEWIRE_SERVER`, the
saved configuration, or `https://codewire.sh`), sign in through the browser
(the URL and code are printed), save credentials, choose or create the default
organization, and write the OpenSSH integration (as `cw setup ssh` does)
unless `--skip-ssh`. With one organization
it is picked automatically; with several, `--org` or a picker.

`--local` installs and verifies the local VM runtime this release pins
instead of signing in. `--from DIR` installs a runtime directory built from
the same source (development builds), and `--replace` overwrites a different
installed runtime.

Example:

```sh
cw setup --local
```

```text
Downloading the local VM runtime (6 files, 186 MiB)...
Local VM runtime installed (e818b56a224a).
```

## cw login, logout, whoami

```sh
cw login [-s NAME_OR_URL] [--as NAME] [--org ID_OR_SLUG]
cw logout
cw whoami [--output json]
```

`login` signs in to a server and activates it without overwriting other saved
server logins. Pass `-s <URL>` (or `-s <NAME>` for an existing alias) and
optionally `--as <NAME>` to save the sign-in under a short alias; when `--as`
is omitted, the alias defaults to the normalized hostname (or `host-port` for a
non-default port). Existing single-server configs in `$CW_CONFIG_DIR` stay in
place; additional server logins are stored under `$CW_CONFIG_DIR/servers/<id>/`
and indexed by `$CW_CONFIG_DIR/servers.json`.

`logout` (including `cw -s NAME logout`) asks the targeted server to end the
sign-in, then removes only that server's saved sign-in and configuration from
this machine. It says "Logged out" only when the server confirmed the sign-in
ended. When it could not confirm (the server was unreachable or refused), the
sign-in is still removed from this machine, but `logout` exits non-zero, names
the reason, and says until when the sign-in's access token stays valid. `logout`
never ends an API key: with `CODEWIRE_API_KEY` set it says so; delete the key
with `cw api-keys delete`.

`whoami` prints the signed-in user, server URL (with its saved alias when
present), and active organization.

## cw server

Alias: `cw servers`. Manage multiple saved Codewire server sign-ins without
juggling `CW_CONFIG_DIR`:

```sh
cw server [list] [--output json]       # alias: ls; default subcommand
cw server use [SERVER]                 # switch active server; picker when omitted at a terminal
cw server current [--short] [--output json]   # offline active server check
cw server rename SERVER NEW_NAME       # rename a saved alias in place
cw server rm SERVER [--yes]            # alias: remove; revoke and remove a saved server
```

Target a saved server for one command with `-s NAME` (`--server NAME`) or
`CODEWIRE_SERVER=NAME` without changing the active server:

```sh
cw login -s https://codewire.sh --as prod
cw login -s https://staging.example.com --as staging
cw server list
cw server use prod
cw -s staging ls
```

When more than one server is saved, cloud `cw create`, terminal `cw ls`, and
destructive prompts (`cw rm`, `cw nuke`, `cw prune`, `cw org delete`, and cloud
credential/host/profile removals) name the target server. Cloud `cw use`
selections record their server URL and fail closed if you switch to a different
server.

## cw auth token

```sh
cw auth token [--expires DAYS|never]   # DAYS: 1 to 3650; default: 1 day
```

Prints a user token from your `cw login` sign-in, for an SDK or a script
that acts as you. It prints the token only when its output is captured or
piped, never at a terminal:

```sh
export CODEWIRE_JWT_TOKEN=$(cw auth token --expires 30)
```

The token is printed on one line and nowhere else. `cw auth token` refuses
when you are not signed in, and when `CODEWIRE_API_KEY` is set, because an
API key can't be exchanged for a user token. Signing out of `cw`, a
password reset, disabling the account, or revoking the token on the API keys
page ends it. A server that doesn't issue user tokens yet says so.

## cw org

```sh
cw org list [--output json]            # alias: ls
cw org current
cw org set [ID_OR_SLUG]                # also: cw org, with one organization
cw org create [NAME] [--slug SLUG]
cw org invite [EMAIL] [--role owner|admin|member] [--org ID_OR_SLUG]   # emails the invitee; prints the link once
cw org invitation list [--org ID_OR_SLUG] [--output json]              # alias: ls; org's pending invitations
cw org invitation revoke EMAIL_OR_ID [--org ID_OR_SLUG] [--yes] [--output json]
cw org invitations [--output json]     # your pending invitations
cw org accept ORG                      # ORG: the slug, name or ID that invitations lists
cw org members [--org ID_OR_SLUG] [--output json]
cw org member rm USER [--org ID_OR_SLUG] [--yes]   # USER: user ID or email; alias: remove
cw org leave ID_OR_SLUG [--yes]        # leave an organization yourself
cw org delete ID_OR_SLUG [--yes]       # owner only; asks you to type the name
```

`invite` creates the invitation, prints its one-time link on standard output,
then waits a few seconds for the invitation email and says what became of
it: sent, not sent with the reason, or not sent yet. Share the link yourself
when the email does not arrive; it is not shown again. Inviting needs a verified
email address and is limited to 30 invitations an hour per account, 60 an
hour per organization and 200 pending per organization; past a limit,
`invite` fails with the time to try again.

`invitation list` lists the current organization's pending invitations (or
those of `--org`): email, role, inviter, expiry and ID. `invitation revoke`
confirms, then revokes a pending invitation named by email or ID; `--yes` skips
the confirmation (required without a terminal or with `--output json`). Revoking
invalidates the one-time link and frees a slot under the 200-pending cap. Only
an owner or admin can run either command.

`invitations` lists the pending invitations addressed to your email address,
and only once that address is verified. `accept` joins the organization you
name from that list; it needs no link or token, only that you are signed in
with the invited, verified address. Unverified, it asks you to verify your
address and run it again.

`members` lists the current organization's members, or those of `--org`.
`member rm` asks before removing someone; `--yes` skips the question. Owners
and admins remove members. No one removes an owner, and an admin cannot
remove another admin.

`leave` asks, then takes you out of the organization; `--yes` skips the
question. Any member can leave, an owner too while another owner remains.
The last owner is refused: make someone else an owner first, or delete the
organization. Leaving your current organization clears it as the default.

Example:

```sh
cw org invitations
cw org accept acme
```

```text
ORGANIZATION             SLUG                     ROLE     EXPIRES
Acme Labs                acme                     member   2026-11-20T09:14:02Z
Joined Acme Labs (acme) as member.
```

## cw api-keys

```sh
cw api-keys create [NAME] [--expires DAYS|never] [--permission NAME]... [--no-permissions]   # 0 = never; the key is printed once
cw api-keys list [--output json]       # permissions, expiry and last use
cw api-keys delete KEY_ID
```

Keys act in the current organization. Use one with `CODEWIRE_API_KEY`. With
no `--permission`, a key gets every permission your role allows, and
`--no-permissions` gives it none; every key can run commands, use files and
run agents in the environments you can reach. Keys are made only from a
sign-in, never with another key.
The permissions are listed in [API keys](@/organizations/api-keys.md).

## cw cost

```sh
cw cost [--org SLUG_OR_ID] [--output json]
```

Usage and billing overview for the organization.

At an interactive terminal, omitting the organization name, invitation email,
or API-key name opens a walkthrough. Invitations offer a role menu; API keys
offer expiry choices. The walkthrough shows the owning organization and asks
for confirmation before creating anything. Supplied flags skip their questions.
`cw org set` without a target offers a searchable organization list.
Without a terminal, name these values explicitly; stdin is never consumed as
metadata.

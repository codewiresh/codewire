# Deleting an account or an organization

This walk proves that deleting is said to be permanent, before it happens,
wherever a user can delete: the account-deletion page and `cw org delete`
(#4823). Leftover credit is forfeited and kept in the ledger (#4858), but the
user isn't told about money (owner, 2026-11-15). The format is in
[README.md](README.md).

## `delete-account-page`: the account-deletion page

Issue: #4823. Code: `crates/codewire-dashboard-web/templates/settings-delete-account.html`.

- **Entry points:** Settings → Delete account (`/settings/delete-account`).
- **States to exercise:**
  - an account that owns an organization deleted with it;
  - an account that owns none;
  - an account that only leaves organizations others also own;
  - an account blocked by an organization that has other members.
- **Driving it:** sign in as each account and open the page.
- **Proof:**
  - With an owned organization, the card lists it under "Deleted with your
    account" and says "Deleting your account permanently removes it, the
    organizations under "Deleted with your account" and all their
    resources. This can't be undone."
  - With none, including an account that only leaves organizations, it says
    "Deleting your account permanently removes it. This can't be undone."
    The organizations it leaves are listed under "You leave".
  - Nothing on the page mentions credit or money.
- **Observed:** on a local Kind cluster, 2026-11-22, main `34267ebbe8`, in
  headless Chromium, with no delete pressed:
  - `e2e-outsider`, sole owner of "Outsider Org" (02:16Z): listed under
    "Deleted with your account", and "Deleting your account permanently
    removes it, the organizations under "Deleted with your account" and all
    their resources. This can't be undone."
  - `e2e-admin`, which owns none (02:08Z): "Deleting your account
    permanently removes it. This can't be undone."
  - `e2e-member`, which only leaves "E2E Owner" (02:08Z): the same sentence,
    with "E2E Owner – You are a member; the organization stays" under "You
    leave".
  - `e2e-owner`, blocked by an organization with another member (02:08Z):
    "Transfer or delete these organizations first", listing "E2E Owner – 2
    members", and no delete button.
  - Nothing on any of them mentions credit or money.

## `org-delete-cli`: `cw org delete`

Issue: #4823. Code: `crates/codewire-cli/src/commands/organizations.rs`.

- **Entry points:** `cw org delete ID_OR_SLUG [--yes] [-o json]`.
- **States to exercise:**
  - text at a terminal;
  - text with `--yes`;
  - `-o json` with `--yes`;
  - `-o json` without `--yes`.
- **Driving it:** create a scratch organization, then:

  ```sh
  cw org delete SCRATCH            # answer the prompt
  cw org delete SCRATCH2 --yes
  cw org delete SCRATCH3 --yes -o json
  cw org delete SCRATCH4 -o json
  ```

- **Proof:**
  - Both text forms print "Deleting this organization permanently removes it
    and all its resources. This can't be undone." on stderr before deleting,
    the first before its prompt.
  - JSON prints only `{organization_id, operation_id, state}` on stdout.
  - Without `--yes`, JSON fails at once and names `--yes`, and deletes
    nothing.
  - No output mentions credit or money.
- **Observed:** on the same Kind cluster, 2026-11-22, `cw` built from
  `253add63c`, signed in with `cw login` as `e2e-owner`, from 02:10Z to
  02:12Z:
  - at a terminal: the sentence came before `Type "Scratch k1" to confirm
    deletion…`, and the answer deleted it (the pty merges the two streams);
  - `--yes`: the sentence on stderr, stdout empty;
  - `--yes -o json`: stdout only `{operation_id, organization_id, state}`;
  - `-o json` without `--yes`: refused at once with "`--output json` never
    asks, so deleting "Scratch k4" that way needs --yes", and nothing
    deleted;
  - no output mentioned credit or money.

## `org-delete-streams`: open streams end when the deletion starts

Issue: #3586. Not yet observed.

- **Entry points:** `cw org delete`, while the organization's members have
  streams open into its Sandboxes, and a public port's preview.
- **States to exercise, driving it and proof:** as `access-org-deleting` in
  [account-access.md](account-access.md). In short, every open stream ends
  within 30 seconds of the deletion starting and says the organization is
  being deleted, and every new one is refused, including a public preview,
  a new Mesh Dial and the desktop viewer.

## `org-admin-delete`: a platform admin deletes an organization

Issue: #4541. Observed on Dev (`ea9855ea7d`, 2026-12-07); Production not yet observed. Code:
`crates/codewire-server-core/src/org_deletion/admin.rs`,
`crates/codewire-idp/src/organization_admin_delete.rs`,
`crates/codewire-dashboard-core/src/admin_organization_deletion.rs`, and
`crates/codewire-dashboard-web/src/routes/admin/organization_delete.rs`. The
rules are in `docs/dev/AUTH-POLICY.md` under "Account deletion by an admin or
the purge".

- **Entry points:**
  - Dashboard: Admin → Organizations → `<organization>` → "Delete
    organization" (`GET /admin/organizations/{org_id}/delete`, submitting to
    `POST /admin/organizations/_actions/delete`);
  - IdP: `GET /api/admin/organizations/{org_id}/deletion-plan` and
    `POST /api/admin/organizations/{org_id}/delete`, authenticated with a
    global admin's 2FA-verified browser session cookie and exact `Origin`.
- **States to exercise:**
  - non-admin or signed-out caller: refused (`403` / `401` on IdP; dashboard
    redirects non-admins to `/dashboard/` and signed-out callers to `/login`)
    before touching the organization;
  - wrong `confirm_slug`: refused (`400`), fresh 2FA code stays unspent,
    organization stays `active`;
  - wrong password or wrong/reused TOTP code: refused (`422`, or `429`
    `account_locked` on lockout), audited as
    `admin.organization.deletion_refused`;
  - hourly limit exceeded (`10` attempts per admin per hour): refused (`429`,
    dashboard shows the reset sentence);
  - valid confirmation + fresh second factor for an active organization the
    admin is not a member of: starts the durable organization deletion
    operation (`state = deleting`), disables organization API keys, audits
    `org.deletion_requested` (with `initiator: "admin"`) and
    `admin.organization.deletion_requested`, redirects to
    `/admin/organizations/?message=deletion-started&deleted={org_id}`, and
    lets the existing organization-deletion workflow finish the cascade;
  - repeat visit or request while `deleting`: dashboard shows the
    already-deleting notice without the form; IdP with matching slug returns
    the running operation idempotently;
  - retry after `delete_failed`: dashboard notes the previous attempt failed
    and lets the admin submit again; IdP advances `deletion_generation` and
    queues a new `pending_start` operation with `org.deletion_retry_requested`.
- **Proof:**
  - `GET /api/admin/organizations/{org_id}/deletion-plan` returns `200` with
    `Cache-Control: no-store`, naming the organization's `name`, `slug`,
    `members`, `sandboxes`, `deletionState` and `deletionRunning`, and no
    money;
  - `GET /admin/organizations/{org_id}/delete` renders the organization's
    name, slug, member count, live Sandbox count and confirmation form, with
    no money named;
  - `POST /api/admin/organizations/{org_id}/delete` returns `200` with
    `Cache-Control: no-store` and `{operationId, organizationId, state}`;
  - `organization_deletion_operations` has `requested_by = <admin user_id>`
    and `state = pending_start`, and `organizations.deletion_state = deleting`
    with all organization API keys disabled.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f`
  (`codewire/deploy` `acfb4936`, `promote-dev` `99548`, `#4541`):
  - **Signed-out caller:** `GET /admin/organizations/<org_id>/delete` and
    `GET /admin/accounts/<id>/delete` redirected `303` to
    `/login?return_to=...`; public `/api/admin/organizations/...` returned
    `404`.
  - **Non-admin signed-in caller** (`with-dev-personal-walk.sh
    --browser-sessions 1`): `GET /admin/organizations/<org_id>/delete`
    redirected `303` to `/dashboard/`; `POST
    /admin/organizations/_actions/delete` returned `403`.
  - **Not yet observed:** platform-admin deletion flow with fresh TOTP 2FA,
    wrong-slug / wrong-TOTP / hourly-limit refusals, idempotent repeat visit,
    and `delete_failed` retry (requires platform-admin Dev 2FA session);
    Production not yet observed.
  - **Observed end-to-end on Dev, 2026-12-07**, Dev source `ea9855ea7d`
    (`codewire/deploy` `a5a87821`, `dashboard` `sha256:00de0ada002e`,
    `services` `sha256:599047805aeb`, #4541; owner approval on #3013), signed in
    as dedicated synthetic Dev-only platform admin
    (`b52ff2a80349fe5da0abc187c7c5720c`, TOTP 2FA enrolled for the walk and
    demoted/disabled afterwards):
    - Deleted all four empty Dev scratch organizations listed on #4541 by exact
      ID through `/admin/organizations/{org_id}/delete` using fresh 30-second
      TOTP steps:
      - `154335266f6940c2ab9bd8840c2d6c8c` (`cwt-del-4823-a`): plan showed
        `1 member · 0 Sandboxes` with zero currency symbols; wrong slug
        returned `"The slug you typed is not this organization's. Nothing was
        deleted."` leaving TOTP unspent; wrong TOTP code returned `"Your
        password or code is incorrect. Nothing was deleted."` and audited
        `admin.organization.deletion_refused` (`proof_rejected`); confirmed
        submit redirected to
        `/admin/organizations/?message=deletion-started&deleted=154335266f6940c2ab9bd8840c2d6c8c`;
        immediate revisit rendered `"Scratch cwt-del-4823-a is already being
        deleted"` with no form; operation
        `organization-deletion/154335266f6940c2ab9bd8840c2d6c8c/1` reached
        `completed`/`completed` (`18:12:56Z` → `18:13:26Z`).
      - `0c062aff47c9476094d8d67f62685fb2` (`cwt-del-4823-b`): operation
        `organization-deletion/0c062aff47c9476094d8d67f62685fb2/1` reached
        `completed`/`completed` (`18:13:01Z` → `18:13:26Z`).
      - `8c9abb9181ee45c7b0b01a55f5ec2413` (`cwt-del-4823-c`): operation
        `organization-deletion/8c9abb9181ee45c7b0b01a55f5ec2413/1` reached
        `completed`/`completed` (`18:13:31Z` → `18:13:56Z`).
      - `fca1cfc3459144acb7ca8684440c23e6` (`cwt-del-4823-d`): operation
        `organization-deletion/fca1cfc3459144acb7ca8684440c23e6/1` reached
        `completed`/`completed` (`18:14:00Z` → `18:14:26Z`).
    - Read-only Dev DB verification confirmed `0` rows remaining in
      `organizations` for all four IDs, and for each organization exact audit
      rows `org.deletion_requested` (`initiator: "admin"`),
      `admin.organization.deletion_requested` (`proof: "authenticator"`), and
      `org.deleted` (`state: "completed"`).
    - Not induced on live Dev: hourly limit (`10`/h) and `delete_failed` retry
      (covered by unit/DB tests). Production not yet observed.

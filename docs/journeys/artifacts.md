# Codewire Artifacts

Codewire Artifacts (`docs/dev/ARTIFACTS.md`, `#8074`) lets agents and users
publish a file from a Sandbox or CLI, open the exact immutable version in a
protected reading view (`/a/<artifact-id>/<version>`), share it within an
enabled organization, and hand it off to another Sandbox (`Send to Sandbox`).

## `artifacts-org-gate`

- **Entry points:** Dashboard `/admin/organizations/<id>`, `/artifacts`,
  Sandbox session view, `/a/<artifact-id>/<version>`, `cw artifacts publish`,
  `cw artifacts list`, `cw artifacts download`.
- **States to exercise:** Default off for new organizations; enabled for org A
  while org B stays disabled; cross-org URL access and active org switcher
  changes; refusal on publish, list, API, viewer, and download for disabled org.
- **Driving it:**
  1. Create two test organizations (`org-a` and `org-b`) on Dev. Confirm
     **Artifacts** is unchecked by default for both on
     `/admin/organizations/<id>`.
  2. Enable **Artifacts** for `org-a` and save; leave `org-b` disabled.
  3. Open the dashboard in `org-a`: confirm the **Artifacts** library link
     appears in the sidebar and `cw artifacts publish ./probe.md` from an
     `org-a` Sandbox succeeds and returns `/a/<artifact-id>/1`.
  4. Switch to `org-b`: confirm neither the **Artifacts** library entry point
     nor session artifact entry points are shown.
  5. From an `org-b` Sandbox and CLI, run `cw artifacts publish ./probe.md` and
     `cw artifacts list`: confirm both are refused server-side.
  6. While switched to `org-b` (or using a member of `org-b`), request
     `/a/<artifact-id>/1` and `/a/<artifact-id>/1/download`: confirm a generic
     `404` "Artifact unavailable" page with `Cache-Control: private, no-store`.
- **Proof:** Admin audit log records `artifacts_enabled: false -> true` for
  `org-a`; `org-a` publish returns a committed version URL and SHA-256; `org-b`
  publish/list/view/download all fail closed without leaking existence.
- **Gotchas:** Switching the active org in the dashboard must never bypass the
  artifact's owning `org_id` check.
- **Observed** · not yet observed.

## `artifacts-publish-viewer-and-sharing`

- **Entry points:** In-sandbox `cw artifacts publish`, dashboard
  `/a/<artifact-id>/<version>`, `/a/<artifact-id>/<version>/download`, **Share**
  modal, **Details** drawer, signed-out `/login?return_to=...`.
- **States to exercise:** First version publish (`v1`), second version publish
  (`v2`), signed-out redirect through sign-in + 2FA back to exact `v1`,
  creator-only default refusal for org member, sharing to org members, revoking
  back to creator-only, and outsider denial throughout.
- **Driving it:**
  1. In an `org-a` Sandbox running Claude, create `./report.md` (`v1`), record
     `sha256sum ./report.md`, and run `cw artifacts publish ./report.md`.
  2. Modify `./report.md` (`v2`), record its new SHA-256, and run
     `cw artifacts publish ./report.md --artifact <artifact-id>` to publish `v2`.
  3. Open `/a/<artifact-id>/1` in a signed-out browser context: confirm redirect
     to `/login?return_to=%2Fa%2F<artifact-id>%2F1`, complete sign-in and 2FA as
     the creator, and confirm landing on `v1` (not `v2`). Verify the rendered
     Markdown matches `v1` and downloading `v1` produces the exact `v1` SHA-256.
     Confirm **Details** shows the source Sandbox and verified session (if
     applicable) and that `Cache-Control: private, no-store` is set.
  4. As a second member of `org-a`, open `/a/<artifact-id>/1` and
     `/a/<artifact-id>/1/download`: confirm generic `404` "Artifact unavailable".
  5. As the creator, open **Share**, change access to `<org-a> members`, and
     save. Reload as the second `org-a` member: confirm `v1` renders and
     downloads with matching `v1` SHA-256.
  6. As the creator, revoke sharing back to **Only me**. Reload as the second
     `org-a` member: confirm immediate `404` "Artifact unavailable" on both the
     viewer and download URL.
  7. As an outsider (authenticated user not in `org-a`), open
     `/a/<artifact-id>/1` before, during, and after sharing: confirm generic
     `404` "Artifact unavailable" throughout.
- **Proof:** Exact `v1` and `v2` SHA-256 checksums match downloaded bytes;
  version picker switches cleanly between `v1` and `v2`; member access flips
  immediately on share and revoke; outsider is denied in every state; zero R2 or
  user credentials exist inside the publishing Sandbox.
- **Gotchas:** Verify `v1` remains immutable after `v2` is published, and verify
  signed-out redirect preserves `/1` rather than dropping to `/dashboard/` or
  latest version.
- **Observed** · not yet observed.

## `artifacts-handoff-send-to-sandbox`

- **Entry points:** Dashboard `/artifacts` library, `/a/<artifact-id>/<version>`,
  **Send to Sandbox** modal, destination Sandbox shell / Codex session.
- **States to exercise:** Source Sandbox deleted after publish; locating the
  artifact from the organization library; sending `v1` (not latest `v2`) to a
  fresh Codex Sandbox; reading the file under the normal workspace identity.
- **Driving it:**
  1. Delete the disposable source Sandbox that published `<artifact-id>`.
  2. Open `/artifacts` in `org-a`, open `<artifact-id>`, select `v1` in the
     version picker, and click **Send to Sandbox**.
  3. Select a fresh running Codex Sandbox in `org-a`, keep the default
     `/workspace/report.md` path, and submit.
  4. Inside the Codex Sandbox, inspect file ownership (`stat`) and run
     `sha256sum /workspace/report.md`, and have Codex read `/workspace/report.md`.
- **Proof:** `/workspace/report.md` is owned by the normal workspace user
  (`codewire`), readable by Codex, and its SHA-256 equals the original `v1`
  SHA-256 even though the source Sandbox no longer exists.
- **Gotchas:** Ensure Send to Sandbox transfers the **selected** version (`v1`)
  rather than `latest_version` (`v2`).
- **Observed** · not yet observed.

## `artifacts-disable-reenable-and-interrupted-upload`

- **Entry points:** Dashboard `/admin/organizations/<id>`, already-open
  `/a/<artifact-id>/<version>` page, direct download URL, `cw artifacts publish`.
- **States to exercise:** Disabling an enabled org while a viewer tab is open;
  re-enabling the org and verifying old links recover with identical bytes;
  interrupting an upload mid-stream and retrying cleanly without exposing a
  partial version.
- **Driving it:**
  1. Keep `/a/<artifact-id>/1` open in a signed-in browser tab.
  2. As a global admin, disable **Artifacts** for `org-a` on
     `/admin/organizations/<id>`.
  3. From the already-open tab, trigger Download, Share, and Send to Sandbox,
     and reload `/a/<artifact-id>/1` and `/a/<artifact-id>/1/download`: confirm
     every action and direct URL fails closed (`404` / refused).
  4. Re-enable **Artifacts** for `org-a`. Reload `/a/<artifact-id>/1` and
     download its bytes: confirm the exact same `v1` bytes and SHA-256 return.
  5. Start a multi-chunk `cw artifacts publish` upload and interrupt it before
     `CompleteArtifactUpload`. Confirm the library and version picker do **not**
     show a partial version. Re-run `cw artifacts publish`: confirm the retry
     commits cleanly and returns a valid durable link with matching SHA-256.
- **Proof:** Every action fails closed while `artifacts_enabled = false`,
  recovers with identical `v1` SHA-256 on re-enable, and no `uploading` /
  partial version is ever visible after an interrupted upload.
- **Gotchas:** Clean up test organizations, test Sandboxes, and test artifacts
  by exact ID after the Dev walk.
- **Observed** · not yet observed.

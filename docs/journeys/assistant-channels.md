# Assistant channels (Gmail, Slack, and BYO iMessage/SMS)

Assistant channels let an opted-in organization connect Gmail & Calendar, Slack,
and BYO Linq/Blooio messaging credentials behind the Codewire TLS front door and
route verified inbound webhooks into a designated Sandbox's agent sessions.

## `assistant-channels-org-gate`

Sign in as a global administrator and open an organization on `/admin/organizations/<id>`.
Confirm **Assistant channels** is unchecked by default. Check **Assistant channels**
and save; confirm the audited update persists across reload and that `GetOrganization`
returns `assistant_channels = true` for that organization while other organizations
remain `false`. Uncheck **Assistant channels**, save, and confirm it returns to `false`.

**Observed** · not yet observed.

## `assistant-channels-credentials`

In an organization with **Assistant channels** enabled, open **Settings → Credentials**
and click **Add credential**:

1. **Gmail:** Choose **Connect Gmail**, keep **Read and draft** selected, complete
   OAuth consent, and confirm the saved row shows `Active` with `Read and draft`.
   Inside a Sandbox bound to a profile containing it, confirm reading threads and
   creating drafts succeeds on `gmail.googleapis.com` while `POST .../messages/send`
   is refused at the front door and no raw Google OAuth token exists inside the VM.
2. **Slack:** Choose **Connect Slack** with **App bot (`@Codewire`)**, complete OAuth v2,
   and confirm the saved row shows `Active`. Confirm `cw-slack` works on `slack.com`
   through a `cwp1_…` placeholder with no raw Slack token inside the VM.
3. **BYO iMessage & SMS:** Choose **Add messaging**, select **Linq** (`api.linqapp.com`)
   or **Blooio** (`api.blooio.com`), enter a key and an allowed E.164 recipient, and
   confirm messages to that recipient succeed while messages to any other number are
   refused at the front door.

**Observed** · not yet observed.

## `assistant-channels-sandbox-inbound`

In an organization with **Assistant channels** enabled:

1. Open **Create Sandbox** and **Edit Sandbox** on a normal Sandbox. Confirm
   **Inbound channels** defaults to `Off` and **Ports** sits behind its secondary
   `Ports` screen.
2. On a designated assistant Sandbox bound to the `assistant` profile, open **Edit**,
   open **Inbound channels**, select `Claude Code`, enable **Slack messages & @mentions**
   and **iMessage & SMS** with an allowed sender number, and save without restarting
   the Sandbox.
3. Send a Slack `@Codewire` mention and an allowlisted iMessage to a stopped or
   hibernated assistant Sandbox; confirm it wakes automatically, runs a durable
   `EnvironmentAgentService` turn visible in the Sandbox workspace tabs, and posts
   the reply back in thread. Confirm an unallowlisted phone number is dropped without
   waking the Sandbox.

**Observed** · not yet observed.

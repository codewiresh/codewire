# First-run onboarding

How a new account goes from verification to a working Cloud organization and
connected credentials: the 5-step full-screen onboarding overlay laid over the
Codewire interface (#6659). Each step shares the full Codewire wordmark above
the card, 5 circle-to-pill progress dots below it, and a bottom corner bar with
account escape actions on the left and the signed-in email on the right. The
format is in [README.md](README.md).

## Where it stands

Updated 2026-12-08. All 9 steps observed on Dev (`#6659`, open sign-up + capacity-gated activation, Dev source `c45393c1f1` / `77066b9dfb`, `cw v0.4.51`, headless Chromium `1440×900`, Stripe test mode).

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `onboarding-welcome` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659) | not yet observed |
| `onboarding-workspace` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659) | not yet observed |
| `onboarding-plan` | not yet observed | observed 2026-12-08 (`c45393c1f1` / `77066b9dfb`, #6659, #6983) | not yet observed |
| `onboarding-2fa` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659) | not yet observed |
| `onboarding-code` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659; synthetic SSH + GitHub inline dialog actions; human GitHub OAuth/App install not driven) | not yet observed |
| `onboarding-ai` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659; all 4 inline dialogs + synthetic Anthropic API key; human OAuth providers not driven) | not yet observed |
| `onboarding-cli` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659) | not yet observed |
| `onboarding-waiting-and-activation` | not yet observed | observed 2026-12-08 (`c45393c1f1`, #6659, #6983, #6999; open-tab SSE auto-unlock did not fire within 15 s, reload unlocked cleanly) | not yet observed |
| `onboarding-resume-and-bypass` | not yet observed | observed 2026-12-08 (`c45393c1f1` / `77066b9dfb`, #6659; self-hosted billing-disabled mode not run on hosted Dev) | not yet observed |

## Before the walk

- Start with a fresh verified account that belongs to no organization and has
  not enabled two-factor authentication.
- For hosted Cloud plan checks, run with Stripe test keys configured; for
  self-hosted bypass checks, run with billing disabled.
- Remove scratch organizations and accounts after the walk.

## 0. `onboarding-welcome`: capacity-scaling welcome (unactivated accounts only)

- **Entry points:** first sign-in after verification (or OAuth sign-up) when the
  account is waiting for cloud activation (`users.cloud_activated_at IS NULL`);
  `/onboarding/welcome`.
- **States to exercise:**
  - unactivated new sign-up: opens on **Welcome to Codewire** explaining *"We're
    just getting started and scaling up our capacity. Please finish setting up
    your organization and billing, and we'll email `<email>` the moment your
    account is activated."*, with the 3-item setup overview and **Continue
    setup** advancing to `/onboarding/workspace`;
  - already-activated account (invited to an active org, existing account,
    admin-enabled account, or `IDP_SIGNUP=open`): skips `/onboarding/welcome`
    completely and lands directly on `/onboarding/workspace` (or the next
    incomplete step).
- **Proof:** an unactivated account sees no pre-signup Request Access wall,
  signs in directly after email verification, sees `/onboarding/welcome` once,
  and an activated/invited account never sees it.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, dashboard `sha256:d45bcf79fccd`, services
    `sha256:de24f52a8315`, headless Chromium `1440×900`, synthetic scratch
    accounts):
    - Unactivated account (`users.cloud_activated_at IS NULL`,
      `success+cw-onb-a-1208d@simulator.amazonses.com`) landed on
      `/onboarding/welcome` with heading **Welcome to Codewire**, email copy,
      the 3-item setup overview (`1. Create your organization`, `2. Choose your
      plan`, `3. Install the CLI`), and **Continue setup** advancing to
      `/onboarding/workspace`.
    - Already-activated account (`users.cloud_activated_at IS NOT NULL`,
      `success+cw-onb-b-1208d@simulator.amazonses.com`) skipped
      `/onboarding/welcome` completely and landed directly on
      `/onboarding/workspace`.
  - Production: not yet observed.

## 1. `onboarding-workspace`: name your organization

- **Entry points:** first sign-in after verification (redirects to
  `/onboarding/workspace`); `/dashboard/` with zero organizations.
- **States to exercise:** auto-filled URL slug from the organization name;
  manually editing the `Organization URL` field directly (which stops
  auto-overwriting); duplicate or invalid slug error; empty submission; an
  account with a pending invitation seeing the link to view invitations.
- **Driving it:**
  1. Sign in as the new account. Confirm the full-screen overlay opens over the
     blurred Codewire interface with the full Codewire wordmark above the card,
     5 progress dots below (first dot active pill, rest circles), `Sign out`
     and `Delete account` at bottom-left, and `Signed in as <email>` at
     bottom-right.
  2. Type an organization name and verify the `codewire.sh/` URL input updates
     live. Edit the URL input directly, then press **Continue**.
- **Proof:** the organization is created with the exact chosen slug, `Delete
  organization` now appears in the bottom-left escape bar, and the browser
  advances to `/{slug}/onboarding/plan` (or `/{slug}/onboarding/2fa` when
  billing is disabled).
- **Gotchas:** no separate "Edit URL" toggle button; the slug field is editable
  inline.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, headless Chromium `1440×900`, synthetic
    scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`):
    - Full-screen overlay showed progress dots, bottom-left `Sign out` and
      `Delete account`, and bottom-right
      `Signed in as success+cw-onb-a-1208d@simulator.amazonses.com`.
    - Typing `Acme Walk Org` auto-filled slug `acme-walk-org`; editing the URL
      field directly to `cw-onb-a-1208d` locked it against subsequent name
      edits.
    - Submitting a taken slug rendered
      `"An organization with this slug already exists"`.
    - Submitting `cw-onb-a-1208d` created the organization with that exact
      slug, added `Delete organization` to the bottom-left footer, and advanced
      to `/cw-onb-a-1208d/onboarding/plan`.
  - Production: not yet observed.

## 2. `onboarding-plan`: choose a plan to unlock Cloud

- **Entry points:** Step 2 of onboarding (`/{slug}/onboarding/plan`), and any
  direct visit to `/{slug}/` sandbox routes while the organization has no
  active plan.
- **States to exercise:** the 4 vertically stacked plan cards (**Pro** $40/mo
  with $100 compute, up to 50 sandboxes, 8 vCPU / 16 GB RAM, up to 5 teammates;
  **Max** $100/mo Recommended in green with $250 compute, unlimited sandboxes,
  16 vCPU / 32 GB RAM, unlimited teammates; **Ultra** $500/mo with $1,250
  compute, unlimited sandboxes, 16 vCPU / 32 GB RAM, unlimited teammates
  (#7412); **Pay as you go** $0/mo with up to 10 sandboxes,
  inviting the user to add a card to unlock `$20` free compute credit when
  `signup_credit_cents > 0` and opening the in-page Stripe card modal when no
  card is saved so the user can either save one with `$0` charged today (which
  grants the `$20` credit once) or skip adding one to browse or use local VMs,
  #7411) with hover/selection feedback across each plan card; when
  arriving from `/pricing` via `/signup?plan=pro|max|ultra|payg`, the chosen
  plan is preserved in a short-lived cookie through email verification and
  OAuth and highlighted with a `Selected` badge on Step 2 until chosen or
  skipped; while waiting for cloud activation, the subtitle states *"$0 charged
  today — your card won't be billed until your account is activated. Local VMs
  stay free forever."* (and notes that adding a card unlocks `$20` of free
  compute when activated)
  and choosing Pro, Max, Ultra, or PAYG opens the in-page Stripe card modal
  saving the card securely with Stripe (`$0` charged today) and recording
  `organizations.pending_plan` without starting a Stripe charge (neither card
  finish, `credit_changes` notifications from `pending_plan`, nor the
  settlement sweep ever charges automatic top-up or marks the organization out
  of credit while `organizations.cloud_activated_at IS NULL`; Pro/Max/Ultra
  retain automatic top-up for spillover only after activation and monthly
  allowance exhaustion, #6983); when already activated, the subtitle invites
  the user to add a card to unlock `$20` free compute credit (#7411; not yet
  observed),
  Pro/Max/Ultra use Stripe Hosted Checkout and PAYG uses the in-page card modal
  (where **Save card & continue** unlocks the `$20` credit with `$0` charged
  today, and **Skip adding a card** skips adding a card); during Stripe 3DS
  bank confirmation, the card dialog stays centered in its mid-layer (`Plans`
  bottom → `Save a card` middle → 3DS bank confirmation top) with no panel jump
  or reorder; **Skip for now — don't add a card today** (below the plans) and
  **Skip adding a card** (inside the PAYG card modal) advance without requiring
  a card so the user can browse the dashboard or run local VMs (`$0` balance
  until a card is added, #7411; not yet observed) — selecting **+ Create
  Sandbox** later opens the shared 4-card plan picker inline inside the Create
  Sandbox modal (`/{slug}/new/`) for owners/admins (without a Skip option) and
  a read-only lock notice for non-admin members (#7762; not yet observed);
  cancelling Checkout returns
  to Step 2 without activating a plan; `Delete organization` from the
  bottom-left escape bar.
- **Driving it:**
  1. On Step 2, confirm all 3 plan cards stack vertically with aligned 2×2
     non-wrapping spec grids and normal sans numerals (`tabular-nums`).
  2. Choose **Pro** or **Max**, complete Stripe test Checkout, and return to
     `/{slug}/onboarding/plan/return`; or choose **Pay as you go** and save a
     Stripe test card in the modal.
- **Proof:** the organization's plan is active (`pro`, `max`, or `payg`) in
  billing and the browser advances immediately to `/{slug}/onboarding/2fa`
  without waiting for a webhook retry.
- **Gotchas:** local VMs (`cw create --local`) remain unaffected regardless of
  plan state.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1` / `77066b9dfb`, headless Chromium `1440×900`,
    Stripe test mode with test card `4242 4242 4242 4242`, synthetic scratch
    organizations removed cleanly afterwards):
    - Visiting `/signup?plan=pro` preserved `codewire_onboarding_plan=pro` and
      rendered the `Selected` badge on **Pro** alongside the `Recommended`
      badge on **Max**; all 3 plan cards stacked vertically with `tabular-nums`
      amounts and zero horizontal overflow.
    - **Waiting for cloud activation (`#6983`):** subtitle read *"$0 charged
      today — your card won’t be billed until your account is activated. Local
      VMs stay free forever."* Choosing **Pro** opened `#payg-card-dialog`
      ("Save a card for Pro", `$0` charged today); saving Visa 4242 advanced
      immediately to `/cw-onb-a-1208d/onboarding/2fa` with
      `billing_plan=none`, `pending_plan=pro`, `has_payment_method=true`,
      `credit_exhausted_at=NULL`, `0` `billing_top_ups` rows, and `0`
      `billing_credit_ledger` rows.
    - **Already activated:** cancelling Stripe Hosted Checkout returned to
      `/{slug}/onboarding/plan?canceled=1` with `billing_plan=none`;
      completing **Pro** and **Max** via Stripe Hosted Checkout and **Pay as
      you go** via `#payg-card-dialog` each activated immediately (see
      `billing-plan-subscribe` in [billing-and-credits.md](billing-and-credits.md));
      **Skip for now — don’t add a card today** advanced to Step 3 without a
      card. Stripe 3DS bank confirmation stacking order was verified in
      Playwright fixture tests (`ssr-dashboard.onboarding.ssr.ts`), not
      triggered live with a 3DS test card on Dev.
  - Dev, 2026-12-09 (`7f56e5c277`, `promote-dev` `#103568`,
    `dashboard@sha256:2a4e4f03001d`, `services@sha256:279c69897ca9`, headless
    Chromium `1440×900` and `390×844`, synthetic scratch account
    `success+cw-7411walk-1209@simulator.amazonses.com`, deleted cleanly
    afterwards with 0 leftovers, #7411, #7412):
    - **`#7412` Ultra + PAYG (10) / Pro (50):** `/pricing` bento page and
      Compare Plans table rendered **Ultra** (`$500 / mo`, `$1,250 / mo`
      compute, Unlimited sandboxes, `16 vCPU · 32 GB · 200 GB`, Unlimited
      teammates), **Pro** (`$40 / mo`, `$100 / mo` compute, `Up to 50`
      sandboxes), and **Pay as you go** (`$0 / mo`, `Up to 10` sandboxes) with
      0 overflow (`1440/1440`, `390/390`) and 0 console/page/HTTP errors.
      Visiting `/signup?plan=ultra` preserved `codewire_onboarding_plan=ultra`
      and rendered the `Selected` badge on **Ultra** alongside all 4 stacked
      plan cards on `/cw-7411-a-1209/onboarding/plan`; `#switch-plan-dialog` on
      `/cw-7411-a-1209/billing/` showed all 4 plans with the same updated
      limits cleanly at both viewports.
    - **`#7411` `$20` sign-up credit + skippable card + no double-grant:**
      first organization `cw-7411-a-1209` received `20,000,000,000` nano-USD
      (`signup_credit` grant) and set `users.signup_credit_granted_at`; Step 2
      showed the `$20` free cloud compute subtitle and `$20 free credit ready`
      on PAYG; clicking **Choose PAYG** opened `#payg-card-dialog` (*"$0
      charged today"*, **Skip adding a card**); clicking **Skip adding a card**
      advanced to `/cw-7411-a-1209/onboarding/2fa` with
      `has_payment_method=false`; Billing showed `$20.00` and `No card yet.`;
      cloud Sandbox `walk-7411-sb` was admitted and ran immediately on the
      `$20` balance without a card. Creating a second org (`cw-7411-b-1209`)
      and deleting both orgs then recreating a third (`cw-7411-c-1209`) both
      received `$0` (`0` ledger rows, no `$20` copy on Step 2).
  - Production: not yet observed.

## 3. `onboarding-2fa`: secure your account

- **Entry points:** Step 3 of onboarding (`/{slug}/onboarding/2fa`), `/setup-2fa`,
  Account › Security **Set up**, and any 2FA-enforced route visited while 2FA is
  not yet enabled and not skipped for the session. There is only one 2FA setup UI
  (the onboarding 2FA design); the legacy standalone `setup-two-factor.html`
  screen is retired and never interrupts users before organization creation.
- **States to exercise:** top-aligned QR cutout with Steps 1 and 2 aligned down
  the right column; setup key partially masked by default; clicking the eye
  icon reveals/hides the full key; clicking the copy icon copies the full key
  and swaps to a green checkmark; wrong 6-digit code error re-rendering the same
  onboarding 2FA card with the same QR/secret; valid 6-digit code enabling 2FA
  and showing one-time recovery codes; **Set up later** skipping to the return
  target for this session only; Step 3's progress dot staying unfinished on
  later steps until 2FA is actually enabled; revisiting a 2FA-enforced route
  without 2FA re-opening the onboarding 2FA step.
- **Driving it:**
  1. Confirm first-run sign-in lands on `/onboarding/workspace` (Step 1) and
     never intercepts with 2FA before organization creation.
  2. On Step 3, confirm the setup key starts masked (e.g. `ABCD •••• •••• WXYZ`),
     toggle visibility with the eye icon, and click the copy icon.
  3. Either enter a valid 6-digit TOTP code and submit **Enable two-factor
     authentication**, or click **Set up later**.
- **Proof:** enabling 2FA activates TOTP on the account and shows recovery
  codes before continuing to `return_to` (default `/{slug}/onboarding/code`);
  **Set up later** marks the session skip and advances while leaving Step 3's
  progress dot unfinished; hitting any 2FA-enforced route on a new session
  re-opens the onboarding 2FA step instead of a legacy standalone page. An
  account that already enabled 2FA skips Step 3.
- **Gotchas:** onboarding workspace and plan routes allow pre-2FA sessions so
  users reach 2FA at Step 3 rather than before organization creation, while
  all protected dashboard, sandbox, settings, and API routes still enforce 2FA
  server-side.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, headless Chromium `1440×900`, synthetic
    scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`):
    - First-run sign-in never intercepted with 2FA before organization
      creation.
    - On `/cw-onb-a-1208d/onboarding/2fa`, the setup key started masked
      (`6VBV •••• •••• KE22`), toggled to the full 39-character spaced Base32
      key via **Show setup key** and back to masked via **Hide setup key**.
    - Submitting wrong 6-digit code `000000` returned `"The verification code
      is invalid. Enter the current code from your authenticator."` while
      keeping the exact same TOTP secret.
    - Clicking **Set up later** advanced to `/cw-onb-a-1208d/onboarding/code`
      with Step 3's progress dot left unfinished (`data-state=null`); opening a
      fresh browser session and visiting `/cw-onb-a-1208d/billing/` redirected
      to `/cw-onb-a-1208d/onboarding/2fa?return_to=%2Fcw-onb-a-1208d%2Fbilling%2F`.
    - Submitting a valid RFC 6238 TOTP code enabled 2FA
      (`/setup-2fa/_actions/verify`), rendered one-time recovery codes, and
      continued cleanly to `/cw-onb-a-1208d/onboarding/code`.
  - Production: not yet observed.

## 4. `onboarding-code`: connect GitHub, Git, and SSH

- **Entry points:** Step 4 of onboarding (`/{slug}/onboarding/code`).
- **States to exercise:** step title and nav label naming GitHub, Git, and SSH
  (never "Connect your code"); **Connect GitHub** opening the shared
  `Connect GitHub` credential dialog inline over Step 4 (identical to Settings →
  Credentials, with **Configure GitHub access** posting to
  `/{slug}/onboarding/code/_actions/github/install` and **Continue to GitHub**
  posting directly to `/{slug}/onboarding/code/_actions/github/authorize`);
  seamless single-flow GitHub App installation when the account has not yet
  installed the Codewire GitHub App (`CREDENTIAL_GITHUB_INSTALLATION_REQUIRED`
  on the first callback automatically sets a short-lived, session-bound
  `codewire_github_app_install` cookie and redirects to
  `https://github.com/apps/<slug>/installations/new`, returning via GitHub's
  Setup URL `/settings/credentials/?setup_action=install` to automatically
  complete the OAuth callback with a one-hop anti-loop fence and land directly
  on Step 5 `/{slug}/onboarding/ai?message=github-app-connected`); if no
  installation is still present after that one-hop install return (or GitHub
  returns `setup_action=request` pending org-admin approval), stopping on
  `/{slug}/onboarding/code?error=github-installation-required&dialog=connect-github`
  with **Install GitHub App** as the primary focused action instead of looping
  back into OAuth; **Add SSH key** opening the shared SSH key dialog
  (`Generate` / `Import`) inline over Step 4 and returning to
  `/{slug}/onboarding/code` with `Key added`; **Continue** and **Skip for
  now** advancing to Step 5.
- **Driving it:**
  1. Confirm the heading reads **Connect GitHub, Git, and SSH** with card
     headings **Connect GitHub** and **Create or import SSH key**.
  2. Click **Connect GitHub** and verify it opens the shared `Connect GitHub`
     dialog inline over Step 4 whose **Continue to GitHub** button posts to
     `/{slug}/onboarding/code/_actions/github/authorize`, redirecting straight
     to GitHub OAuth with the browser-bound onboarding return cookie instead of
     opening `/settings/credentials/`.
  3. On a fresh GitHub account with no Codewire App installation, confirm the
     callback automatically redirects to GitHub App installation, and returning
     via `/settings/credentials/?setup_action=install` automatically completes
     GitHub OAuth and lands directly on Step 5 (`/{slug}/onboarding/ai`) with
     the confirmation banner; on an account that already has the App installed,
     confirm the callback lands directly on Step 5 (`/{slug}/onboarding/ai`).
     Verify **Add SSH key** opens the shared SSH dialog inline and returns to
     Step 4 with `Key added` (or click **Skip for now**).
- **Proof:** connected credentials appear in Settings → Credentials, both
  GitHub and SSH stay inside onboarding without leaving the user stranded on
  `/settings/credentials/`, completing GitHub from Step 4 advances straight to
  `/{slug}/onboarding/ai`, and **Continue** advances to `/{slug}/onboarding/ai`.
- **Gotchas:** real GitHub OAuth and App installation require a human sign-in;
  direct POST target, automatic install-then-OAuth chaining, one-hop loop
  guard, and Step 5 return can be verified with a mock GitHub endpoint or live
  OAuth redirect inspection.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, headless Chromium `1440×900`, synthetic
    scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`):
    - Rendered heading **Connect GitHub, Git, and SSH** with card headings
      **Connect GitHub** and **Create or import SSH key**.
    - Clicking **Connect GitHub** opened the shared `Connect GitHub` dialog
      inline over Step 4 with `#connect-github-form` posting to
      `/cw-onb-a-1208d/onboarding/code/_actions/github/authorize` and
      `#install-github-app-form` posting to
      `/cw-onb-a-1208d/onboarding/code/_actions/github/install`. (Live human
      GitHub OAuth and GitHub App installation were not driven.)
    - Clicking **Add SSH key** → **Generate** → **Generate SSH key** generated
      a synthetic SSH key inline and returned directly to
      `/cw-onb-a-1208d/onboarding/code?message=credential-generated` with the
      `Key added` badge; **Continue** advanced to
      `/cw-onb-a-1208d/onboarding/ai`.
  - Production: not yet observed.

## 5. `onboarding-ai`: bring your AI subscription

- **Entry points:** Step 5 of onboarding (`/{slug}/onboarding/ai`).
- **States to exercise:** provider brand icons inside each button left of the
  label (**Claude**, **ChatGPT Codex**, **Antigravity**, **API key**); single
  borderless credential-proxy trust line with green dot and no em dash; each
  button opening the exact same shared credential dialog used in Settings →
  Credentials inline over Step 5 without navigating away to
  `/settings/credentials/`: **Connect Claude** (`#add-claude-subscription-token`
  `claude setup-token` paste), **Connect Codex** (`#connect-codex` inline SSE
  device-code modal), **Connect Antigravity** (`#add-antigravity-sign-in` 2-step
  Google sign-in code-paste modal), and **Add key** (provider chooser opening
  the shared Anthropic / OpenAI / Gemini API key dialogs); saving any credential
  returns directly to `/{slug}/onboarding/ai` showing `Connected` / `Key saved`
  so additional providers can still be connected before clicking **Continue** or
  **Skip for now**.
- **Driving it:**
  1. Connect a synthetic API key or Claude token (or real Codex/Antigravity
     sign-in) through the inline dialog on Step 5, confirm it returns to
     `/{slug}/onboarding/ai` with `Connected` / `Key saved` without leaving
     onboarding, and press **Continue** (or **Skip for now**).
- **Proof:** every credential dialog on Step 5 renders the shared Settings →
  Credentials dialog component inline, saves without leaving onboarding, and
  **Continue** advances to `/{slug}/onboarding/cli`.
- **Gotchas:** real Claude, Codex, and Antigravity sign-ins require a human
  account; API key and Claude token enrollment prove the shared inline modal
  path with synthetic values.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, headless Chromium `1440×900`, synthetic
    scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`):
    - Trust line read `"Protected by Codewire’s credential proxy. Sandboxes
      never see your keys."` with no em dash.
    - All four buttons (**Connect Claude**, **Connect Codex**, **Connect
      Antigravity**, **Add key**) opened their shared Settings → Credentials
      dialogs inline over Step 5 (`Connect Claude (token)`, `Connect Codex`,
      `Connect Antigravity`, `Add API key`).
    - Submitting a synthetic canary Anthropic API key via **Add key** → **Add
      Anthropic key** saved inline and returned directly to
      `/cw-onb-a-1208d/onboarding/ai?message=credential-added` with the `Key
      saved` badge; **Continue** advanced to `/cw-onb-a-1208d/onboarding/cli`.
      (Real human OAuth sign-ins for Claude/Codex/Antigravity were not driven.)
  - Production: not yet observed.

## 6. `onboarding-cli`: install the Codewire CLI

- **Entry points:** Step after AI credentials (`/{slug}/onboarding/cli`) for
  both waiting and activated accounts.
- **States to exercise:** three flat `.cw-copy-command` rows (no nested outer
  cards) left-aligned with the primary button: (1) `curl -fsSL
  https://get.codewire.sh | sh`, (2) `cw login` (shows `CLI signed in` badge
  once `users.cli_signed_in_at` is set, and refreshes automatically when
  returning focus to the tab via `/{slug}/onboarding/cli/_status`), (3) `cw
  create --local --name app --path .`, plus the agent prompt copy link;
  **Continue** / **Finish setup** and **Skip for now**.
- **Proof:** for an already-activated account, finishing marks
  `users.onboarding_completed_at` and lands on `/{slug}/`; for an unactivated
  account, finishing marks `users.onboarding_completed_at` and advances to
  `/{slug}/onboarding/waiting`.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, `cw v0.4.51`, headless Chromium `1440×900`,
    synthetic scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`):
    - Rendered the three `.cw-copy-command` rows
      (`curl -fsSL https://get.codewire.sh | sh`, `cw login`,
      `cw create --local --name app --path .`) and the agent-prompt copy link.
    - Running real `cw login` as the unactivated account printed
      `-> Cloud sandboxes are waiting for capacity activation; local sandboxes
      work now: cw create --local`, set `users.cli_signed_in_at`, made
      `/cw-onb-a-1208d/onboarding/cli/_status` return
      `{"cli_signed_in":true}`, and revealed the live `CLI signed in` badge on
      tab focus.
    - Clicking **Continue** advanced the unactivated account to
      `/cw-onb-a-1208d/onboarding/waiting`.
  - Production: not yet observed.

## 7. `onboarding-waiting-and-activation`: waiting confirmation, dashboard gate, CLI refusal, and Admin 1-click Enable

- **Entry points:** `/{slug}/onboarding/waiting` (onboarding end for unactivated
  accounts), `/{slug}/` and `/{slug}/new/` while `organizations.cloud_activated_at IS NULL`,
  `cw login` / `cw create --cloud` / `cw start`, and `/admin/accounts/`.
- **States to exercise:**
  - onboarding end confirmation summarizes organization, reserved plan / card
    status (or skipped card), CLI status, and activation email address, with
    **Go to Dashboard**;
  - dashboard waiting state shows the warning banner, locked **Create Sandbox**
    controls, and the two-column `.cw-start` layout (**On your machine** ready
    now for free; **In the cloud** with **Email confirmed** and **Waiting for
    activation**);
  - opening **Create Sandbox** (`/{slug}/new/` or the Create Sandbox drawer)
    while the account or organization is locked (`users.cloud_activated_at IS
    NULL` or `organizations.cloud_activated_at IS NULL`) renders only a lock
    icon (`#icon-lock`) and a clear explanation of why cloud Sandboxes are
    locked and what happens next — zero form fields (`<input>`, `<select>`,
    `<textarea>`, `<form>`), no resource/repository/credential/profile inputs,
    and no submit or preset controls (#6999);
  - backend `CreateEnvironment` and `StartEnvironment` for cloud compute
    (`backend.platform_compute()`) fail closed with `403` /
    `ConnectCode::FailedPrecondition` (`ORG_NOT_ACTIVATED` / CLI JSON code
    `waiting_for_activation`), while local VMs and BYO hosts stay allowed;
  - `cw login` succeeds and prints a soft status note when the selected
    organization is waiting for cloud activation; `cw create --cloud` prints the
    structured activation refusal naming the organization, email notification,
    and `cw create --local`;
  - Admin `/admin/accounts/` lists waiting accounts first, highlights `CLI
    active` accounts, and offers quick filters (`All`, `Waiting`, `Card / CLI
    ready`) to prioritize enablement. Clicking 1-click **Enable** sets
    `users.cloud_activated_at` and `organizations.cloud_activated_at`, starts
    any reserved `pending_plan` (`payg` active; `pro`/`max` Stripe subscription
    on the saved default card, granting the monthly compute allowance before
    clearing `pending_plan` and never firing an automatic `$20` top-up while
    `pending_plan` is set, while the initial allowance is pending, or when the
    card needs confirmation on Billing, #6983), emits the live SSE notification
    so an open waiting dashboard unlocks automatically, and sends the activation
    email rendered with `codewire-email` (deep-linking to `/{slug}/new/` when
    ready, or `/{slug}/billing` when card confirmation is required);
  - once activated, zero waiting screens, banners, or locks remain.
- **Proof:** before Enable, `/{slug}/new/` renders only the lock icon and
  explanation with zero form fields, cloud create/start is refused on UI and
  CLI while `cw create --local` succeeds; after 1-click Enable, the activation
  email is delivered, the reserved plan starts (when saved), and cloud
  create/start succeeds.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1`, `cw v0.4.51`, headless Chromium `1440×900`,
    synthetic scratch account `success+cw-onb-a-1208d@simulator.amazonses.com`
    and temporary synthetic Dev-only admin demoted and deleted afterwards):
    - `/cw-onb-a-1208d/onboarding/waiting` showed heading **Your account is
      waiting for activation** with badges `Ready`, `Saved`, `Confirmed`,
      `Waiting for activation`; **Go to Dashboard** set
      `users.onboarding_completed_at` and landed on `/cw-onb-a-1208d/` showing
      the two-column waiting layout (**On your machine** + **In the cloud**
      with **Waiting for activation**).
    - Opening `/cw-onb-a-1208d/new/` while locked (`#6999`) rendered the
      locked Create Sandbox dialog with `#icon-lock` and *"Account locked while
      waiting for activation"* with zero create-sandbox form fields inside the
      dialog.
    - `cw --cloud create --output json` exited `1` with
      `"code": "waiting_for_activation"`, `"local_create": "cw create --local"`,
      and *"Walk Onb A 1208d is waiting for cloud activation while we scale up
      capacity. We'll email you the moment your account is activated."*
    - On `/admin/accounts/`, User A appeared at the top with `CLI active`,
      `Pro reserved ($0 charged)`, `Verified`, and 1-click **Enable**. Clicking
      **Enable** redirected to `/admin/accounts/?message=account-activated`
      ("Account activated and activation email sent."), set
      `users.cloud_activated_at` and `organizations.cloud_activated_at`,
      started the reserved Pro Stripe subscription (`billing_plan=pro`,
      `billing_status=active`, `1` row in `org_subscriptions`), granted the
      `$100` monthly allowance (`100,000,000,000` nano-USD) before clearing
      `pending_plan`, and charged `$0` in automatic top-ups (`0` rows in
      `billing_top_ups`, `credit_exhausted_at = NULL`, `#6983`).
    - Side observations: the open waiting dashboard tab did not auto-unlock via
      SSE within 15 s (reloading `/cw-onb-a-1208d/` immediately showed zero
      waiting banners or locks); post-activation `cw create --cloud` with
      explicit `--disk 50` succeeded cleanly (whereas default `120 GiB` disk
      hit Pro's `100 GiB` cap — see `billing-plan-quotas`).
  - Production: not yet observed.

## 8. `onboarding-resume-and-bypass`: resume, second org, invitations and self-hosted

- **Entry points:** `/onboarding` and `/onboarding/` (deterministic live-state
  resume), reloading mid-onboarding; visiting `/dashboard/` mid-onboarding;
  visiting `/{slug}/` before choosing a plan; creating a second organization;
  accepting an invitation to an existing organization; running with billing
  disabled or on the `unlimited` rate card.
- **States to exercise:**
  - `/onboarding`, `/onboarding/`, `/dashboard/`, or any already-completed
    onboarding step URL resolves live server state (org -> plan -> 2FA ->
    GitHub/Git/SSH -> AI) and routes directly to the first genuinely incomplete
    step — never sending a user who already chose a plan, enabled 2FA, or
    connected GitHub back to completed steps;
  - dismissing onboarding (`X`) when 2FA is complete lands on the valid `/{slug}/`
    organization page (`200 OK`, never 404); dismissing before 2FA keeps 2FA
    unfinished and re-opens `/{slug}/onboarding/2fa` on protected routes;
  - direct navigation to `/{slug}/` without a plan redirects to
    `/{slug}/onboarding/plan`, while `/settings/` and `/{slug}/billing/` stay
    reachable;
  - creating a new organization via `/organizations/new/` as an
    already-onboarded user redirects to `/{slug}/onboarding/plan?flow=org` (2
    progress dots) and finishes directly on `/{slug}/` after picking a plan,
    returning from Stripe Checkout, saving a PAYG card, or skipping/dismissing,
    without replaying personal 2FA/GitHub/AI steps;
  - accepting an organization invitation skips Steps 1–2 and enters the personal
    steps (2FA if needed, code, AI);
  - self-hosted (`STRIPE_SECRET_KEY` unset) or `unlimited` organizations skip
    Step 2 automatically.
- **Driving it:** exercise each entry state in a browser and check the target
  route and progress dot count.
- **Proof:** each state lands on the exact route in the route table and never
  traps a user who wants to sign out or delete their organization/account.
- **Gotchas:** existing accounts migrated from before #6659 have
  `onboarding_completed_at` backfilled and are not forced back through
  onboarding.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1` / `77066b9dfb`, headless Chromium `1440×900`,
    synthetic scratch accounts removed cleanly afterwards):
    - Dismissing (`X`) before 2FA kept 2FA unfinished and redirected protected
      routes (`/{slugB}/`) back to `/{slugB}/onboarding/2fa?return_to=...`;
      after enabling 2FA without a plan, `/onboarding/` routed deterministically
      to `/{slugB}/onboarding/plan` while `/{slugB}/billing/` stayed reachable
      (HTTP `200`).
    - Setting `organizations.rate_card = 'unlimited'` on `{slugB}` skipped Step
      2 automatically (`/onboarding/` routed to `/{slugB}/onboarding/code`),
      and dismissing (`X`) with 2FA enabled landed cleanly on `/{slugB}/`
      (HTTP `200`).
    - Creating a second organization via `/organizations/new/` as an
      already-onboarded account redirected to
      `/{slugA2}/onboarding/plan?flow=org` with `2` progress dots, and **Skip
      for now** landed directly on `/{slugA2}/` without replaying 2FA/code/AI.
    - Accepting an organization invitation as a fresh un-onboarded account
      (`success+cw-onb-inv-1208b@simulator.amazonses.com` invited to
      `cw-bp-max-1208b`) caused `/onboarding/` on a fresh session to skip Steps
      1–2 and land directly on `/cw-bp-max-1208b/onboarding/2fa`.
    - Self-hosted (`STRIPE_SECRET_KEY` unset) bypass was not run on hosted Dev.
  - Production: not yet observed.

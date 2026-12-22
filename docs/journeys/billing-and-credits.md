# Billing and compute credit

An organization pays for cloud Sandboxes from a prepaid compute balance: a
card tops it up, running Sandboxes draw it down per second at the
organization's rate card, and an empty balance refuses new work. The model
and its owner decisions are #3381; Stripe delivery is proven by #3263; the
launch walk's step 6 (`launch-buy-credit`, [launch.md](launch.md)) walks the
same steps on Production. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-12. Production does not enforce credit yet: it starts with
the first Production release after codewire/deploy#245.

- **Dashboard Billing layout (#6350):** observed on Dev, 2026-12-06, Dev
  source `6435ddca96` (`codewire/deploy` `4ed8fe60`, dashboard
  `sha256:20871f7d9d67`), headless Chromium at `1440×900` and `390×844` across
  synthetic Dev identities `personal-walk` (member of
  `codewire-dev-personal-walk`), `e2e@codewire.sh` (owner of
  `codewire-dev-e2e`), and `billing-rehearsal` (owner of Regular-rate-card
  `codewire-dev-billing-rehearsal`): all rendered sections (**Payment
  methods**, **Automatic top-up**, **Add credit**, **Invoices**, **Sandbox
  Usage**, **Recent Activity**) and the Sandbox Usage stat grid rendered
  boxless with 1 px header hairlines, zero `.cw-card` boxes, zero horizontal
  overflow, and zero console/API/CSP errors; **Add card** opened with its
  modal box (1 px border, 12 px radius), fit both viewports, and closed
  cleanly without mutating data. Template/fixture audit also caught a
  pre-existing `#6659` regression on active-plan organizations (`cw-stat-grid`
  inside `cw-plan-card` missing `cw-stat-grid--plain`, drawing 3 boxed stat
  cards): fixed in `organization-billing-stack.html` and verified in
  `organization-billing.html` design-fixture tests at 1440 and 390 px, and
  **observed live on Dev on 2026-12-08** (`c45393c1f1`, dashboard
  `sha256:d45bcf79fccd`, active-plan Pro organization `cw-bp-pro-1208b`,
  headless Chromium at `1440×900` and `390×844`): `.cw-plan-card` rendered
  `dl.cw-stat-grid.cw-stat-grid--plain` with all 3 `.cw-stat` cells boxless
  (`background: rgba(0, 0, 0, 0)`, `border: 0px`, `border-radius: 0px`),
  `Pro Plan` + `Active` badge on the same line as **Switch plan** and **Manage
  in Stripe ↗** at desktop, `0` `.cw-card` boxes, `0` horizontal overflow
  (`1440/1440` and `390/390`), and `0` console/API/CSP errors.

| ID | Dev | Production |
| --- | --- | --- |
| `billing-card` | observed 2026-11-11 (#3381) | not yet observed |
| `billing-auto-top-up` | observed 2026-11-11 (#3381) | not yet observed |
| `billing-add-credit` | not yet observed | not yet observed |
| `billing-receipt` | billing's skip observed 2026-11-18 (#4816) | Stripe's receipt observed 2026-11-21 (#4816) |
| `billing-costs` | observed 2026-11-13 (#3954) | not yet observed |
| `billing-zero-refusal` | observed 2026-11-11 and 2026-11-13 (#3381) | not yet observed |
| `billing-admin-adjust` | not yet observed | not yet observed |
| `billing-banner` | not yet observed | not yet observed |
| `billing-admin-prices` | observed 2026-12-07 at `ea9855ea7d` (#5782) | not yet observed |
| `billing-operator-notice` | not yet observed (#5358) | not yet observed |
| `billing-notice` | sent once observed 2026-11-13 (#4087), credit-stop observed 2026-12-16 (#6108), multi-org low + exhausted SES delivery observed 2026-12-22 at `688c23031d` (#5298; real inbox is Owner: email arrived); failure backoff not observed | not yet observed |
| `billing-stripe-delivery` | observed 2026-10-24 (#3263) and 2026-12-08 (`c45393c1f1`/`77066b9dfb`, #6659: `codewire_billing_stripe_webhook_endpoint_healthy=1` + live `customer.subscription.{created,updated,deleted}` deliveries) | endpoint created 2026-10-24 (`codewire_billing_stripe_webhook_endpoint_healthy=1` observed 2026-12-08); live delivery not yet observed |
| `billing-plan-subscribe` | observed 2026-12-08 (`c45393c1f1`/`77066b9dfb`, #6659, #6350) and 2026-12-12 (`732d48f0a1`, #7412 Ultra) | not yet observed |
| `billing-plan-allowance-draw` | observed 2026-12-08 (`77066b9dfb`, #6659) and 2026-12-12 (`732d48f0a1`, #7412 Ultra) | not yet observed |
| `billing-plan-switch-and-cancel` | observed 2026-12-08 (`77066b9dfb`, #6659; `past_due` failed renewal not induced live) | not yet observed |
| `billing-plan-quotas` | observed 2026-12-08 (`77066b9dfb`, #6659) | not yet observed |
| `billing-create-rate-limits` | observed 2026-12-07 at `2176b94711` (#7338) | not yet observed |
| `billing-signup-credit` | not yet observed (card-gated, #7411) | not yet observed (#7411) |
| `billing-create-sandbox-plan-gate` | not yet observed (#7762) | not yet observed (#7762) |

## Before the walk

- Walk as an organization on the Regular rate card. Unlimited is never
  charged and never refused, so it proves nothing here.
- On Dev, `scripts/runtime/dev/with-dev-smoke-auth.sh --openbao-path
  apps/codewire/dev/ci-billing-rehearsal -- COMMAND` runs one command as the
  synthetic billing-rehearsal identity (Regular card). A fresh identity
  comes from `scripts/runtime/dev/provision-dev-smoke-user.sh --rate-card
  regular --create-document --openbao-path apps/codewire/dev/<slug>`; it
  starts at €0 and is never funded.
- Dev's Stripe is in test mode: use Stripe's test cards, such as `4242 4242
  4242 4242` (succeeds) and `4000 0000 0000 0341` (attaches, then declines
  every charge). Production takes real cards.
- Only a platform admin can move a balance by hand (the admin organization
  page, **Rate card and credit**). A walk that needs a low or empty balance
  asks for that adjustment and records both the change and the restore.
- The balance, the month's draw and the rates are readable without the
  dashboard: `cw cost` prints `Balance`; `GetBillingOverview` and
  `GetEnvironmentUsage` on `codewire.console.v1.BillingService` return the
  exact nano-euro figures the Billing page shows.

## 1. `billing-card`: add a card

- **Entry points:** the Billing page (`/<org>/billing/`), **Add card**, the
  page's first action; the "Add a card or credit" link that `cw create
  --cloud` prints at €0.
- **States to exercise:** no card yet; a card added at an empty balance; a
  second card, made the default from its menu; removing the default; a card
  that declines (`4000 0000 0000 0002`); a card that saves but declines
  the charge saving makes (`4000 0000 0000 0341`, #6502); a bank that asks
  to confirm (`4000 0025 0000 3155`); too many tries (#4874); a return link
  the page didn't start.
- **Driving it** (design v4, #4750; the card form stays in the page):
  1. At €0 with no card, choose **Add card**. A dialog opens with Stripe's
     card field, and **Automatic top-up** on at €20 beside it. Its button
     reads **Save card and pay €20**, because saving at an empty balance
     charges the top-up (owner, 2026-11-14). With top-up off, it reads
     **Save card**.
  2. Enter the card and save. A bank's check opens over the dialog. On
     success the dialog closes, and a notice names the card and any charge.
  3. From a card's **⋯** menu, **Make default**, or **Remove card…**. The
     Remove dialog says what happens to the default and to top-up.
- **Proof:** **Payment methods** lists the card, marked **Default**. At an
  empty balance with top-up on, saving it charges whole €20 top-ups until the
  balance is above zero, as one charge (owner, 2026-11-11). A declined card
  or a cancelled bank check says so at the field, and nothing is saved or
  charged. One paid invoice appears under **Invoices**,
  and the balance moves by the amount paid.
- **Saved, but its charge declined** (#6502): at an empty balance with
  top-up on, or with credit chosen under Add credit, a card can save and
  then decline the charge. The dialog stays open and says so: "Your card is
  saved, but its automatic top-up was declined, so no credit was added. Try
  another card." (for a purchase: "…but the payment was declined…", or
  "…declined for insufficient funds…"). Its button becomes **Done**, which
  goes to Billing. There the card is listed as the default, the notice says
  the top-up was declined, and the banner says the organization is out of
  credit. The notice and any error sit outside the part of the page that
  refreshes on a credit change, so the refresh that follows the declined
  charge no longer erases them, as it did before. Observed on Kind (below).
- **Too many tries** (#4874, against card testing): an organization starts at
  most 10 card setups an hour, and a user at most 20 a day across all their
  organizations. One client address starts at most 60 an hour, across every
  account and organization on it (`card_setup_address`, #4901): enough for a
  class or an office on one network to each save a card, not enough for one
  machine with many accounts to test cards. Every save counts, accepted or
  not, and opening the form counts nothing. The next try is refused
  before Stripe is called, so nothing is saved or charged; the dashboard
  says there were too many tries and to try again later, and the form opens
  again once the hour (or the day) has passed. Billing counts the refusal in
  `codewire_rate_limit_refusals_total` and logs the organization and user.
  Not yet observed on Dev or Production.
- **A return link the page didn't start** (#4750): a bank's check that needs
  a full redirect returns to Billing with Stripe's SetupIntent in the
  address. What the card is for (top-up, credit) is what was chosen when it
  was saved, kept by billing, never read from the address; a SetupIntent
  finishes once, within an hour. So a crafted or replayed link buys nothing
  and changes no setting; the page says Codewire couldn't finish adding the
  card.
  Not yet observed on Kind, Dev or Production.
- **Gotchas:** the headless browser could not complete Stripe's declined-card
  flow (Stripe answered "Your internet connection is unstable"); walk the
  declined card in a real browser.
- **Observed:**
  - Dev, v0.4.14 candidate `b30889111`, 2026-11-11 (#3381): test card 4242
    added; balance €0 → €20.00 with one paid €20.00 invoice.
  - Dev, `e7f3c85c6`, 2026-11-11 (#3381): Stripe offers cards only, and a
    second add-card opens a fresh session.
  - Kind, the in-page card form (#4750), 2026-11-18. Dev was impractical:
    its agent identities sign in with API keys only, and a fresh browser
    identity needs a provisioning path agents don't use. The cluster ran
    #4874 and #4941 as merged (the card code differs from `c50de4a78` only
    in a doc comment), with Dev's Stripe test keys. Two fresh
    organizations at €0, each with test card 4242, in headless Chromium at
    1440:
    - Top-up switched off in the dialog: the button read **Save card**. The
      notice was "Visa •••• 4242 saved as your default card." Nothing was
      charged and the balance stayed €0.00. The Automatic top-up switch
      showed off beside "Charge Visa •••• 4242 when the balance reaches €0".
      The organization's `auto_top_up_enabled` was false, with no top-up or
      ledger row.
    - Top-up left on: the button read **Save card and pay €20**. The notice
      was "…saved as your default card. Automatic top-up added credit; the
      receipt is on its way." The balance went €0 → €20.00, the switch
      showed on, and there was one `billing_top_ups` row, 2,000 cents,
      `paid`, with a Stripe test-mode invoice, and one €20 `top_up` ledger
      entry.
    - Not observed on Kind: the invoice under **Invoices**, which billing
      lists only after Stripe's `invoice.paid` webhook. Kind receives no
      Stripe webhooks.
    - Recorded on #4750, comments 115389 and 115402.
  - Kind, a card saved whose charge declined (#6502), 2026-11-25, with Dev's
    Stripe test keys. The dashboard ran main `e9e43f9843` merged into
    #5688's user token branch, whose billing code is main's. At €0 with
    top-up on, test card 4000 0000 0000 0341, at 1280 and at 390:
    - the dialog stayed open with "Your card is saved, but its automatic
      top-up was declined, so no credit was added. Try another card.";
      Cancel went away and the button became **Done**;
    - Done went to Billing, whose notice read "Visa •••• 0341 saved as your
      default card. Its automatic top-up was declined, so no credit was
      added." and was still there 15 s later, after the live refresh; the
      banner said the organization is out of credit;
    - recorded on #6502, comment 144350.
  - Dev, `6435ddca96` (`codewire/deploy` `4ed8fe60`), 2026-12-06 (#6350):
    boxless Billing layout and **Add card** dialog open/cancel verified at
    `1440×900` and `390×844` as `e2e@codewire.sh` (`codewire-dev-e2e`) and
    `billing-rehearsal` (`codewire-dev-billing-rehearsal`); zero `.cw-card`
    boxes, zero horizontal overflow, zero console/API/CSP errors (read-only;
    no card saved).
  - Production: not yet observed.

## 2. `billing-auto-top-up`: automatic top-up

- **Entry points:** the Billing page, **Automatic top-up** (on at €20 by
  default; €5 to €1,000, or off).
- **States to exercise:** a balance that runs out with a working card; a
  card that declines; a balance still below zero after one top-up.
- **Driving it:** with a card on file and top-up on, let the balance reach
  zero (by use, or by an admin adjustment), then wait one minute for the
  settlement sweep.
- **Proof:** one top-up charge of whole €20 amounts takes the balance above
  zero; the out-of-credit mark clears and creates are allowed again.
- **Gotchas:** with top-up off, the same balance marks the organization out
  of credit instead; a walk of `billing-zero-refusal` must turn it off first.
- **Observed:**
  - Dev, accepted `91d8c52e2`, 2026-11-11 (#3381, #4167): an organization
    stuck at −€7.14 was charged one €20 top-up at 21:25:18Z and reached
    +€12.86, with creates allowed again.
  - Production: not yet observed.

## 3. `billing-add-credit`: add credit once

- **Entry points:** the Billing page, **Add credit**: €50, €100, €250, €500
  or **Other €** (€5 to €1,000) (#4288), and **Pay €N**.
- **States to exercise:** a saved card; a bank that asks to confirm a charge
  on a saved card, which goes on to Stripe's invoice page; no card yet,
  where **Pay** first opens Stripe's card field under Add credit, then saves
  the card and buys the credit with it, with no top-up on top (#4750). The
  purchase also sets off settlement, which finds it pending; only one of
  the two pays it, and the buyer sees it paid, never "could not be
  confirmed" (#5365).
- **Driving it:** choose an amount and **Pay**.
- **Proof:** the balance rises by exactly that amount, and one paid invoice
  for it appears under **Invoices**.
- **Observed:** not yet observed.

## 4. `billing-receipt`: the receipt email

- **Entry points:** the organization owner's inbox. On Dev and Production,
  Stripe sends the receipt, with the invoice and receipt PDFs, and billing
  sends none (`CODEWIRE_BILLING_RECEIPTS=stripe`, #4816). Billing keeps the
  Stripe customer's email on the organization's current owner before each
  purchase. With the setting unset, billing sends its own receipt on
  `invoice.paid`, with links to Stripe's invoice and PDF. Stripe sends no
  automatic receipt for a test-mode payment.
- **States to exercise:** a top-up receipt and an Add credit receipt; a send
  that fails, which makes billing fail the webhook so Stripe delivers it
  again.
- **Proof:** the email arrives once per invoice, and its amount and invoice
  number match **Invoices**. An automatic top-up's receipt says why the card
  was charged: "Compute credit, added by automatic top-up when the balance
  reached €0" (#4754), whether billing or Stripe sends it.
- **Gotchas:** on Dev, a test-mode payment gets no automatic receipt from
  Stripe, so a Dev walk proves billing's skip line, not the email.
- **Observed:**
  - Dev, 2026-11-18 (#4816): billing logged "Stripe sends this invoice's
    receipt; billing sends none" for a test-mode **Add credit** of €5, and
    sent no email.
  - Production, 2026-11-21 (#4816): Stripe's receipt for the owner's €5
    purchase arrived, later than expected. Billing logged the skip 0.4 s
    after the payment.

## 5. `billing-costs`: the Billing page shows costs in credits

- **Entry points:** the Billing page's **Current Month**, **Usage by
  Sandbox** and hourly chart; Account Home's hourly chart.
- **States to exercise:** a Sandbox while it runs and after it stops; a run
  shorter than a cent; Regular, Discounted and Unlimited.
- **Driving it:**
  1. `cw create --cloud --name usage-walk`, wait about five minutes, then
     `cw rm --yes usage-walk`.
  2. Two minutes after the stop, read the Billing page (or
     `GetBillingOverview` and `GetEnvironmentUsage`).
- **Proof:** after the stop, the Sandbox's cost under **Usage by Sandbox**
  and the hourly chart's total equal **Current Month**, the credit actually
  drawn, to within a few billionths of a euro of rounding; the balance fell
  by the same amount. While it runs, the per-Sandbox figure leads the draw
  by up to a minute. Unlimited shows time but no cost.
- **Observed:**
  - Dev, `e0841e760`, 2026-11-13 (#3954): `usage-3954` ran 366 s; drawn
    €0.063186774, per Sandbox and per hour €0.063186776; balance €20.00 →
    €19.936813226.
  - Production: not yet observed.

## 6. `billing-zero-refusal`: an empty balance refuses new work

- **Entry points:** `cw create --cloud`, `cw start` of a stopped cloud
  Sandbox, a snapshot capture (#4379), the dashboard's create and start.
- **States to exercise:** a never-funded organization; one that ran out
  (top-up off, or a card that declined); credit restored.
- **Driving it:** at a balance of zero or below:

  ```sh
  cw create --cloud
  cw create --cloud --output json
  ```

- **Proof:** `cw create --cloud` exits 1 with "… has no compute credit, so
  it can't run cloud sandboxes. Add a card or credit on its billing page:
  …/billing/ … Local sandboxes stay free: cw create --local". The JSON form
  carries `"code": "credit_exhausted"`. The Billing page says "This
  organization ran out of compute credit on …". After credit is restored,
  the same create succeeds.
- **Gotchas:** running Sandboxes are stopped 24 hours after credit runs out,
  not at once; their storage is kept.
- **Observed:**
  - Dev, v0.4.14 candidate `b30889111`, 2026-11-11 (#3381): €0 refused,
    then `cw create --cloud` succeeded in 2.1 s once funded.
  - Dev, `cw` at `5aee6e65c`, 2026-11-11 (#3381, #4096): the wording and
    JSON above.
  - Dev, 2026-11-13 (#3381, #4379): a capture refused at 12:56:11Z at
    −€0.06 and admitted at 13:07:21Z after credit was restored.
  - Production: not yet observed.

## 7. `billing-notice`: the low, out-of-credit and credit-stop emails

- **Entry points:** the organization owner's inbox (for low-credit and
  out-of-credit warnings); every enabled organization member's inbox, `cw ls`
  and the dashboard (for the 24-hour credit stop, #6108).
- **States to exercise:** running low with top-up off, and with top-up on
  and a card (#4754); running out; running Sandboxes stopped 24 hours after
  running out (including non-owner members and disabled members, #6108); a send
  the mail service rejects; an owner who owns a second organization (#5298).
- **Proof:** each notice is sent once per spell (once per running-out, once
  per running-low since credit last came in, and once per exhaustion spell
  when the 24-hour credit stop stops at least one Sandbox). A rejected send is
  retried after 1, 2, 4 … minutes, at most a day apart, and is logged once per
  attempt (#4087). Running low with top-up on says what top-up charges to
  the saved card at €0, and still offers Add credit. When the 24-hour credit
  stop runs, every enabled member of the organization receives the stop email
  (stating that running Sandboxes were stopped, storage is kept, and an owner
  can add credit on the Billing page), disabled members do not, and both
  `cw ls` and the dashboard show each credit-stopped Sandbox as
  `stopped (credit)` (#6108).
- **Which organization** (#5298, #6108): the low, out-of-credit, credit-stop
  and payment-failed emails name the organization in the subject, the heading
  and the first sentence, for example "Acme has run out of compute credit" or
  "Acme's Sandboxes were stopped (out of credit)". A member of two
  organizations can tell which one it is without opening the link. A name with
  a line break reads as one line; a name that can't be read keeps the general
  words ("Your compute credit has run out" / "Your organization's Sandboxes
  were stopped"), and the email is still sent.
- **Observed:**
  - Dev, `e0841e760`, 2026-11-13 (#4087): marked out of credit at
    12:56:10.556Z, one notice sent at 12:56:10.812Z, none again through
    13:04Z.
  - Dev, `45813a75ef` (`codewire/deploy` `11d3773357`, `services`
    `sha256:4ed725973883`, `dashboard` `sha256:4962fac5e8e8`), 2026-12-16
    (#6108, #8005): created a scratch charging (`regular`) organization with
    synthetic SES simulator accounts (1 enabled owner, 1 enabled non-owner
    member, 1 disabled member) and running cloud Sandbox `w6108-walk-202130`
    (`1d92e9ff-8b9b-41a9-bb4e-deb6f9758d1b`, `running` at `20:21:32Z`). After
    draining credit below zero with `credit_exhausted_at = NOW() - 25h`,
    orchestration stopped it to `state=stopped`, `stop_reason=credit` at
    `20:21:38Z`; billing delivered the credit-stop notice and recorded
    `billing_events` `credit_stopped_notice` at `20:21:44Z` with 0 send
    failures; `cw --cloud ls` showed `stopped (credit)`; and the live Dev
    dashboard rendered `stopped (credit)` across `/_fragments/sandbox-rail`,
    `/_fragments/sandboxes`, the Sandbox detail state pill, and
    `/_fragments/terminal-readiness?fields=workspace` (`notice.text`:
    `"Stopped just now because compute credit ran out · Files saved"`), while
    `?fields=lifecycle` kept legacy `"stopped"`. Cleaned up all scratch
    objects by exact name/ID (`orgs=0`, `users=0`, `envs=0`).
  - Dev, `688c23031d` (`codewire/deploy` `6ae67bac`, `services`
    `sha256:e07c7d677e10`), 2026-12-22 (#5298): created a synthetic SES
    simulator owner (`u_w5298_owner_20261222`) owning two `regular`-rate-card
    organizations (`org_w5298_alpha_20261222` "Walk 5298 Alpha" with `€2.00`
    credit and auto-top-up off; `org_w5298_beta_20261222` "Walk 5298 Beta"
    with `€10.00` credit). Billing delivered `credit_low_notice` for Alpha at
    `22:31:05Z` (`billing_events` id `1260`) with `0` send failures and `0`
    notices for Beta; after draining Alpha to `-€0.50` with
    `credit_exhausted_at` set, billing delivered `credit_exhausted_notice` for
    Alpha at `22:31:21Z` (`billing_events` id `1261`) with `0` send failures,
    `0` slug-lookup warnings in `codewire-billing` logs, and `0` notices for
    Beta. Cleaned up all scratch rows by exact ID (`orgs=0`, `users=0`,
    `members=0`, `events=0`, `balances=0`). Real-inbox inspection of the
    rendered subject, heading, and first sentence remains "Owner: email
    arrived" ([launch.md](launch.md)).
  - The failure backoff: not yet observed on any surface; no Dev address is
    rejected by its mail service.
  - Production: not yet observed.

## 8. `billing-stripe-delivery`: Stripe reaches billing

- **Entry points:** Stripe's webhook endpoint for the environment's
  `/api/webhooks/stripe`; billing's `/healthz/stripe-webhook-endpoint` and
  `/healthz/stripe-webhook-delivery` (the daily delivery check, `disabled`
  until a sentinel customer exists).
- **Proof:** the health check reports `ok` with the endpoint's ID, and a
  Stripe-sent event is accepted with its signature verified and recorded.
- **Gotchas:** billing signs nothing itself in this walk; an event billing
  signed with a known secret cannot catch a missing endpoint or a wrong
  secret (#3263).
- **Observed:**
  - Dev, 2026-10-24 (#3263): health `ok`; a Stripe-delivered `invoice.paid`
    accepted with no signature failure.
  - Production: endpoint created 2026-10-24 (#3263); a delivered event not
    yet observed.
  - Continuous proof on Dev and Production (#3263 items 3 and 4): Dev
    acceptance runs `scripts/runtime/dev/smoke-dev-billing-roundtrip.sh`
    after each promotion; billing's daily delivery check runs wherever a
    sentinel customer exists, which infra's
    `openbao-codewire-prod-stripe-delivery-sentinel apply` creates for
    Production. Not yet observed.

## 9. `billing-admin-adjust`: an adjustment that would leave a negative balance asks first

Issue: #4754.

- **Entry points:** the admin organization page, **Rate card and credit**,
  **Adjust credit**; `AdjustOrganizationCredit` on the admin API.
- **States to exercise:**
  - a grant, and a removal that leaves the balance at €0 or above: applied at
    once, as today;
  - a removal that would leave the balance below €0, with automatic top-up on
    and a card: nothing changes yet. The page asks, naming the result, the
    card and the charge: "This leaves the balance at -€1.14. Automatic
    top-up is on, so Visa •••• 4242 is charged €20.00 within seconds." The
    card is read from billing for platform administrators only (#5094);
  - the same with top-up off, or with no card: "This leaves the balance at
    -€1.14. New Sandboxes and starts are refused, and running Sandboxes
    stop after 24 hours; their storage is kept.";
  - billing can't say whether there is a card: the question names both
    outcomes, "…Automatic top-up is on at €20.00, so a saved card is charged
    within seconds; without one, new Sandboxes and starts are refused.";
  - on Unlimited, which is never charged or refused, the question names no
    charge and no refusal (#6503): "This leaves the balance at -€11.00. The
    organization is on Unlimited, so nothing is charged or refused."
    Observed on Kind;
  - confirming applies it, once; going back changes nothing;
  - the balance moving between the question and the answer: the answer
    confirms the result it was shown, and a different result asks again.
- **Driving it:** on Kind (`make kind-seed-login`), as a platform admin, open
  the e2e owner's organization page. Grant €5, then remove €6 with top-up on
  and with it off.
- **Proof:**
  - nothing is written until a negative result is confirmed: the credit
    entries table and the audit log gain one entry, with its reason, only
    after **Confirm**;
  - the API refuses an unconfirmed negative result
    (`FailedPrecondition`), so no client can skip the question;
  - after a confirmed negative result with top-up on, the card is charged
    within seconds (#4777), and the Billing page shows the charge.
- **Observed:** Kind, 2026-11-25, main `867dabfdba` with Dev's Stripe test
  keys (#4754 comment 143367):
  - a €5 grant applied at once with one ledger and one audit entry;
  - a removal past €0 with top-up on and no card asked, naming no charge,
    and Go back wrote nothing;
  - the API without a confirmed balance answered `FailedPrecondition`
    (`NEGATIVE_BALANCE_UNCONFIRMED`) and wrote nothing;
  - a grant that landed between the question and Confirm made Confirm ask
    again with the new result, and the second Confirm applied it once;
  - with card 4242 and top-up on, the question named "Visa •••• 4242 is
    charged €20.00 within seconds" (#5094), and Stripe test mode charged it
    about 5 s after Confirm.
  - Not seen on Kind: the charge under **Invoices**, which needs Stripe's
    webhooks.
  - On Unlimited, with Visa •••• 0341 saved and top-up on, 2026-11-25, on
    the same tree as the declined card under `billing-card`: "This leaves the balance at -€20.00. The
    organization is on Unlimited, so nothing is charged or refused." The
    same removal on Regular named "Visa •••• 0341 is charged €20.00 within
    seconds". Recorded on #6503, comment 144357.

## 10. `billing-banner`: every page says where credit stands

Issue: #4754. Design: private-docs `designs/billing-compute-credits.md`,
"What the console says about credit".

- **Entry points:** the banner across the top of every page of a metered
  organization, and Create Sandbox's drawer.
- **States to exercise:**
  - low with top-up off: under €5, and under 24 hours at current use;
  - low with top-up on and a card;
  - €0 or below while automatic top-up charges the card;
  - €0 or below with no card, top-up off, or a declined charge, with and
    without Sandboxes running;
  - back above €0, and Unlimited;
  - back above €0 and out of credit again within one billing tick (with a
    Sandbox running);
  - each as an owner and as a member.
- **Driving it:** with credit enforced, set the balance through the admin
  organization page's credit adjustment (`billing-admin-adjust`). Turn
  top-up on and off on the Billing page; Stripe's test card
  `4000 0000 0000 0341` saves and then declines its charges. Keep a
  Sandbox running for the "at current use" states.
- **Proof:**
  - each state's banner reads as the design says: its tone, its words, the
    charge and the card;
  - an owner or admin sees the card's brand and last four, and the action
    (Add credit, or Add a card) where one applies; a member reads "the saved
    card" and sees no action;
  - in both €0 states Create Sandbox's drawer says why instead of failing on
    submit, and while top-up charges it offers no Add credit;
  - each change shows within a few seconds without a reload
    (`codewire:live:credit`), and a balance back above €0 clears the banner
    and the refusal;
  - a balance that returns above €0 and runs out again within one billing
    tick resets the 24-hour Sandbox stop time to the second running-out
    rather than keeping the first (#6523; not yet observed).
- **Gotchas:** where credit isn't enforced (`CODEWIRE_CREDIT_ENFORCEMENT`
  unset), there is no banner at all: nothing would be refused or charged.
- **Observed:** Kind, 2026-11-25, main `867dabfdba`, as owner and member,
  credit enforced, Dev's Stripe test keys (#4754 comments 143367 and
  143585):
  - every state above reads as the design says, with the card for the owner
    and "the saved card" and no action for a member;
  - with a Sandbox running, the low states add "about 14 hours at current
    use", and out of credit names when running Sandboxes stop, in #6505's
    sentences;
  - the charging banner appeared 0.7 s after an admin's adjustment and
    cleared 5.6 s later when the charge settled, without a reload;
  - Create Sandbox's drawer, once settled, said why at €0 with top-up off,
    with the owner's and the member's own next step.
  - Dev and Production: not yet observed.

## 12. `billing-admin-prices`: an administrator sets the prices

Issue: #5782. The rule is [`docs/dev/BILLING.md`](../dev/BILLING.md),
"Prices".

- **Entry points:** the admin panel's Pricing page, the public pricing page,
  the Billing page and the Sandboxes menu's estimate.
- **States to exercise:**
  - a rate changed, its old and new value shown before it saves;
  - the suspended or hibernated storage rate at 0;
  - Unlimited, which can't be changed;
  - a non-administrator, who can't open the page or make the call;
  - billing down: the public pricing page keeps the last rates it read, or
    says "Prices can't be shown right now." if it has read none.
- **Driving it:** on Dev, as a platform administrator, raise Regular's vCPU
  price by a cent an hour. Keep a Sandbox of a metered test organization
  running across the change, then set the price back.
- **Proof:**
  - the page shows the old and new value before saving, and one audit
    entry records the administrator, the card, the rate and both values;
  - the public pricing page, the Billing page and the Sandboxes estimate
    show the new price without a release, the pricing page within a minute;
  - the first draw after the change uses the new price, and the draws
    before it keep their amounts in the ledger;
  - setting it back does the same in reverse.
- **Observed:**
  - Dev, 2026-12-07, Dev running source `ea9855ea7d` (`codewire/deploy`
    `a5a87821`, `dashboard` `sha256:00de0ada002e`, `services`
    `sha256:599047805aeb`, `cw v0.4.51`, #5782; owner approval on #3013):
    - Non-admin refusal verified as synthetic `personal-walk`:
      `GET /admin/pricing/` redirected `303` to `/dashboard/`, and
      `POST /codewire.admin.v1.BillingCatalogService/ListRateCards` returned
      HTTP `403` (`permission_denied`).
    - Signed in as dedicated synthetic Dev-only platform admin
      (`success+codewire-dev-admin-walk@simulator.amazonses.com`, demoted and
      disabled after the walk): `/admin/pricing/` (HTTP 200) showed Regular
      (`$0.05` vCPU, `$0.016` memory, `$0.0001` disk, `$0` suspended/hibernated
      storage), Discounted, and Unlimited fixed at `$0` with no edit form
      ("Unlimited is never charged.").
    - Started metered Sandbox `price-walk-5782`
      (`0687834e-d3b8-4292-9a28-84e2813eb91c`, 8 vCPU / 16 GiB RAM / 120 GiB
      disk) in `codewire-dev-billing-rehearsal` (Regular card). First metering
      draw before the change (`billing_credit_ledger` id `9268`, `18:08:55Z`,
      `42.188296 s`) drew `-7,828,272` nano-USD (`$0.668/h` at `$0.05` vCPU).
    - Raised Regular's vCPU rate from `$0.05` to `$0.06` (`50,000,000` →
      `60,000,000` nano-USD/h) via `/admin/pricing/` review-and-save: review
      screen displayed `vCPU, per hour | Now $0.05 | New $0.06` before saving;
      saving at `18:09:28Z` wrote audit entry
      `e348ab15-fde1-413e-8b4b-98f9504ca97e` (`admin.billing.rate_card_updated`,
      `rate_card: "regular"`, `previous_value: 50000000`, `value: 60000000`).
    - Immediately after save, `GetPublicRates` returned
      `cpuNanoEurPerVcpuHour: "60000000"`, `cw cost` reported
      `$0.06 per vCPU-hour`, the Billing page
      (`/codewire-dev-personal-walk/billing/`) displayed `$0.06`, and within
      32 s public `/pricing` refreshed to `data-rate-cpu="0.06"`.
    - Next metering draw while `price-walk-5782` stayed running
      (`billing_credit_ledger` id `9269`, `18:09:55Z`, `59.968267 s`) drew
      `-12,460,073` nano-USD (exact `$0.748/h` at `$0.06` vCPU), while prior
      ledger row `9268` stayed unchanged at `-7,828,272`.
    - Restored Regular's vCPU rate from `$0.06` back to `$0.05` via the same
      review-and-save flow (`Now $0.06 | New $0.05`) at `18:10:50Z` (raised
      window 82 s; audit entry `5ac206c3-78e7-403f-b8cc-1acf6d6832ec`,
      `previous_value: 60000000`, `value: 50000000`). `GetPublicRates` returned
      `50000000`, public `/pricing` returned to `data-rate-cpu="0.05"` within
      15 s, the post-restore draw (`billing_credit_ledger` id `9270`,
      `18:10:55Z`, `60.032935 s`) drew `-11,139,444` nano-USD (exact `$0.668/h`
      at `$0.05` vCPU) while rows `9268` and `9269` remained unchanged, and
      `price-walk-5782` was deleted cleanly (`state: destroyed`).
  - Billing-outage fallback ("Prices can't be shown right now."): covered by
    dashboard unit tests, not induced on live Dev.
  - Production: not yet observed.

## 11. `billing-operator-notice`: the operator is told when credit is bought

Issue: #5358 (owner, 2026-11-18: "I would like to get a duplicate receipt
myself if it's possible or at least a notice that somebody signed up.").
The rules are in `docs/CONFIGURATION.md`, "Operator notices".

- **Entry points:** **Add credit** on the Billing page (saved card, and no
  card yet), an automatic top-up, and the operator's inbox
  (`CODEWIRE_OPERATOR_EMAIL` on billing).
- **States to exercise:**
  - each of the three purchases, paid;
  - a declined charge, and one the bank holds for approval and the customer
    then pays on Stripe's page;
  - an organization name holding HTML, line breaks and lines that look like
    email headers;
  - more than 10 purchases in an hour;
  - the email provider failing, and `CODEWIRE_OPERATOR_EMAIL` unset.
- **Driving it:** on Dev, as in `billing-add-credit` and
  `billing-auto-top-up`, with `CODEWIRE_OPERATOR_EMAIL` set to an inbox the
  walker reads. The burst, the failing provider and the hostile names are
  for tests.
- **Proof:**
  - one "Codewire: credit bought, <amount>" email per paid purchase. It
    names the organization, the amount, Add credit or automatic top-up, and
    the time, and links to the organization's admin page. It holds no card,
    payment method, invoice number or link, Stripe ID or buyer;
  - a declined charge sends none, and a held one sends one when it is paid;
  - a second delivery of the same `invoice.paid` sends no second notice;
  - the 11th in an hour sends one "More credit purchases" email, and later
    ones none;
  - a failed send, or the address unset, changes nothing for the buyer: the
    purchase is credited, and Stripe isn't asked to redeliver.
- **Gotchas:** Stripe's receipt to the buyer (#4816) is separate: this
  notice goes only to the operator, and never to the buyer.
- **Observed:** not yet observed.

## 13. `billing-plan-subscribe`: subscribe to Pro, Max, Ultra or Pay as you go

Issue: #6659, #7412. The rule is [`docs/dev/BILLING.md`](../dev/BILLING.md),
"Plans and monthly allowances (#6659, #7412)".

- **Entry points:** Step 2 of onboarding (`/{slug}/onboarding/plan`), the
  Billing page (`/{slug}/billing/`), and the refusal link from `cw create
  --cloud` when an organization has no plan.
- **States to exercise:** subscribing to Pro ($40/mo, $100 compute) via Stripe
  Hosted Checkout; subscribing to Max ($100/mo, $250 compute) via Stripe Hosted
  Checkout; subscribing to Ultra ($500/mo, $1,250 compute, #7412) via Stripe
  Hosted Checkout; selecting Pay as you go ($0/mo, 10 sandboxes) through the
  in-page card setup modal; cancelling Checkout before completing; an
  `unlimited` organization bypassing plan selection.
- **Driving it:** on a fresh metered organization, select each plan in Stripe
  test mode and verify the return path (`/{slug}/onboarding/plan/return`).
- **Proof:** `GetBillingOverview` reports the active plan key (`pro`, `max`,
  `ultra`, or `payg`), renewal period end (for Pro/Max/Ultra), and included
  monthly allowance (`$100`, `$250`, or `$1,250`). The Billing page top card
  shows the plan name and `Active` badge on the same line as **Switch plan**
  and **Manage in Stripe**.
- **Gotchas:** local VMs (`cw create --local`) never require a plan.
- **Observed:**
  - Dev, 2026-12-08 (`c45393c1f1` / `77066b9dfb`, dashboard `sha256:d45bcf79fccd`
    / `sha256:6aefd4a9f604`, services `sha256:de24f52a8315` /
    `sha256:a017054e851e`, `cw v0.4.51`, headless Chromium `1440×900` &
    `390×844`, Stripe test card `4242 4242 4242 4242`, synthetic scratch
    organizations removed cleanly via `cw org delete` afterwards):
    - Stripe webhook coverage confirmed read-only on Dev (and Production)
      Prometheus: `codewire_billing_stripe_webhook_endpoint_healthy = 1` on
      both billing replicas (confirming all 8 `HANDLED_EVENT_TYPES`, including
      `customer.subscription.{created,updated,deleted}`), with live Dev
      deliveries recorded in `stripe_webhook_events` (`checkout.session.completed`
      ×3, `customer.subscription.created` ×4, `customer.subscription.updated`
      ×3, `customer.subscription.deleted` ×3, `invoice.{created,finalized,paid}`
      ×7–8).
    - **Cancel Checkout:** clicking **Choose Pro** on `cw-bp-pro-1208b`
      redirected to `checkout.stripe.com`; cancelling returned to
      `/cw-bp-pro-1208b/onboarding/plan?canceled=1` with `billing_plan=none`,
      `billing_status=none`.
    - **Pro via Stripe Hosted Checkout:** completing test Checkout activated
      `billing_plan=pro`, `billing_status=active`, subscription
      `sub_1UkMIeIezUhNxMWstRbLJmSM`, renewal `2027-01-08T11:11:10Z`, and
      `$100` monthly allowance (`100,000,000,000` nano-USD). On
      `/cw-bp-pro-1208b/billing/`, `.cw-plan-card` showed `Pro Plan` +
      `Active` on the same line as **Switch plan** and **Manage in Stripe ↗**,
      and satisfied `#6350` boxless layout (`cw-stat-grid--plain`, 0 `.cw-card`
      boxes, 0 overflow, 0 errors at `1440×900` and `390×844`).
    - **Max via Stripe Hosted Checkout:** completing test Checkout auto-created
      and cached Max's Stripe test price (`price_1UkMK4IezUhNxMWsMuFGRbF6`),
      activated `billing_plan=max`, `billing_status=active`, subscription
      `sub_1UkMKBIezUhNxMWsN7hBVOnN`, renewal `2027-01-08T11:12:45Z`, and
      `$250` monthly allowance (`250,000,000,000` nano-USD).
    - **Pay as you go via in-page card modal:** saving Visa 4242 in
      `#payg-card-dialog` on `cw-bp-payg2-1208b` activated `billing_plan=payg`,
      `billing_status=active`, `has_payment_method=true`, with the initial
      `$20` top-up (`20,000,000,000` nano-USD).
    - **`unlimited` bypass:** visiting `/cw-bp-unlim-1208b/onboarding/plan`
      redirected immediately to `/cw-bp-unlim-1208b/`.
  - Dev, 2026-12-09 (`7f56e5c277`, `promote-dev` `#103568`, `dashboard@sha256:2a4e4f03001d`, `services@sha256:279c69897ca9`, migration `0105` applied, headless Chromium at `1440×900` and `390×844`, #7412):
    - `billing_plan_definitions` verified live in Dev Postgres: `ultra` (`$500/mo`, `$1,250` included compute, unlimited concurrent sandboxes, 16 vCPU / 32 GiB / 200 GiB, unlimited teammates), `payg` (`max_concurrent_sandboxes=10`), and `pro` (`max_concurrent_sandboxes=50`).
    - `/pricing` bento page and Compare Plans table, `/{slug}/onboarding/plan` (including `/signup?plan=ultra` → `codewire_onboarding_plan=ultra` → `Selected` badge on **Ultra**), and `/{slug}/billing/` `#switch-plan-dialog` all rendered **Ultra · $500 / month** (`$1,250/mo compute`, unlimited sandboxes, `16 vCPU, 32 GB RAM`, unlimited teammates), **Pro · $40 / month** (`Up to 50 sandboxes`), and **Pay as you go · $0 / month** (`Up to 10 sandboxes`) with zero horizontal overflow (`1440/1440` and `390/390`), dialog fit (`dlgFits=true`), and zero console/page/HTTP errors.
  - Dev, 2026-12-12 (`732d48f0a1`, `codewire/deploy` `53e94225`, `dashboard@sha256:195fc8847689`, `services@sha256:3733eba81b95`, `cw v0.4.80`, headless Chromium at `1440×900` and `390×844`, Stripe test card `4242 4242 4242 4242`, synthetic scratch account `success+cw-ultrawalk-1212@simulator.amazonses.com` and Regular-rate-card scratch organization `cw-ultra-1212-tdpwx`, deleted cleanly afterwards with 0 leftovers, #7412):
    - **Ultra via Stripe Hosted Checkout:** clicking **Choose Ultra** on `/cw-ultra-1212-tdpwx/onboarding/plan?flow=org` auto-created and cached Ultra's recurring `$500/month` Stripe test price (`price_1UlwenIezUhNxMWsT6REeM3H`) and opened Stripe Hosted Checkout (`Subscribe to Codewire Ultra $500.00 per month`); completing Checkout returned synchronously to `/cw-ultra-1212-tdpwx/`, activated `billing_plan=ultra`, `billing_status=active`, subscription `sub_1UlwrJIezUhNxMWsZyWRCdoa`, invoice `in_1UlwrHIezUhNxMWs6myoDI9Y`, renewal `2027-01-12T20:25:31Z`, and `$1,250.00` monthly compute allowance (`1,250,000,000,000` nano-USD) with `0` `billing_top_ups` rows (`credit_exhausted_at=NULL`), alongside live `checkout.session.completed`, `customer.subscription.created`, and `invoice.{created,finalized,paid}` Stripe webhook deliveries (and `customer.subscription.deleted` upon `cw org delete` cleanup).
    - On `/cw-ultra-1212-tdpwx/billing/`, `.cw-plan-card` rendered `Ultra Plan` + `Active` on the same line as **Switch plan** and **Manage in Stripe ↗** at `1440×900` (`$500 / month · Renews Jan 12, 2027 on Visa •••• 4242`, `$0.00 / $1250.00 used`, `Allowance remaining $1250.00`, `Extra prepaid credit $20.00`, `Auto top-up On · $20`) with boxless `dl.cw-stat-grid.cw-stat-grid--plain` (`background: rgba(0, 0, 0, 0)`, `border: 0px`, `border-radius: 0px`), `0` `.cw-card` boxes, `0` horizontal overflow (`1440/1440` and `390/390`), and `0` console/page/HTTP errors.
  - Production: not yet observed.

## 14. `billing-plan-allowance-draw`: monthly allowance draws before prepaid credit

Issue: #6659, #7412.

- **Entry points:** running a cloud Sandbox on Pro, Max or Ultra, `cw cost`,
  and the Billing page's monthly compute allowance meter.
- **States to exercise:** usage within the monthly allowance (`$100` Pro /
  `$250` Max / `$1,250` Ultra); usage exhausting the monthly allowance and
  spilling seamlessly
  into prepaid credit; automatic `$20` top-up triggering once both buckets
  reach `$0` (never while `organizations.cloud_activated_at IS NULL`, never
  while `organizations.pending_plan` is set, and never when a plan subscription
  is incomplete/inactive or its initial cycle allowance has not been granted
  yet, #6983); renewal resetting the monthly allowance without rolling over
  unused allowance.
- **Driving it:** run a cloud Sandbox on a Pro organization, observe
  `billing_plan_allowances.drawn_nano_usd` increase while prepaid credit stays
  unchanged, then drain allowance to `$0` and observe prepaid credit draw next.
- **Proof:** metering draws `billing_plan_allowances` to `$0` before writing
  any debit against `billing_credit_balances`, `cw cost` reports both remaining
  allowance and prepaid credit, and waiting, pending-plan, or incomplete-plan
  organizations are never auto-topped-up, marked out of credit, or emailed
  low/out-of-credit notices.
- **Gotchas:** `invoice.paid` idempotency keys ensure a redelivered Stripe
  webhook never grants a second monthly allowance.
- **Observed:**
  - Dev, 2026-12-08 (`77066b9dfb`, `codewire/deploy` `f3c4dc80d9`, services
    `sha256:a017054e851e`, `cw v0.4.51`, synthetic scratch Pro organization
    `cw-bp-pro-1208b`, deleted cleanly afterwards):
    - Granted `$5.00` (`5,000,000,000` nano-USD) prepaid credit via temporary
      synthetic Dev-only admin (`/admin/organizations/{id}/`, ledger-backed),
      leaving `granted_nano_usd=100,000,000,000`, `drawn_nano_usd=0`, prepaid
      `balance_nano_eur=5,000,000,000`.
    - Started scratch cloud Sandbox `w6659-draw2` (`1 vCPU / 1 GiB / 20 GiB`);
      after one 60 s metering tick, `billing_plan_allowances.drawn_nano_usd`
      rose to `912,277` while prepaid credit remained untouched at
      `5,000,000,000`.
    - Advanced `drawn_nano_usd` on the scratch Pro organization to leave
      `$0.001` (`1,000,000` nano-USD) remaining; on the next 60 s metering
      tick, `billing_plan_allowances.drawn_nano_usd` hit exact
      `100,000,000,000` (`$0` remaining) and spilled the exact remainder
      (`133,540` nano-USD) into `billing_credit_balances` (`4,999,866,460`,
      `1` negative `billing_credit_ledger` debit row).
    - `cw cost` reported both monthly allowance and prepaid balance cleanly:
      `Plan: Max — Monthly allowance: $250.00 remaining of $250.00 / Balance
      $0.00` on `cw-bp-max-1208b`, and `Plan: Pro — Monthly allowance: $0.00
      remaining of $100.00 / Balance $4.999866 / This month $0.000133` on
      `cw-bp-pro-1208b`.
    - Waiting/pending-plan zero-top-up invariant (`#6983`) confirmed during
      `onboarding-plan` and `onboarding-waiting-and-activation` (`0`
      `billing_top_ups` rows, `credit_exhausted_at = NULL`). Renewal rollover
      reset not waited a full month live on Dev (covered by billing tests).
  - Dev, 2026-12-12 (`732d48f0a1`, `codewire/deploy` `53e94225`, `services@sha256:3733eba81b95`, `cw v0.4.80`, synthetic scratch Ultra organization `cw-ultra-1212-tdpwx`, deleted cleanly afterwards with 0 leftovers, #7412):
    - Starting with `$1,250.00` (`1,250,000,000,000` nano-USD) in `billing_plan_allowances` and `$20.00` (`20,000,000,000` nano-USD `signup_credit`) in `billing_credit_balances`, created scratch cloud Sandbox `ultra-draw-tdpwx` (`4806c1a2-b8ac-4a7d-b7cd-f4e293525bd6`, `2 vCPU / 8 GiB / 120 GiB`).
    - After one 60 s metering tick, `billing_plan_allowances.drawn_nano_usd` rose from `0` to `3,905,894` nano-USD while `billing_credit_balances.balance_nano_eur` remained untouched at exact `20,000,000,000` (`0` negative `billing_credit_ledger` rows, `0` `billing_top_ups` rows), and `cw cost` reported `Plan: Ultra — Monthly allowance: $1249.996094 remaining of $1250.00` alongside `Balance $20.00 / This month $0.00`.
  - Production: not yet observed.

## 15. `billing-plan-switch-and-cancel`: switch plans or cancel

Issue: #6659.

- **Entry points:** **Switch plan** and **Manage in Stripe** on the Billing
  page (`/{slug}/billing/`).
- **States to exercise:** upgrading PAYG → Pro or Pro → Max (immediate
  proration, quotas and allowance bump at once); downgrading Max → Pro
  (scheduled at period end; existing sandboxes/members stay intact while new
  creates/invites respect Pro limits once effective); cancelling at period end
  and keeping access through `current_period_end`; failed renewal marking
  `past_due` with a warning banner.
- **Driving it:** trigger each plan transition in Stripe test mode and verify
  the synced state after webhook delivery.
- **Proof:** `org_subscriptions` and the Billing page reflect the new plan,
  period end, and `cancel_at_period_end` state accurately.
- **Gotchas:** organization deletion cancels all non-terminal Stripe
  subscriptions before removing the organization.
- **Observed:**
  - Dev, 2026-12-08 (`77066b9dfb`, `codewire/deploy` `f3c4dc80d9`, dashboard
    `sha256:6aefd4a9f604`, services `sha256:a017054e851e`, Stripe test mode on
    synthetic scratch organization `cw-bp-payg2-1208b`, deleted cleanly via
    `cw org delete` afterwards):
    - **PAYG → Pro:** **Switch plan** → **Choose Pro** redirected through
      Stripe Hosted Checkout (`?message=plan-switched`), creating subscription
      `sub_1UkMW9IezUhNxMWscWl6bGOE`, activating `billing_plan=pro`, and
      granting `$100` (`100,000,000,000` nano-USD) monthly allowance.
    - **Pro → Max:** **Switch plan** → **Choose Max** upgraded in-place via
      Stripe (`?message=plan-switched`), immediately updating `billing_plan=max`
      and bumping the monthly allowance to `$250` (`250,000,000,000` nano-USD);
      Billing UI displayed `Max Plan · Active · $100 / month · Renews Jan 8,
      2027 on Visa •••• 4242 · Unlimited concurrent sandboxes (16 vCPU / 32 GB
      max)`.
    - **Max → Pro:** **Switch plan** → **Choose Pro** (`?message=plan-switched`)
      switched `org_subscriptions` and `organizations.billing_plan` to `pro`
      (note: applied immediately in `org_subscriptions` while keeping the
      current cycle's `$250` granted allowance rather than deferring the plan
      key until period end).
    - **Cancel at period end:** **Switch plan** → **Choose PAYG**
      (`?message=plan-cancel-scheduled`) set `cancel_at_period_end = true`
      while keeping `billing_plan=pro`, `billing_status=active` through
      `2027-01-08T11:25:07Z`; Billing UI displayed `Pro Plan · Cancels at
      period end · $40 / month · Ends Jan 8, 2027 on Visa •••• 4242`.
    - **Manage in Stripe ↗:** invoked `CreatePortalSession` (`code=ok`, HTTP
      `200`, trace `278541b52790bc2b628169536d9b5586`).
    - **Organization deletion cancels Stripe subscriptions:** `cw org delete
      --yes` on `cw-bp-pro-1208b`, `cw-bp-max-1208b`, and `cw-bp-payg2-1208b`
      completed cleanly and cancelled all 3 Stripe test subscriptions,
      confirmed by `3` `customer.subscription.deleted` webhook deliveries in
      `stripe_webhook_events`.
    - Failed renewal (`past_due` warning banner) was not induced live on Dev.
  - Production: not yet observed.

## 16. `billing-plan-quotas`: plan concurrency, VM size and member caps

Issue: #6659, #7412.

- **Entry points:** `cw create --cloud`, `cw start`, dashboard Create Sandbox
  and Resize, and organization member invitations.
- **States to exercise:**
  - no plan (`none`/`canceled`): `cw create --cloud` fails with `plan_required`
    and prints the plan URL while reminding that `cw create --local` is free;
  - Pay as you go: 11th concurrent cloud Sandbox refused (up to 10 allowed,
    #7412, not yet observed); VM above 8 vCPU / 16 GB RAM / 100 GB disk
    refused; inviting a 2nd member refused;
  - Pro: 51st concurrent cloud Sandbox refused (up to 50 allowed, #7412, not
    yet observed); VM above 8 vCPU / 16 GB RAM / 100 GB disk refused; inviting
    a 6th member refused;
  - Max: unlimited concurrent Sandboxes; up to 16 vCPU / 32 GB RAM / 200 GB
    disk allowed; unlimited teammates allowed;
  - Ultra (#7412, not yet observed): unlimited concurrent Sandboxes; up to
    16 vCPU / 32 GB RAM / 200 GB disk allowed; unlimited teammates allowed;
  - `unlimited` rate card or billing disabled: no plan cap enforced.
- **Driving it:** attempt creates, resizes, and member invitations at and above
  each plan boundary.
- **Proof:** orchestration refuses out-of-plan requests with explicit
  plan-limit errors and admits in-plan requests.
- **Gotchas:** existing running Sandboxes or members above a lower plan's cap
  after a downgrade are never forcibly deleted; only new creates/starts and
  invitations are gated.
- **Observed:**
  - Dev, 2026-12-08 (`77066b9dfb`, `cw v0.4.51`, synthetic scratch
    organizations deleted cleanly afterwards):
    - **No plan (`none`):** at `$0` balance `cw create --cloud` exited `1` with
      `"code": "credit_exhausted"` and `cw create --local` reminder; with `$5`
      prepaid credit granted on `cw-bp-none-1208b` (`billing_plan=none`),
      `cw create --cloud` was admitted (prepaid-credit grandfathered path;
      `plan_required` refusal did not trigger ahead of prepaid balance).
    - **Pay as you go (`cw-bp-payg2-1208b`):** `--cpu 12`, `--memory 24Gi`, and
      `--disk 150` each exited `1` with *"Pay as you go allows up to 8 vCPU,
      16 GB RAM, and 100 GB disk per sandbox; upgrade your plan on Billing for
      larger sizes"*; inviting a 2nd member was refused; `3/3` concurrent
      Sandboxes (`1 vCPU / 1 GiB / 20 GiB`) were admitted and the 4th exited
      `1` with *"Pay as you go allows up to 3 concurrent sandboxes; stop one or
      upgrade your plan on Billing"*.
    - **Pro (`cw-bp-pro-1208b`):** `--cpu 12` and default `120 GiB` disk each
      exited `1` with *"Pro allows up to 8 vCPU, 16 GB RAM, and 100 GB disk
      per sandbox; upgrade your plan on Billing for larger sizes"* (live UX
      finding: `cw create --cloud` defaults to `120 GiB` disk while PAYG/Pro
      cap disk at `100 GiB`); `4/4` member invitations (5 total) succeeded and
      the 6th was refused; `10/10` concurrent Sandboxes (`1 vCPU / 1 GiB /
      20 GiB`) were admitted and the 11th exited `1` with *"Pro allows up to 10
      concurrent sandboxes; stop one or upgrade your plan on Billing"*.
    - **Max (`cw-bp-max-1208b`):** `--cpu 16 --memory 32Gi --disk 200` was
      admitted (`rc=0`), and `6` additional teammates (`7` total members) were
      admitted without error.
    - **`unlimited` (`cw-bp-unlim-1208b`):** `--cpu 12 --disk 120` with no plan
      was admitted (`rc=0`).
  - Production: not yet observed.

## 17. `billing-create-rate-limits`: plan-based sandbox creation and start rate limits

Issues: #7338, #7536. The configuration and precedence rules are in
[`docs/CONFIGURATION.md`](../CONFIGURATION.md#sandbox-creation-limits).

- **Entry points:** `cw create --cloud`, `POST /organizations/{org_id}/environments`,
  `CreateEnvironment` on the Connect API, `cw start --cloud`,
  `POST /organizations/{org_id}/environments/{id}/start`, and `StartEnvironment`.
- **States to exercise:**
  - free organization with no saved card, no active paid plan, and no billing
    exemption: stays capped at 10 sandbox creates a minute (`sandbox_create`),
    60 an hour (`sandbox_create_hourly`), and 10 starts a minute (`sandbox_start`);
  - Pay as you go (`payg`) or an organization with a saved card on file
    (`organizations.has_payment_method = true`) and no active paid plan:
    reads the `payg` row from `billing_plan_definitions` (defaulting to 20
    creates a minute, 200 an hour, and 20 starts a minute);
  - Pro (`pro`), Max (`max`), and Ultra (`ultra`): read their configured caps
    from `billing_plan_definitions` (`pro` 120 / 1,200 / 120, admitting a
    100-way concurrent burst without manual `rate_limit_overrides` SQL; `max`
    360 / 4,500 / 360; `ultra` 720 / 15,000 / 720), honoring authoritative
    `org_subscriptions` over denormalized `organizations.billing_plan`;
  - `billing_exempt = true`: reads the `ultra` row from
    `billing_plan_definitions` (defaulting to 720 creates a minute, 15,000 an
    hour, and 720 starts a minute);
  - `unlimited` rate card (`organizations.rate_card = 'unlimited'`): never rate
    limited on `sandbox_create`, `sandbox_create_hourly`, or `sandbox_start`;
  - removing the last saved card from an organization with no active paid plan:
    refreshes `organizations.has_payment_method = false` so subsequent creates
    and starts return to the 10/min, 60/hr, and 10/min defaults;
  - per-user `rate_limit_overrides` and global `rate_limit_settings` rows:
    per-user overrides take highest precedence (both raising above the plan
    default and throttling a paid user below 10/min), followed by global
    `rate_limit_settings`, followed by the organization's plan/tier default.
- **Driving it:** on Dev, issue more than 10 sandbox creates in a minute against
  a free/no-card organization (expecting 429 `rate_limited` after 10), then
  exercise creates and starts above 10/min against `payg`/card-on-file (20/min),
  `pro` (120/min, including a 100-way concurrent burst), `max` (360/min), and
  `ultra`/exempt (720/min) organizations without any `rate_limit_overrides` row.
  Also inspect `/pricing` to confirm each plan card and the comparison table
  display the matching creation and start rate limits.
- **Proof:** the free organization refuses the 11th create with "at most 10
  sandbox creates a minute"; each paid plan, card-on-file (`payg`), and
  `billing_exempt` (`ultra`) tier admits up to its configured
  `billing_plan_definitions` create and start rates (honoring
  `org_subscriptions`) with zero Stripe API calls on the create/start path;
  organizations on `rate_card = 'unlimited'` are never rate limited on
  `sandbox_create`, `sandbox_create_hourly`, or `sandbox_start`; `/pricing`
  reads `max_creates_per_minute`, `max_creates_per_hour`, and
  `max_starts_per_minute` live through `GetPublicRates` (`PublicPlanDefinition`)
  so it matches `billing_plan_definitions`; and an explicit
  `rate_limit_overrides` row still overrides bounded organizations' effective
  caps.
- **Observed:**
  - Dev, 2026-12-07, Dev running source `2176b94711` (`codewire/deploy`
    `1e3e126c37`, `services` `sha256:acc5f6c8dae2`, migration `0103` applied,
    `cw v0.4.51`, #7338):
    - Verified `rate_limit_settings` was empty (0 rows) and neither walk user
      had any `sandbox_create` or `sandbox_create_hourly` row in
      `rate_limit_overrides`.
    - Free / no-card tier (`codewire-dev-personal-walk`,
      `ceaeefbb5a984ef52e41825cc5535207`, `billing_plan=none`,
      `billing_status=none`, `billing_exempt=false`,
      `has_payment_method=false`, `rate_card=regular`, via
      `scripts/runtime/dev/with-dev-personal-walk.sh` as
      `success+codewire-dev-personal-walk@simulator.amazonses.com`): 10 creates
      (`walk-7338-free-01`..`10`, each deleted immediately with
      `cw rm --cloud --yes`) admitted in 8 s; 11th create (`walk-7338-free-11`)
      refused at `t=+8s` with HTTP `429` (`resource_exhausted`,
      `create environment: at most 10 sandbox creates a minute; try again after 22:31:00 UTC`,
      trace `08f47e1896cecff3f3ec148ea2507ed8`, 5.5 ms). Postgres `rate_limit`
      recorded `env_create` count `11` while `env_create_hourly` incremented
      only for the 10 admitted creates.
    - Card-on-file tier (`codewire-dev-billing-rehearsal`,
      `ac24107c5c428018bafeec2228e1c9d9`, `billing_plan=none`,
      `billing_status=none`, `billing_exempt=false`,
      `has_payment_method=true`, `rate_card=regular`, via
      `scripts/runtime/dev/with-dev-smoke-auth.sh --openbao-path apps/codewire/dev/ci-billing-rehearsal`
      as `codewire-dev-billing-rehearsal@codewire-dev.sh`, zero
      `rate_limit_overrides` rows): 15 creates (`walk-7338-paid-01`..`15`, 3
      concurrent waves of 5, each wave deleted immediately) admitted in 4 s
      with 0 refusals, proving automatic elevation above 10/min without manual
      `rate_limit_overrides` SQL. Postgres `rate_limit` recorded
      `env_create = 15` and `env_create_hourly = 15`.
    - Cleanup verified: all 25 scratch sandboxes (`walk-7338-free-01`..`10` and
      `walk-7338-paid-01`..`15`) confirmed `state = destroyed` in Postgres and
      `cw ls --cloud` returned `[]` (0 active/non-destroyed sandboxes
      remaining) in both organizations.
    - Not yet observed live on Dev (#7536): per-plan create and start caps
      (`payg` 20/200/20, `pro` 120/1,200/120, `max` 360/4,500/360, `ultra` and
      exempt 720/15,000/720), `/pricing` displaying the creation and start rate
      rows, removing the last saved card to return to 10/60/10, hourly cap
      exhaustion, 100-way concurrent burst, and explicit `rate_limit_overrides`
      precedence.
  - Production: not yet observed.

## 18. `billing-signup-credit`: $20 free compute unlocked on first card addition (not bare signup)

- **Entry points:** creating a new organization during first-run onboarding
  (`/onboarding/workspace` → `/{slug}/onboarding/plan`), verifying `$0` before
  adding a card (including when skipping adding a card), and adding the first
  payment card either in Step 2 (**Choose PAYG** → **Save card & continue**) or
  on `/{slug}/billing/` (**Add card**; #7411).
- **States to exercise:**
  - default platform setting `signup_credit_cents = 2000` ($20): bare signup
    and organization creation without a card grant `$0` (`0` ledger rows,
    `users.signup_credit_granted_at IS NULL`);
  - onboarding Step 2 invites the user to add a card to unlock `$20` free
    compute credit (with `$0` charged today) and still allows skipping adding a
    card (**Skip for now — don’t add a card today** or **Skip adding a card**
    inside the PAYG card modal) to browse or use local VMs;
  - adding the organization's first payment card grants a single idempotent
    `grant` row of `20_000_000_000` nano-units (`idempotency_key =
    'signup_credit'`) in `billing_credit_ledger` and atomically claims
    `users.signup_credit_granted_at` before settlement so `$0` is charged
    immediately even when automatic top-up is enabled;
  - removing and re-adding a card, adding a second card, creating a second
    organization, or deleting and recreating an organization never grants a
    second credit;
  - with `signup_credit_cents = 0`, adding a card grants `$0` and leaves
    `users.signup_credit_granted_at` unclaimed.
- **Proof:** before adding a card, `billing_credit_ledger` has `0`
  `signup_credit` rows and `GetBillingOverview` reports `$0.00` with
  `has_payment_method = false`; after adding the first card,
  `billing_credit_ledger` holds exactly one `signup_credit` row
  (`amount_nano_eur = 20000000000`), `users.signup_credit_granted_at` is set,
  `GetBillingOverview` reports `$20.00` with `has_payment_method = true`, `$0`
  was charged by automatic top-up, and removing + re-adding a card keeps the
  ledger at one row.
- **Observed:**
  - Dev: not yet observed (card-gated behavior, #7411; prior bare-signup grant was observed 2026-12-09 on `7f56e5c277` before the 2026-12-17 owner decision moved the grant to first card addition).
  - Production: not yet observed (#7411).

## 19. `billing-create-sandbox-plan-gate`: Create Sandbox gated on an active plan (#7762)

- **Entry points:** every dashboard Create Sandbox entry point (`/{slug}/new/`,
  sidebar, Sandboxes header, empty-state `+ Create Sandbox`, Account Home
  checklist, and Snapshots), `/{slug}/billing/` (`No plan selected` → `Choose a
  plan`), and `cw create --cloud` / `cw start` / `cw resize` on an organization
  without an active plan.
- **States to exercise:**
  - metered, non-exempt, activated organization with `plan = 'none'` (both with
    `$20` credit and `$0` credit) or inactive/canceled plan: Cloud create,
    start, and resize return `PLAN_REQUIRED` (HTTP `402` `"plan_required"`)
    before `CREDIT_EXHAUSTED`;
  - owner/admin opening Create Sandbox sees the shared 4-card plan picker
    inline inside `#environment-create-card` (omitting onboarding's Skip
    buttons); completing PAYG (`#payg-card-dialog`, including 3DS) or Stripe
    Checkout returns to `return_to` and unlocks Create Sandbox in place with
    `?snapshot=` and authored `sessionStorage` draft fields preserved;
  - non-admin member sees a read-only `.cw-create-locked` notice with zero
    Stripe actions, and creates normally once an owner/admin activates a plan;
  - `cw create --cloud` formats `PLAN_REQUIRED` cleanly in terminal, piped,
    `NO_COLOR=1`, `TERM=dumb`, and `--output json` output while `cw create
    --local` and enrolled BYOM hosts (`RuntimeBackend::Host`) stay ungated;
  - `billing_exempt = true`, `rate_card = 'unlimited'`, billing-disabled
    deployments, and active (`payg`, `pro`, `max`, `ultra`, `past_due`)
    organizations open Create Sandbox with zero plan prompts.
- **Observed:**
  - Dev: not yet observed (#7762).
  - Production: not yet observed (#7762).

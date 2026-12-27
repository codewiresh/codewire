# The launch walk

The launch (#4370) is a closed beta with access review on, on 2026-11-26
(owner, 2026-11-14, #3013: "i am doing a launch as a closed beta with review
for now"). It is done when a newly approved account, with no help from us,
walks these steps on Production and every one is observed working. This file
is the index of that walk: the order, what the launch asks of each step,
where each step's commands and observations are kept, and where the whole
walk stands. The format is in [README.md](README.md).

The steps and their numbers are #4370's. A step whose feature has its own
journey file points there and repeats nothing from it. A step without one
keeps its detail here until that file exists. Step 7 is out of the launch
since 2026-11-13; its number stays so that the others keep theirs. Use one
sandbox for steps 2 to 10; the examples call it `launch-walk`.

## Who walks what

Sessions prove every UI and CLI state of the walk themselves: on Kind, with
the UI specs, and with their own walks on Dev. The owner is asked for four
things only. The first two are the owner's decision (owner, 2026-11-14,
#4370: "we aren't worried about emails. we are worried about the ui. i can
check emails myself."); the last two need a person, as a real inbox does:

- that an email arrived, because no session can read a real inbox: the
  verification and access-enabled emails (step 1), the invitation (step 5),
  the billing emails (step 6) and the password reset (step 8). Each is
  marked "Owner: email arrived" in its step;
- "land it" on a design preview;
- a purchase with a real card on Production (step 6), which is the walker's
  own card and the walker's own decision.
- a sign-in with a real GitHub and a real Google account (step 1, "Owner:
  provider sign-in"), because no session can sign in to one.

## Where the walk stands

Updated 2026-12-16. On Production, steps 3, 4 and 10, parts of step 9 and the
sending of step 5's invitation are observed, step 8 is reported working, and
nothing else is.

| Step | ID | Detail | Dev | Production |
| --- | --- | --- | --- | --- |
| 1 | `launch-signup` | below, and [signup-and-verification.md](signup-and-verification.md) | failure paths observed 2026-11-11 (#4062); a sign-up not yet observed | the owner's provider pass observed 2026-11-21 on v0.4.26, except the admin delete, which found #5767 |
| 2 | `launch-agent-push` | below | not yet observed; the fix (#4303) is released in `v0.4.17` | connecting GitHub reported working by the owner on 2026-11-15 and 2026-11-18 (#4899, #5303); agent push not yet observed |
| 3 | `launch-preview` | [previews-and-ports.md](previews-and-ports.md) | loopback & `0.0.0.0` creator previews, non-browser 401 and signed-out browser return observed 2026-12-16 on `c6fde215e8` (#4700) | a loopback server's preview observed 2026-11-25 on v0.4.32 (#4370); the signed-out `creator` state not yet observed |
| 4 | `launch-cp` | [cloud-sandbox.md](cloud-sandbox.md) | upload, resume and download observed 2026-11-13 with builds of the fixes (#4373, #4394), which are tagged `v0.4.18`; not yet observed with it | upload, resume and download observed 2026-11-25 on v0.4.32 (#4370) |
| 5 | `launch-invite` | [invitations.md](invitations.md) | invite, email, accept and remove observed 2026-11-13 (#3847, #3840) | the invitation and its email's send observed 2026-11-14 on `v0.4.18` (#3847); arrival, accept and remove not yet observed |
| 6 | `launch-buy-credit` | [billing-and-credits.md](billing-and-credits.md) | card, top-up, costs and refusal observed (#3381, #3954); Add credit and the receipt not yet observed | a first €5 purchase with a new card, and Stripe's receipt, observed 2026-11-21 (#4816); costs not yet observed |
| 7 | `launch-idle-wake` | out of the launch | out of the launch (owner, 2026-11-13) | out of the launch |
| 8 | `launch-password-reset` | [signup-and-verification.md](signup-and-verification.md) | not yet observed | reported working by the owner 2026-11-13 (#2053); no walk recorded |
| 9 | `launch-node-reboot` | [node-reboot.md](node-reboot.md), and below for the restart notice | restart notice observed 2026-11-13 after a Pod delete (#4376) | two worker drains observed 2026-11-13 (#3542); a reboot, STUN and the relay, Mesh and the restart notice not yet observed |
| 10 | `launch-snapshot-fork` | [snapshots-and-forks.md](snapshots-and-forks.md), and below | a snapshot and three forks observed 2026-11-13 with `v0.4.17` (#4370) | a snapshot and three forks observed 2026-11-13 on `v0.4.18` (#4370) |
| 11 | `launch-mac-local-vm` | [local-vm-mac.md](local-vm-mac.md) | runs on a Mac: observed 2026-11-13 on macOS 27 and 26 with a development build (#4478); the fix is tagged `v0.4.18`, not yet observed with it | does not apply |

The owner reported on 2026-11-13 that signing in with GitHub and with Google
works, and on 2026-11-14 that this was on Dev and on Production (#4062). The
record names no release and no state, so neither column of step 1 counts it
as an observation. The owner's report for step 8 names
Production and no release, so it is shown as a report, not as an observation.

## Before the walk

- The walker is a new account that has never used Codewire. The Production
  smoke identity (`scripts/runtime/prod/with-prod-smoke-auth.sh`) may only
  create, inspect and remove its own environments, so it can rehearse the
  sandbox steps but cannot stand in for sign-up, payment or email.
- Rehearse on Dev first. `scripts/runtime/dev/with-dev-smoke-auth.sh --
  COMMAND` runs one command as the synthetic Dev identity; `--openbao-path`
  selects another synthetic identity, such as the billing rehearsal one.
- Install the released `cw` the public docs point to, and record
  `cw version` with every observation.
- An observation on Dev says nothing about Production: the two differ in
  payment mode, in storage nodes and in how many Mesh and NATS servers run.
- Step 11 needs an Apple silicon Mac on the current macOS and one on the
  previous release.

## 1. `launch-signup`: request access, get approved, sign in and start at the sign-up credit

Issues: #4062 (sign in with GitHub or Google), #4481 (an email sign-up is
verified by the person who chose its password), #3297 (sign-up and creation
rate limits), #3381 (compute credit; the sign-up credit is #3989).

The launch asks for an access request with GitHub, with Google, or with an
email and password and a verified email; an admin approves it; then the
person signs in. Production and Dev stay in review mode (owner, 2026-11-14,
#3013: "Stay in review"; this replaces the 2026-11-13 plan to turn review
off at launch). The review steps for an email sign-up are
[signup-and-verification.md](signup-and-verification.md),
`signup-email-review`. The new organization is on the Regular rate card at `$0` until a payment card
is added, which unlocks whatever sign-up credit the platform is set to give. The email and password steps, from sign-up through verification, are
[signup-and-verification.md](signup-and-verification.md).

- **Entry points:** the sign-up and login pages in a browser; the browser
  page `cw login` opens.
- **States to exercise:**
  - a new GitHub identity, a new Google identity, and a new email and
    password ([signup-and-verification.md](signup-and-verification.md),
    `signup-email-invite`);
  - a second sign-in with the same identity reaches the same account;
  - cancelling at the provider returns to the login page with "Sign-in was
    cancelled. Choose how you'd like to sign in.";
  - an identity whose email matches an existing account links only after
    that account signs in, never by the email alone;
  - an email-and-password sign-up cannot sign in until its address is
    verified, and a sign-up at someone else's address is taken back by the
    address's owner with **Forgot password**
    ([signup-and-verification.md](signup-and-verification.md),
    `signup-unverified-stranger`, which only a person can walk);
  - every new identity, by provider or by password, cannot sign in until an
    admin approves it, and can once approved.
- **Driving it:**
  1. On the sign-up page choose **Continue with GitHub**, or **Continue with
     Google**, and finish at the provider; or sign up with an email and a
     password and follow the verification email. The account is usable
     only after review: until an admin approves it, sign-in answers "You're on
     the list." and gives no session.
  2. An admin approves the request on the admin accounts page. The person
     gets an email saying their access is enabled, and signing in now
     continues.
  3. Create an organization (**New Organization** in the organization
     switcher).
  4. From a terminal:

     ```sh
     cw login
     cw whoami
     cw cost
     ```

     `cw login` opens a page that offers the same two buttons. `cw whoami`
     names the account. `cw cost` prints the organization's `Balance`, and
     `cw cost --org not-mine` says `Organization "not-mine" not found` with
     `→ cw org list` and exits 1 (#4717; not yet observed).
- **Proof:** `cw whoami` names the same account after the second sign-in,
  `Balance` starts at `$0.00` before a card is added, and equals the platform's
  sign-up credit once the first payment card is added (not yet observed, #7411).
- **Owner: email arrived:** the verification email and the access-enabled
  email reach a real inbox. Every page and command of this step is a
  session's to prove.
- **Owner: provider sign-in** (#4062), about 8 minutes, one pass. Production's
  audit log already shows the email-match link for GitHub and for Google, the
  at-once Google link, and a Google sign-up through review (`signup-provider`,
  Observed). What is left needs a GitHub account new to this server, so the
  pass uses the GitHub account `codewire-e2e`, which the owner signs in to.
  Use a private window for (1) to (3), and your usual window for (4) and (5).
  After each step a session reads, read-only, what it wrote: the `accounts`
  row, the account's `audit_logs` rows and the `users` count.
  1. On `/signup` choose **Continue with GitHub** and sign in at GitHub as
     `codewire-e2e`. Codewire asks why you want access; send it, and it says
     "You're on the list". hello@codewire.sh now has one "Codewire: access
     request from …" email naming `codewire-e2e`'s address, "Signed up with"
     GitHub, and a link to Manage account access (the operator's notice,
     #5358). Approve the request in **Admin → Manage account access**; the
     access-enabled email arrives. If Codewire says instead that it emailed a
     link, `codewire-e2e`'s address already has an account; stop and tell the
     session.
  2. The session runs `cw login` in its own throwaway `HOME` and gives you the
     page it prints. Open it in the private window and choose **Continue with
     GitHub**. The session runs `cw whoami`, which names the account from (1),
     finds no new `users` row, then signs out.
  3. In the private window open Settings, **Sign-in methods**. GitHub is the
     only way in, so Disconnect is disabled: "Add a password or connect
     another provider first."
  4. In your own account's Settings, **Sign-in methods**: **Disconnect**
     Google, then **Connect** it again and finish at Google. Each change emails
     your address.
  5. In **Admin → Manage account access**, delete the `codewire-e2e` account
     (#4541's admin delete). Its GitHub identity goes with it, so the next
     walk can sign up with it again.
- **Gotchas:**
  - The sign-up credit is a platform setting, `signup_credit_cents`, that
    defaults to `2000` ($20; #7411). Each user account gets it once when an
    organization they created adds its first payment card while the setting is
    above `0` (recorded durably on `users.signup_credit_granted_at`), and sees
    it as the balance on its Billing page; bare signup without a card starts at
    `$0`. If an admin sets `signup_credit_cents` to `0`, a balance of 0 is the
    correct result and proves nothing about the grant.
  - Only a real GitHub or Google account proves the provider states.
- **Observed:**
  - Dev, 2026-11-11, at `91d8c52e2` (#4062): the login page showed both
    provider buttons, each one redirected to its provider, and a cancelled
    sign-in returned to the login page with the message above. No account
    was created.
  - A sign-up, a repeat sign-in, linking and `cw login` through a provider:
    not yet observed on a named surface. The owner's report of 2026-11-13
    is above.
  - The sign-up credit was 0 on Dev and on Production when read on
    2026-11-12, so no grant has been seen.
  - Production, 2026-11-21, on v0.4.26, the owner's provider pass (#5646),
    read back from the audit log, the rate-limit counters and the identity
    rows:
    1. 16:40:42Z, a GitHub sign-up as `codewire-e2e` through review
       (`user.signup.access_requested`, provider github), and the operator's
       notice counted at the same moment (#5358). The owner saw it in the
       operator inbox. The approval is `admin.account.enabled` at 16:41:59Z.
    2. 16:42:16Z, a second sign-in through GitHub (`user.signin`, method
       github). The account's CLI tokens were revoked by its deletion
       before they were read, so a completed `cw login` isn't shown.
    3. Disconnect disabled on the last sign-in method: reported by the
       owner. It writes nothing to read back.
    4. 16:50:30Z `user.oauth.unlinked` and 16:50:35Z `user.oauth.linked`
       (google, `confirmed_by: session`) on the owner's own account.
    5. Not observed. The test account was deleted from its own Settings
       (16:44:05Z), and no admin delete reached the IdP. That deletion
       stopped at its database phase because of #5767. The admin delete
       waits for the fix on Production.

## 2. `launch-agent-push`: a sandbox, an agent, and a Git push over 4 MiB

Issues: #4280 (the credential bridge buffers Git bodies; its fix is #4303),
#4427 (`cw run --no-tty` can return partial output), #4431 (a create whose
Pod breaks shows `creating` for a long time).

- **Entry points:** `cw create` and `cw run`; the dashboard's create page and
  browser terminal.
- **States to exercise:**
  - the agent clones, commits and pushes a branch;
  - a push whose pack is larger than 4 MiB;
  - an organization with no credit: `cw create` exits 1 and says the
    organization "has no compute credit, so it can't run cloud sandboxes."
- **Driving it:** connect GitHub to the account first, and use a repository
  the account can push to.

  ```sh
  cw create https://github.com/OWNER/REPO --name launch-walk
  cw run claude --in launch-walk
  ```

  Ask the agent to make a branch, commit a change and push it. Then push a
  pack that cannot fit in 4 MiB:

  ```sh
  cw exec --in launch-walk -w WORKDIR sh -c '
    git switch -c launch-walk-large &&
    head -c 6291456 /dev/urandom > large.bin &&
    git add large.bin &&
    git commit -m "launch walk: a 6 MiB file" &&
    git push -u origin launch-walk-large &&
    test "$(git rev-parse HEAD)" = \
      "$(git ls-remote origin refs/heads/launch-walk-large | cut -f1)"'
  ```

  `WORKDIR` is the repository's directory in the sandbox; `cw info
  launch-walk` prints it as `Working dir`. `cw exec` exits with the
  command's status, so 0 means the push arrived.
- **Proof:** the remote branch's commit equals the local `HEAD`, for the
  agent's branch and for the large one.
- **Gotchas:**
  - The remote must be HTTPS through the managed GitHub connection. An SSH
    remote with the user's own key never passes the 4 MiB limit and proves
    nothing here.
  - Random data is used because it does not compress; a large text file can
    pack to under 4 MiB.
  - No token or credential helper is needed: the sandbox's Git
    configuration sends `github.com` through the managed connection.
  - Delete both branches afterwards.
- **Observed:**
  - Dev: not yet observed.
  - Production: the owner reported connecting GitHub working on 2026-11-15 and
    2026-11-18 (#4899, #5303). Agent clone, commit and the >4 MiB push are not
    yet observed on Production.
  - The failure before the fix is known from tests, not from a run: the
    bridge limited a request body to 4 MiB and its unit tests asserted the
    413 for a larger one (#4280).
  - Kind, 2026-11-12, the fix's branch at `337fc1054` (#4303, merged since
    and released in `v0.4.17`), stock `git` against a synthetic GitHub
    fixture: a 264 MiB clone and a 20,978,383-byte push both succeeded.
    That is not a real GitHub repository and not a hosted cluster.

## 3. `launch-preview`: a preview of a dev server, including one on localhost

Issue: #4357 (a cloud preview of a server bound to loopback).

The commands, the proof and the observations are
`preview-cloud-loopback` in [previews-and-ports.md](previews-and-ports.md).
The launch walks it on Production in the `launch-walk` sandbox, with the dev
server the agent started in step 2 where the project has one. `cw ports` on
a local VM (`ports-local-publish` in the same file) is not part of this
step.

The launch adds one state to that journey: a signed-out browser that opens a
`creator` preview is asked to sign in and is then returned to the page.

- **Observed:**
  - Production, 2026-11-25, v0.4.32, as the Production smoke identity
    (#4370 comment 142767): `python3 -m http.server 8000 --bind 127.0.0.1`
    in a detached session; `cw ports --publish 8000 --access public` gave a
    preview URL whose first fetch returned the page with HTTP 200, and after
    `--unpublish` the same URL answered 404.
  - Dev, 2026-12-16, Dev source `c6fde215e8`, `cw` v0.4.80, as `personal-walk`
    (#4700; details in `preview-cloud-loopback` in
    [previews-and-ports.md](previews-and-ports.md)): both `127.0.0.1:3000` and
    `0.0.0.0:3001` `creator` previews served HTTP 200; a non-browser `curl -i`
    answered HTTP 401 with `WWW-Authenticate: Bearer realm="Codewire preview"`
    and the sign-in guidance body; and a signed-out headless Chromium
    redirected to "Sign in to view preview" and returned to the loopback
    preview (HTTP 200) after signing in as the creator. The Ports dialog is
    covered on Kind by `apps/dashboard/e2e/ssr-dashboard.preview-ports.ssr.ts`.

## 4. `launch-cp`: copy a file over 4 MiB in and out, and resume an upload

Issues: #3968 (`cw cp` sent a whole file as one message; its fix is #4393),
#4373 (a cloud upload over about 100 MB; its fix, uploads in resumable
parts, is #4416), #4394 (cloud downloads were slow), #4426 (a release
rollout cuts a copy in flight).

The commands, the proof and the observations are in
[cloud-sandbox.md](cloud-sandbox.md): `sandbox-cp-upload`,
`sandbox-cp-resume` and `sandbox-cp-download`. The launch walks all three on
Production in the `launch-walk` sandbox: a file over 4 MiB in and out with
equal checksums, and a 1 GiB upload that is interrupted and resumed by
running the same command again.

- **Gotchas:** resumable uploads (#4416) are tagged `v0.4.18`. `v0.4.17`
  and older refuse a cloud upload over about 100 MB, so this step needs a
  `cw` and a server of `v0.4.18` or later.
- **Observed:**
  - Dev: all three are observed with builds of the fixes, on 2026-11-12 and
    2026-11-13. The evidence is in the file above.
  - Production, 2026-11-25, v0.4.32, as the Production smoke identity
    (#4370 comment 142767): an 8 MiB file up in 2.0 s and down in 4.5 s
    with equal SHA-256; a 1 GiB upload cut at 8 s left no file, and the
    same command again printed "Resuming the upload at 49283072 of
    1073741824 bytes" and finished in 3 min 27 s with an equal SHA-256.

## 5. `launch-invite`: invite a teammate, who accepts and can be removed

Issues: #3840 (accept an invitation and remove a member from `cw`), #3847
(the invitation email), #4457 (limits on invitations).

The commands, the proof and the observations are in
[invitations.md](invitations.md). The launch walks four of its
sub-features on Production, in this order: `invite-send`, `invite-email`,
`invite-accept` and `invite-remove`. The email has to arrive in the
teammate's own mailbox; handing the link over by hand skips half the step.

- **Owner: email arrived:** the invitation email reaches a real inbox.
  Sending, accepting and removing are a session's to prove.
- **Observed:**
  - Dev, 2026-11-13, Dev at `6c3651dcf` and `cw` built from `27707e6c2`
    (#3847): `cw org invite` created an invitation and reported the email
    sent; a second invitation to the same address and one to an existing
    member were each refused; an invitation to a mailbox the owner reads
    arrived.
  - Dev, 2026-11-13, `cw` built from `main`, a synthetic invitee that
    signs in with a password (#3840): the invitee listed the invitation
    with `cw org invitations` and accepted with `cw org accept`, the
    inviter's `cw org members` listed it, and after `cw org member rm` it
    was gone from that list and from the invitee's `cw org list`.
  - The `cw` commands for accepting, listing and removing (#4453) are
    tagged `v0.4.18`.
  - Production, 2026-11-14, on `v0.4.18` (#3847): as the Production smoke
    identity, `cw org invite` created an invitation and the mail provider
    accepted its email. Arrival in a real inbox, accepting and removing:
    not yet observed.

## 6. `launch-buy-credit`: buy credit, get a receipt, see correct costs

Issues: #3381 (compute credit on Production), #3954 (the Billing page shows
costs in credits), #3263 (Stripe to billing, proven continuously), #2053
(mail delivery on Production).

The commands, the proof and the observations are in
[billing-and-credits.md](billing-and-credits.md). The launch walks, on
Production: `billing-card`; then `billing-auto-top-up` or
`billing-add-credit`; `billing-receipt`; and `billing-costs`.
`billing-zero-refusal` is what step 2's organization with no credit meets.

- **Owner: email arrived:** the receipt, and the low-credit and
  out-of-credit emails, reach a real inbox. The Billing page and the `cw`
  commands are a session's to prove.
- **Gotchas:**
  - On Production this step spends real money. It is the walker's own card
    and the walker's own decision.
  - Dev's payment provider is in test mode. A Dev walk proves the flow,
    not a real payment.
- **Observed:**
  - Dev: the card, the automatic top-up, costs in credits and the refusal
    at an empty balance are observed. **Add credit** and the receipt email
    are not. The dates and evidence are in the file above.
  - Production, 2026-11-21 (#4816): the owner's first purchase, €5 with a
    card added at the same time. Card setup finished at 16:47:55Z, and
    billing handled `invoice.paid` 0.4 s later, logging that Stripe sends
    the receipt. Stripe's receipt reached the owner, later than expected.
    The delay is Stripe's or the mail path's; nothing of ours waits after
    the payment. Costs in credits aren't observed on Production yet.

## 7. `launch-idle-wake`: out of the launch

The owner moved idle stop out of the launch on 2026-11-13: "Idle stop is
something that we can add later. It doesn't need to gate us for the launch."
(#3384, recorded on #3013). The step keeps its number so the others don't
move. Its design is on #3384, and its walk gets a journey of its own when
#3384 is built.

## 8. `launch-password-reset`: a reset email arrives and works

Issues: #2053 (mail delivery on Production), #4481 (what a reset ends).

The commands, the proof and the observations are `account-password-reset`
in [signup-and-verification.md](signup-and-verification.md). The launch
walks it on Production with a password account: the email has to arrive in a
mailbox outside Codewire's own domain, the old password is refused and the
new one signs in.

- **Owner: email arrived:** the reset email reaches a real inbox. The reset
  pages, the refused old password and the new sign-in are a session's to
  prove.
- **Observed:**
  - Production: the owner reported on 2026-11-13 that the reset email
    arrived and the reset worked (#2053). The report names no release, and
    the other states of the journey were not part of it, so the walk is
    still to be recorded.
  - Dev: not yet observed.
  - The page flow is covered on Kind by
    `apps/dashboard/e2e/ssr-dashboard.auth.ssr.ts`, which binds a synthetic
    reset token and so proves nothing about mail.

## 9. `launch-node-reboot`: a node reboots and the user is told why

Issues: #3542 (Mesh and NATS survive a node reboot), #4461 (STUN and the
peer relay run on one node), #3772 (show why a sandbox restarted).

This step has two halves.

**Production keeps serving.** The commands, the proof and the observations
are in [node-reboot.md](node-reboot.md): `reboot-nats`,
`reboot-coordinator`, `reboot-sessions`, `reboot-spread`,
`reboot-stun-relay` and `reboot-mesh`. On 2026-11-13 two Production workers
were drained and the first three were observed through both drains; a
reboot, STUN and the relay, and Mesh are not yet observed, and the spread
check failed and was put right by hand.

**The sandbox on that node says why it restarted.** This is
`reboot-restart-notice` in [node-reboot.md](node-reboot.md). On Dev, on
2026-11-13, a deleted Pod stood in for the node: `cw info --output json`
reported `sandbox_replacing`, then `sandbox_restarted` with its reason. The
printed `Notice:` lines, the dashboard (#3772) and Production are not yet
observed.

## 10. `launch-snapshot-fork`: take a snapshot and create a fork from it

Issue: #4370 (hosted snapshots on Production; forks landed in #3754).

- **Entry points:** `cw snapshot create` and `cw create --snapshot`, each
  with `--cloud`.
- **States to exercise:**
  - a snapshot of a running sandbox is refused: it must be stopped;
  - one fork, and several with `--count`;
  - a fork while the snapshot's node is unavailable (#4371);
  - a snapshot at zero credit is refused (#4379).
- **Driving it:**

  ```sh
  cw exec --in launch-walk sh -c 'date > /workspace/snapshot-marker'
  cw --cloud stop launch-walk
  cw --cloud snapshot create launch-walk --name launch-walk-snap
  cw --cloud create --snapshot launch-walk-snap --name launch-walk-fork
  cw exec --in launch-walk-fork cat /workspace/snapshot-marker
  ```

  `snapshot create` prints "Created snapshot launch-walk-snap." With #4387
  it adds that the snapshot is kept on the storage node that holds the
  sandbox's disk and is not backed up.
- **Proof:** the fork's marker file has the same content as the source's,
  and `cw ls` lists the fork as its own sandbox.
- **Gotchas:**
  - Limits accepted for launch (#4370, 2026-11-12): a snapshot stays on one
    storage node and is not backed up, so it is lost with that node; an
    organization can hold 32.
  - Snapshot storage billing (2026-12-27): stored ready snapshots are billed
    at $0.08/GiB-month on the Regular rate card with the first 10 GiB/month
    free per organization (not yet observed on Dev).
  - A fork starts on the snapshot's node. While that node is unavailable, a
    fork waits (#4371).
  - Codewire's delivered sign-ins are cleared from a snapshot. Anything
    else on the disk, such as a `.env` file, is kept.
- **Observed:**
  - Dev, 2026-11-12, `cw` built from #4387's branch: `cw --cloud snapshot
    create` printed both lines above.
  - Dev, 2026-11-13 (#4379): a capture was refused at an empty balance and
    admitted once credit was restored.
  - Dev, 2026-11-13, `cw` built from `v0.4.17`, as the Dev smoke identity
    (#4370, "Step 10: the Production capture-and-fork walk, rehearsed on
    Dev"): `cw --cloud snapshot create` on a stopped sandbox printed both
    lines above in 18 s; `cw --cloud create --snapshot` with `--count 3`
    created three forks in 29 s, each running on the snapshot's node with
    the marker file intact. Everything was removed afterwards.
  - Production, 2026-11-12, storage only (#4370): a volume snapshot was
    taken and restored, including when the scheduler first chose another
    node. That is a prerequisite, not this step.
  - Production, 2026-11-13, on `v0.4.18` with `cw` built from `v0.4.18`,
    as the Production smoke identity (#4370, "Step 10: a snapshot of a
    sandbox on Production, forked three times"): `cw --cloud snapshot
    create` on a stopped sandbox printed both lines above in 20 s and the
    snapshot read `ready`; `cw --cloud create --snapshot` with `--count 3`
    created three forks in 44 s, each running with the source's files.
    Everything was removed afterwards. A new account has not walked it.

## 11. `launch-mac-local-vm`: a local VM on a Mac

Issues: #4478 (local VMs did not start on macOS 27; its fix is #4491),
#2880 (local VM and Mac release qualification).

The owner added this step on 2026-11-13: "100 % local VMs on the Mac have to
work" (#4478, recorded on #3013). It runs on the walker's own Mac, not on
Production. The commands, the proof and the observations are
`mac-vm-lifecycle` in [local-vm-mac.md](local-vm-mac.md). The launch asks
for it on the current macOS and on the previous one: install `cw`, create a
local VM, open a shell in it, run a command, stop it and start it again.

- **Observed:**
  - macOS 27 and macOS 26, 2026-11-13: the walk is observed with a
    development build of the fix, set up from a local runtime directory
    in place of the install steps. `v0.4.16` failed on macOS 27.
  - The fix (#4491) is tagged `v0.4.18`. The walk with it, install steps
    included: not yet observed.

## Beside the walk

#4370 also requires that the public source names no cluster or private host
and cites no document that exists only in private files (#1383, #2996).
That is checked in the source, not walked.

`cw feedback` (#4061) is a launch item beside the walk: it is how a beta user
reaches us. Its commands, proof and observations are in
[feedback.md](feedback.md). Nothing in it is observed on Production yet:
the owner checks feedback on Production in person, and no walk sends any
there (owner, 2026-11-14, #4061).

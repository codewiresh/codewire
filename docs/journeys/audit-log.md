# Sandbox audit log

A hosted Sandbox's audit log (#6189): what happened to it and through it,
who did it, and who may read it. `SPEC.md` "Sandbox audit log" defines it;
the hosted refusal log (#6144) is its `refused` kind. `cw audit`'s output
shape is in [`docs/design/previews/cw-audit.txt`](../design/previews/cw-audit.txt).
The format is in [README.md](README.md).

## Where it stands

Partly observed on Dev (`d7c330824f`, 2026-11-29, re-walking `8c68d9ecd4`):
lifecycle, policy, refused, and tailnet-routed `access` (`cw exec`, `cw run`,
`cw shell`) events, `cw audit` / `cw --cloud audit` / `cw audit --cloud`
(text, `--kind`, `--output json`, deleted-Sandbox ID lookup), `cw --local
audit` / `cw audit --local` local-VM refusal, `cw --cloud policy log`,
`cw --cloud info` (`Refused:` line), and the dashboard `/audit/` route's
unauthenticated redirect passed. Remaining gaps on Dev:
`codewire-credential-service` does not yet have credential-audit reporting
configured; authenticated dashboard UI, live SSE, and multi-role access
(M/D/O/X) were not exercised in this walk.

| ID | Dev | Production |
| --- | --- | --- |
| `audit-log` | partly observed (`d7c330824f`, 2026-11-29) | not yet observed |

## `audit-log`: a Sandbox's members see what happened to it

- **Entry points:** `cw audit ENV`, with `--kind`, `--since`, `--until`,
  `--limit`, `--cursor` and `--output json`; the Sandbox's Audit log page
  in the dashboard; the API read behind both; `cw --cloud policy log ENV`
  and the `Refused:` line of `cw info ENV`, which read its `refused`
  events.
- **States to exercise:**
  - each kind: `access`, `lifecycle`, `policy`, `refused` and
    `credentials`;
  - a refusal repeated many times, and one the next revision allows;
  - a name that fails the host check;
  - an admin opening a member's Sandbox, read by that member, by another
    admin and by an owner;
  - a member of another organization, and a request from inside the
    Sandbox;
  - nothing in the last 7 days, and a filter that matches nothing;
  - the Sandbox deleted, then read by an owner and by its member;
  - a local VM, and a platform without the read.
- **Driving it:** no command yet (#6189). On Dev, with hosted egress on and
  `cw-egress` running, so that `hosted-enforcement` in
  [network-and-egress.md](network-and-egress.md) reads `ENFORCED` for a new
  Sandbox, and the policy store switched on. Use `cw` built from the source
  under test.

  Preconditions:
  - three walk accounts in one organization: M, a member; D, an admin; and
    O, an owner; and X, a member of another organization;
  - a scratch `HOME` for each account, so no step uses a maintainer's own
    sign-in or keyring;
  - a cloud credential profile of M's, `walk-audit`, holding M's GitHub
    connection to a test account ([credentials.md](credentials.md) makes
    one).

  As M, make the Sandbox and its policy, open a terminal, change the
  policy, get refusals, attach and use a credential, then stop and start:

  ```sh
  cw --cloud policy create walk-audit --allow docs.rs:443
  cw --cloud policy allow walk-audit github.com:443
  cw --cloud create --name walk-audit
  cw audit walk-audit --kind refused
  cw shell walk-audit
  cw update walk-audit --policy walk-audit
  cw exec --in walk-audit -- sh -c 'for i in 1 2 3 4 5; do curl -sS -m 5 https://crates.io/ ; done ; true'
  cw exec --in walk-audit -- sh -c 'timeout 10 nslookup example.com 8.8.8.8 ; true'
  cw --cloud policy allow walk-audit crates.io:443
  cw exec --in walk-audit -- sh -c 'curl -sS -m 5 https://crates.io/ ; curl -sS -m 5 https://pypi.org/ ; true'
  cw update walk-audit --profile walk-audit
  cw exec --in walk-audit -- git ls-remote https://github.com/codewiresh/codewire HEAD
  cw stop walk-audit
  cw start walk-audit
  cw audit walk-audit
  cw audit walk-audit --kind refused
  cw audit walk-audit --output json
  cw --cloud policy log walk-audit
  cw --cloud policy log walk-audit --output json
  cw info walk-audit
  ```

  Type `exit` in the shell after a minute. Then:

  1. As D, the admin: `cw shell walk-audit`, then `exit`.
  2. As M, D and O in turn: `cw audit walk-audit --kind access`.
  3. As M, open the Sandbox's Audit log page in the dashboard. With it
     open, run the `pypi.org` request again from another terminal. Choose
     each kind chip, the "Last hour" range, and "Show older events".
  4. As X: `cw audit walk-audit`.
  5. Inside the Sandbox: `cw exec --in walk-audit -- cw audit walk-audit`.
  6. On a local VM of M's, `walk-log`: `cw audit walk-log`.
  7. Note the Sandbox's ID from `cw info walk-audit --output json`.
     Remove it with `cw --cloud rm walk-audit --yes`. As O, run `cw audit`
     with that ID; as M, the same.
  8. Remove the policy and the profile by exact name:
     `cw --cloud policy delete walk-audit`, and the profile as
     [credentials.md](credentials.md) says.
- **Proof:**
  - right after the create, `cw audit walk-audit --kind refused` reads `No
    refused events for walk-audit in the last 7 days.` with `→ cw audit
    walk-audit`, exit 0;
  - `cw audit walk-audit` lists, newest first, by when each began:
    `Created by M`; `Terminal opened by M from IP`, with its open and close
    times; one `Exec by M from IP` line for the hour, counting the
    sessions; `Policy changed from hosted-default to walk-audit by M`; one
    `Refused crates.io:443 (tcp)` line with a count of at least 5 and its
    first and last time, reading `Allowed since rev 3`; `walk-audit edited
    by M: rev 2 → rev 3 · allows crates.io:443`; `Enforcing walk-audit rev
    3 · by the platform`; `Refused pypi.org:443 (tcp)` under rev 3;
    `Refused 8.8.8.8:53 (udp) · UDP not carried`; the credential attached;
    `GitHub used for github.com` with a count for the hour; `Stopped by M`
    and `Started by M`;
  - the IP in each access line is the public address of the machine that
    ran the command, never an address inside Codewire;
  - the last line is `→ cw --cloud policy allow walk-audit pypi.org:443`,
    and no line offers a step for crates.io;
  - `--kind refused` shows only refused lines and the same `→` step;
  - JSON holds `environment`, `policy` (walk-audit, revision 3), `events`
    and `next_cursor`, and nothing else on stdout. Each event has `id`,
    `kind`, `action`, `time`, `last`, `count` and `actor`, and the fields
    of its kind. The crates.io event has `allowed_since_revision` 3. No
    value holds a command line, a path, a header, a body or a credential;
  - `cw --cloud policy log walk-audit` prints the table `cw --local policy
    log` prints, with one row each for crates.io (rev 2, count at least 5),
    pypi.org (rev 3) and 8.8.8.8 (udp), the last line `Showing the last 7
    days.` and the same `→` step as `cw audit`. Its JSON holds only
    `refusals` and `dropped`, each row with a local row's fields. `cw info
    walk-audit` has a `Refused:` line counting the same requests in the last
    7 days and naming `cw --cloud policy log walk-audit`;
  - D's terminal line reads `Terminal opened by D (admin) from IP`, the
    same for M, D and O, IP included;
  - the page lists the same events in the same words. The new `pypi.org`
    refusal appears without a reload. The chips and range filter it.
    "Show older events" adds nothing, since the Sandbox is new;
  - X is refused as not found and sees no event;
  - inside the Sandbox, `cw audit` is refused and prints no event;
  - `cw audit walk-log` says local VMs have no audit log, with `→ cw
    --local policy log walk-log`, exit 1;
  - after the delete, O reads every event by ID, with `Deleted by M` first;
    M is refused;
  - against a platform without the read, `cw audit` says the platform has
    no audit log yet, never an RPC error.
- **Gotchas:**
  - refusals reach the log within about 5 seconds: the broker reports once
    a second and `cw-egress` sends every 5. Read again before calling an
    event missing;
  - the guest's resolver retries a refused lookup, so one `curl` can count
    more than once;
  - a Sandbox whose status isn't `ENFORCED` has no hosted broker, so it
    records no refusals; that is `hosted-enforcement`'s finding, not this
    walk's;
  - a platform restart and an idle stop are not driven here. They come
    from `sandbox-unplanned-restart` in [cloud-sandbox.md](cloud-sandbox.md)
    and from [idle-stop.md](idle-stop.md); read `cw audit` after those
    walks;
  - a withheld name can't be made from inside the Sandbox: the guest's
    network stack refuses a name with an escape byte before the broker
    sees it, as in `refusal-log`. The host check that writes `(a name cw
    won't show)` is held by #6144's tests;
  - a new Sandbox always has its create event, so the "nothing in the last
    7 days" text is held by tests and the preview, not this walk;
  - the bounds on the read (the 5-second statement timeout and 30 grouped
    reads a minute), the live event reaching only watchers who may read the
    log, and refusing an environment-scoped session from inside the Sandbox
    are held by tests; the walk sees only the plain refusal from inside;
  - the 90-day retention, the monthly partitions, the hour's fold and the
    1,000-subject bound are held by tests; this walk sees only that counts
    grow and lines don't multiply;
  - the policy revisions in the proof assume the policy was new at step 1;
    `policy allow` for GitHub makes revision 2.
- **Observed:** partly, on Dev (`8c68d9ecd4`), 2026-11-29, using `cw` fetched from `8c68d9ecd4` main CI (`scripts/dev/fetch-main-build cw --commit 8c68d9ecd4`) as an organization owner against a temporary scratch Sandbox (`walk-audit-6189`, ID `38940540-297c-4eb2-8f3e-772252e07fdd`) and policy (`walk-audit-6189`), both removed by exact ID/name afterwards (tracked under #6189):
  - **Passed:**
    - Right after create (`Egress: enforced`), `cw audit walk-audit-6189 --kind refused` printed `No refused events for walk-audit-6189 in the last 7 days.` with `-> cw audit walk-audit-6189` (exit 0).
    - Lifecycle events (`Created`, `Stopped`, `Started`, `Deleted`) and policy events (`Enforcing open rev 0`, `Policy changed from open to walk-audit-6189`, `Enforcing walk-audit-6189 rev 2`, `walk-audit-6189 edited ...: rev 2 → rev 3 · allows crates.io:443`, `Enforcing walk-audit-6189 rev 3`) all appeared with actors and timestamps. (After stop/start, an extra transient `Enforcing walk-audit-6189 rev 0` appeared 3s before `Enforcing walk-audit-6189 rev 3`.)
    - Refusals folded and annotated cleanly: five `curl https://crates.io/` calls under rev 2 folded to one `Refused crates.io (dns) · name not allowed by walk-audit-6189 rev 2 · 10× · ... · Allowed since rev 3` (`allowed_since_revision: 3` in JSON); UDP to `8.8.8.8:53` recorded `Refused 8.8.8.8:53 (udp) · UDP not carried · 1×`; `curl https://pypi.org/` under rev 3 recorded `Refused pypi.org (dns) · name not allowed by walk-audit-6189 rev 3 · 2×`; the next-step line offered `-> cw --cloud policy allow walk-audit-6189 pypi.org` and omitted `crates.io`.
    - `cw audit --kind refused` filtered to the three refusal entries and the same `->` step.
    - `cw audit --output json` emitted clean JSON (`environment`, `policy` rev 3, `events`, `next_cursor: null`, `allowed_since_revision: 3`) with no command lines, paths, headers, bodies, or credentials.
    - `cw --cloud policy log walk-audit-6189` (text and `--output json`) matched the local-VM table layout (`Showing the last 7 days.`, same `->` step) and JSON shape (`refusals`, `dropped`, `rejected`).
    - `cw --cloud info walk-audit-6189` printed `Refused: 13 requests in the last 7 days, the last 44s ago; \`cw --cloud policy log walk-audit-6189\` lists them`.
    - After `cw --cloud rm 38940540-297c-4eb2-8f3e-772252e07fdd --yes`, `cw audit 38940540-297c-4eb2-8f3e-772252e07fdd` (text and JSON) returned all 14 events with `Deleted` first.
    - Dashboard Audit log route `GET /{slug}/{environment_id}/audit/` is live on Dev and redirects unauthenticated requests (`HTTP/2 303`, `cache-control: no-store`) to `/login?return_to=...`.
  - **Re-walk on Dev (`d7c330824f`, `#6775`, `codewire/deploy` `7f3b91fc`, 2026-11-29)** using `cw` fetched from `d7c330824f` main CI (`scripts/dev/fetch-main-build cw --commit d7c330824f`) as an organization owner against a temporary scratch Sandbox (`walk6775-20261129`, ID `82606202-4935-45b4-8212-cbef44ef6df7`, deleted by exact ID afterwards):
    - **Placement flags fixed (`#6775`):** `cw audit <ID> --kind refused`, `cw --cloud audit <ID> --kind refused`, and `cw audit --cloud <ID> --kind refused` all succeeded (`exit 0`). Both `cw --local audit walk-log` and `cw audit --local walk-log` exited `1` with `The environment walk-log is a local VM, and local VMs have no audit log` and `-> cw --local policy log walk-log`.
    - **Tailnet-routed `access` events passed (`#6775`):** running two `cw --cloud exec` commands, one `cw --cloud run` session, and one interactive PTY `cw --cloud shell` session recorded all three in `cw --cloud audit <ID> --kind access` (text and `--output json`) with the caller's public IP (never an internal cluster address): one folded `exec` event (`count: 2`, `first`/`last` timestamps) and two `terminal` events (`cw run` and `cw shell`, each with open and close timestamps). After `cw --cloud rm 82606202-4935-45b4-8212-cbef44ef6df7 --yes`, `cw --cloud audit <ID>` retained `Deleted` plus all `access`, `policy`, and `lifecycle` events.
  - **Remaining gaps and steps not yet observed:**
    - `credentials` events: Dev's `codewire-credential-service` does not yet set `CREDENTIAL_AUDIT_ORCHESTRATION_URL` / `_ROOTS` / `_TOKEN_FILE`, so managed-agent credential uses through the broker emitted 0 `credentials` events on the earlier `8c68d9ecd4` walk (`ed54a9c3-0ffd-415b-8029-97ffd43a67b7`).
    - Authenticated dashboard Audit log rendering, live SSE updates, filter chips, multi-role access (member/admin/owner/other-org, member refusal after delete), and in-Sandbox `cw audit` refusal were not exercised in this walk.

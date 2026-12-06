# Sidebar sessions, OSC 7501 status and OSC 7577 resume

This journey proves that the dashboard sidebar and mobile switcher display each
Sandbox's live sessions (Managed Agents, durable PTY terminals, and Desktop)
with pill geometry, concentric controls, live single-line activity, and
zero-polling updates driven by **OSC 7501** (Program Status Protocol), and that
**OSC 7577** (Program Resume Protocol) safely restores sessions across Sandbox
restarts and Rex/Herdr reboots (`SPEC.md` §4, #7039). The format is in
[README.md](README.md).

Every step is written first and reads **not yet observed** until walked on a
running surface.

## Where the journey stands

Updated 2026-12-06. `sidebar-sessions-osc-7577-cli` observed on Dev (`434fbf03fb`); `sidebar-sessions-desktop`, `sidebar-sessions-mobile`, `sidebar-sessions-osc-7501`, and `sidebar-sessions-osc-7577-daemon` partly observed on Dev (`224d1a029f`, `pod-runtime` `91224c2616`); Kind, Production, and remaining steps are **not yet observed**.

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `sidebar-sessions-desktop` | not yet observed | partly observed 2026-12-06 (`224d1a029f`) | not yet observed |
| `sidebar-sessions-mobile` | not yet observed | partly observed 2026-12-06 (`224d1a029f`) | not yet observed |
| `sidebar-sessions-osc-7501` | not yet observed | partly observed 2026-12-06 (`224d1a029f`) | not yet observed |
| `sidebar-sessions-osc-7577-daemon` | not yet observed | partly observed 2026-12-06 (`224d1a029f`) | not yet observed |
| `sidebar-sessions-osc-7577-cli` | not yet observed | observed 2026-12-06 (`434fbf03fb`) | not yet observed |

## `sidebar-sessions-desktop`: Desktop sidebar sessions, pill chrome, tabs and alignment

- **Entry points:** any signed-in dashboard page with at least two Sandboxes (one running with multiple sessions, one collapsed or stopped).
- **States to exercise:**
  - expanded running Sandbox with Managed Agent, PTY terminal, and Desktop sessions;
  - collapsed Sandbox rolling up unread attention dot and session count;
  - stopped Sandbox with zero sessions;
  - hovering a Sandbox header (`+`, `⋯`, `⌄` on shared right anchor) and hovering a session row (`×` close button only, concentric inside pill);
  - attention eye filter active vs. inactive (including empty state when nothing needs attention);
  - collapsed `58px` icon rail showing per-sandbox unread badges;
  - light and dark themes at 1440 px width, plus reduced motion.
- **Driving it:**
  1. Open a running Sandbox with an active Agent turn, an idle Agent waiting on approval, a running terminal command, an idle shell, and a connected Desktop.
  2. Verify bold Sandbox headers sit flush-left with session icons (no left status dot, no vertical tree line), and resting status dots align vertically with trailing session indicators.
  3. Verify the working session displays live activity on a single line with animated `•••` and reverts to its title when idle; verify non-working sessions display their title on one line.
  4. Hover a Sandbox header to confirm `+`, `⋯`, and `⌄` swap cleanly on the right anchor without overlapping text; hover a session row to confirm a single dead-centered circular `×` replaces its indicator concentrically inside the pill.
  5. Toggle the attention eye filter to confirm only active/attention/error sessions stay visible; collapse a Sandbox with an unread item and confirm its row rolls up the unread dot and count; collapse the sidebar to `58px` and confirm unread badges remain visible.
  6. Verify workspace header alignment: `codewire` wordmark, sidebar toggle, Sandbox title, status pill, and actions share one horizontal centerline; the Sandbox header title aligns vertically with the first pill tab's icon; the agent session header centers its brand icon optically on the title midline with smaller mono metadata below; the bottom account avatar keeps equal `17px` top, bottom, and left clearance.
- **Proof:**
  - bounding-box checks confirm shared left/right sidebar anchors, `4px` concentric pill end-circle clearance, `17px` equal footer avatar margins, and aligned workspace header/tab icons;
  - clicking a session in another Sandbox navigates directly to that Sandbox and focuses/reattaches that session while clearing its unread notification dot;
  - clicking `×` closes or prompts according to session kind with zero raw error strings and zero CSP violations.
- **Gotchas:** never wake a suspended Sandbox merely to list sessions for the sidebar; suspended Sandboxes render without probing their daemon.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f` (`codewire/deploy` `acfb4936`, `pod-runtime` `91224c2616`), headless Chromium via `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` at `1440×900` in dark and light themes: zero horizontal overflow and zero page errors; sidebar rendered live session `state="working"` with live text `"Testing OSC 7501"`, attention eye filter and collapse controls present, and zero periodic polling during 5 s idle (`reqCountAfterLoad=3`, `reqCountAfterIdle=3`). Not yet observed: multi-Sandbox hover/close/collapse geometry assertions, `58px` collapsed rail badge checks, reduced-motion check, Kind, and Production.

## `sidebar-sessions-mobile`: Mobile Sessions Switcher and active-session drawer

- **Entry points:** dashboard at 390 px mobile viewport (both Sessions Switcher and inside an active Sandbox session).
- **States to exercise:**
  - Sessions Switcher showing flush-left bold Sandbox headers (`+`, status dot, `⌄`) above grouped session cards with single-line rows and corner badges;
  - floating bottom dock (`Settings`, `Search`/`Filter`, `Attention Eye` with unread badge) scrolling cleanly above bottom scrim;
  - tapping a session to enter Active Session view, observing the unread-badged menu trigger and active session switcher pill, and opening the slide-over drawer;
  - light and dark themes at 390 px width.
- **Driving it:**
  1. Open the dashboard at `390×844` with multiple Sandboxes and an unread notification.
  2. Verify grouped session cards have `>= 44px` touch targets, zero horizontal overflow, and toggle the floating bottom dock's eye filter.
  3. Tap a session row to enter the active session; tap the top menu button to open the slide-over drawer and switch to a session in a different Sandbox.
- **Proof:**
  - zero horizontal scroll at 390 px in both dark and light themes;
  - unread badge on the mobile menu button and bottom eye dock clears once the attention item is opened.
- **Gotchas:** touch devices have no hover; mobile cards always expose `+` and chevron controls directly on Sandbox headers without requiring hover.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f` (`codewire/deploy` `acfb4936`), headless Chromium at `390×844` in dark and light themes: zero horizontal overflow and zero page errors on organization and Sandbox pages, and tapping the mobile menu trigger opened the slide-over drawer (`drawerVisible: true`). Not yet observed: unread badge clearing across multi-Sandbox session switch, touch-target geometry audit, Kind, and Production.

## `sidebar-sessions-osc-7501`: Daemon OSC 7501 status parsing and zero-polling live updates

- **Entry points:** a durable PTY session in a running Sandbox emitting OSC 7501 sequences (either via `claude` or `printf`), observed in `EnvironmentSessionService.ListSessions` and the dashboard sidebar.
- **States to exercise:**
  - capability probe `OSC 7501 ; ? ST` answered cleanly by `codewire-daemon` (without duplicate replies when a browser terminal is attached);
  - all states: `working` (with live `msg`), `blocked` (`kind=permission`), `done`, `error`, `idle`, and `clear`;
  - split/chunked escape sequences across PTY reads, malformed base64, oversized payloads (> 180 chars), and control-character stripping;
  - process exit clearing stale status records;
  - live sidebar update in a second browser tab via `LiveService` `SessionChanged` without polling.
- **Driving it:**
  1. Open a Sandbox in two browser tabs (one viewing another Sandbox so the target Sandbox is in the sidebar).
  2. In a durable terminal tab on the target Sandbox, run an OSC 7501 probe (`printf '\033]7501;?\033\\'`) and emit `working`, `blocked` (`kind=permission`), `done`, `error`, and `clear` records with `app=claude` and base64 `title`/`msg`.
  3. Repeat with a real `claude` session inside a plain durable terminal tab.
- **Proof:**
  - `ListSessions` returns sanitized status (`state`, `app`, `kind`, `title`, `msg`) matching each transition and drops the record on `clear` or process exit;
  - the second browser tab updates the sidebar icon, live working text, `•••`, and attention/error dots through `LiveService` `SessionChanged` with zero periodic polling requests in DevTools Network;
  - malformed or oversized sequences never panic the daemon and never render unescaped control bytes or HTML in the dashboard.
- **Gotchas:** coalescing rapid `working` `msg` updates must never delay immediate transitions to `blocked`, `done`, or `error`.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f` (`codewire/deploy` `acfb4936`, `pod-runtime` `91224c2616`): a second browser tab viewing the sidebar received live `SessionChanged` transitions `["working", "idle", "blocked"]` (`"Step working"`, `"Walk7501"`) across malformed and oversized (> 180 char) payloads with zero polling requests during 5 s idle and zero page errors. Not yet observed: `OSC 7501 ; ? ST` capability probe duplicate-reply check, `done`/`error`/`clear` full transition matrix, live `claude` session inside a durable terminal, Kind, and Production.

## `sidebar-sessions-osc-7577-daemon`: Daemon OSC 7577 verified resume across Sandbox restart

- **Entry points:** a durable PTY session inside a running Sandbox that registers a signed OSC 7577 resume command, followed by a Sandbox Stop + Start (or daemon restart).
- **States to exercise:**
  - valid MAC-signed OSC 7577 registration for an allowlisted command (`claude --resume`, `nvim`, `pi --session`, etc.);
  - rejected registrations: invalid/missing MAC, wrong PID, stale timestamp, non-allowlisted binary, or disallowed shell flags;
  - `OSC7577_TOKEN` never logged, never returned by `GetSession`/`ListSessions`, and unique per PTY;
  - Sandbox Stop → Start preserving the verified resume record and allowing clean session restoration from the sidebar or `cw`.
- **Driving it:**
  1. Launch a durable PTY session and verify `OSC7577_TOKEN` is set in the PTY environment and absent from daemon logs and RPC responses.
  2. Emit a valid signed OSC 7577 record for an allowlisted resume command, and a forged/disallowed record in a second session.
  3. Stop and Start the Sandbox.
  4. Trigger resume on the valid session from the sidebar (or `cw`) and verify the forged/disallowed session was never stored or executed.
- **Proof:**
  - valid signed allowlisted resume command restores the session in its recorded working directory after Sandbox restart;
  - invalid MAC, wrong PID, and disallowed command/flag attempts are refused and leave no stored resume command;
  - `OSC7577_TOKEN` never appears in daemon logs, audit logs, or RPC payloads.
- **Gotchas:** Hibernate already preserves live memory; test OSC 7577 specifically across a cold Stop + Start or daemon restart where live PTY processes exit.
- **Observed:** partly observed on Dev, 2026-12-06, Dev source `224d1a029f` (`codewire/deploy` `acfb4936`, `pod-runtime` `91224c2616`): durable PTY sessions received `OSC7577_TOKEN` in the guest environment; `OSC7577_TOKEN` did not appear in `/_fragments/sidebar-sessions` or the daemon journal; and forged-MAC and disallowed `/bin/sh -c id` OSC 7577 records left no persisted resume session after Sandbox Stop + Start. End-to-end token isolation, standard OSC 7577 MAC verification, forged/disallowed refusal, `clear=1` withdrawal, and restart restoration are also covered locally by `crates/codewire-daemon/src/durable_session/osc7577_tests.rs` (#7191). Not yet observed on Dev: triggering an allowlisted persisted resume command from the sidebar or `cw` after cold Stop + Start; Kind and Production not yet observed.

## `sidebar-sessions-osc-7577-cli`: `cw` OSC 7577 emission inside Rex / Herdr

- **Entry points:** `cw attach <env> --session <id>` and `cw run --name <id>` invoked on a workstation inside a Rex or Herdr pane with `OSC7577_TOKEN` set.
- **States to exercise:**
  - `OSC7577_TOKEN` present (emits signed OSC 7577 resume record pointing back to `cw attach <env> --session <id>` alongside OSC 7501 status);
  - `OSC7577_TOKEN` absent (emits no 7577 sequence; existing behavior unchanged);
  - clean detach (`Ctrl-B d`) or remote exit (clears the 7577 resume record so Rex does not revive an intentionally closed attachment).
- **Driving it:**
  1. Run `cw attach <env> --session <id>` inside a Rex pane (or a PTY wrapper providing `OSC7577_TOKEN`).
  2. Inspect the emitted OSC 7577 record and verify its MAC validates against `OSC7577_TOKEN` and its `argv` targets the exact `<env>` and `--session <id>`.
  3. Detach cleanly (`Ctrl-B d`) and verify the withdrawal sequence is emitted.
- **Proof:**
  - emitted OSC 7577 record passes MAC verification and re-attaches the same durable session after a Rex restart;
  - clean detach emits the clear sequence and leaves no stale resume command.
- **Gotchas:** never include secrets or bearer tokens in the emitted `argv`; only canonical environment and session identifiers.
- **Observed:**
  - Observed on Dev, 2026-12-06, Dev running source `434fbf03fb`
    (`codewire/deploy` `4c90c7086d`, `promote-dev` #98300, built `cw` carrying
    #7191 `93d0f5e88c`, inside Rex `0.1.0-snapshot.2775` panes, synthetic Dev
    smoke identity; evidence on #7039):
    - **`cw attach <env> --session s4-attach` in Rex (`OSC7577_TOKEN` set):**
      Rex `program_status` reported `app="cw"`, `state="idle"`, `msg="cloud"`,
      and Rex `program_resume_records` verified the MAC and reported
      `chosen: true` with `command: ["cw", "attach", "<env>", "--session", "s4-attach"]`
      (zero credentials or tokens in `argv`). Clean `Ctrl-B d` detach emitted
      signed `clear=1` and cleared `program_resume_records` to `[]`.
    - **`cw run --in <env> --name r1-cli --tty` in Rex (`OSC7577_TOKEN` set):**
      Rex `program_status` and `program_resume_records` (`chosen: true`,
      `command: ["cw", "attach", "<env>", "--session", "r1-cli"]`) both updated
      live while running; clean remote exit cleared `program_resume_records` to
      `[]`.
    - **`OSC7577_TOKEN` unset (PTY wrapper with `REX_BLOCK` set):** `cw attach`
      exited `0`, emitted OSC 7501 status, and emitted zero OSC 7577 sequences.
    - **Cleanup:** scratch Dev Sandbox `bff0f110-aa5c-41e7-b301-81170c97d7e8`
      deleted via `cw --cloud rm --yes` and confirmed absent from `cw --cloud ls`;
      all scratch Rex sessions closed.
  - Kind and Production: not yet observed.

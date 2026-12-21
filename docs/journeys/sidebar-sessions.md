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

Updated 2026-12-08. `sidebar-sessions-osc-7577-cli` observed on Dev (`434fbf03fb`), `sidebar-sessions-osc-7577-daemon` observed on Dev (`94aa53e8b8`, `pod-runtime` `a2bc4cd89f`), and `sidebar-sessions-osc-7501` observed on Dev (`94aa53e8b8`, except live real-provider `claude`). `sidebar-sessions-desktop` and `sidebar-sessions-mobile` are observed on Dev (`94aa53e8b8` geometry, hover/close/collapse, attention filter, reduced motion, and mobile touch targets; re-observed on `ec5523bd55` confirming both `#7319` fixes for optional `name`/`programStatus` in `terminal-protocol.js` and unread badge sync on collapsed desktop icon rail & closed mobile drawer). Kind and Production are **not yet observed**.

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `sidebar-sessions-desktop` | not yet observed | observed 2026-12-07/2026-12-08 (`94aa53e8b8`, `ec5523bd55`) | not yet observed |
| `sidebar-sessions-mobile` | not yet observed | observed 2026-12-07/2026-12-08 (`94aa53e8b8`, `ec5523bd55`) | not yet observed |
| `sidebar-sessions-osc-7501` | not yet observed | observed 2026-12-07 (`94aa53e8b8`; except real-provider `claude`) | not yet observed |
| `sidebar-sessions-osc-7577-daemon` | not yet observed | observed 2026-12-07 (`94aa53e8b8`) | not yet observed |
| `sidebar-sessions-osc-7577-cli` | not yet observed | observed 2026-12-06 (`434fbf03fb`) | not yet observed |
| `sidebar-sessions-rex-rail` | not yet observed | observed 2026-12-17 (host Rex walk; see below) | not yet observed |
| `sidebar-sessions-herdr-bridge` | not yet observed | not yet observed | not yet observed |
| `sidebar-sessions-herdr-plugin` | not yet observed | not yet observed | not yet observed |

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
- **Observed:** partly observed on Dev, 2026-12-07, Dev source `94aa53e8b887bf1f976f5bf94d8447c7a1151521` (`codewire/deploy` `3d8c3ad398`, `promote-dev` #100908, `pod-runtime` `a2bc4cd89f`), headless Chromium via `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` at `1440×900` across two scratch Sandboxes (deleted afterwards and confirmed absent from `cw --cloud ls`):
  - **Geometry, resting chrome, themes & reduced motion:** zero horizontal overflow (`overflowX=0`), zero page errors, and zero CSP violations in dark theme, light theme, and `prefers-reduced-motion: reduce`; transparent resting backgrounds (`rgba(0, 0, 0, 0)`) on Sandbox headers and session rows; flush-left Sandbox title / session icon alignment (`flushLeftDelta=0px`); concentric `32px` session pill with `22×22` close button centered vertically (`closeCenterDeltaY=0px`, `closeRightInset=5px`, `closeTopInset=5px`, `actionsRightInset=5px`); workspace header centerline alignment (`headerCenterDeltaY=0px`); first workspace tab concentric icon/close insets (`8px`/`5px`); symmetric footer avatar margins (`top=16px`, `bottom=15px`, `left=15px`); and descender-safe `overflow-x: clip; overflow-y: visible` on Sandbox, session, and tab labels.
  - **Hover, popovers, close, collapse, icon rail, attention filter & stopped Sandbox:** hovering Sandbox header revealed `+`, `⋯`, `⌄` with hover fill and returned to transparent on leave; `+` (`New Agent`, `New Terminal`, `Open Desktop`) and `⋯` popovers anchored `position: fixed` directly to their triggers (`leftDelta=0px`, `topDelta=2.14px`) and dismissed on `Escape`; hovering and clicking `×` on a throwaway session stopped it cleanly in both the sidebar and daemon; collapsing Sandbox B hid `[data-rail-sessions]` and rolled up `[data-rail-rollup-unread]` + count `"2"`; collapsing the sidebar to the `48px` (`--sidebar-rail-width: 3.0625rem`) icon rail showed per-Sandbox icon buttons with unread badge on Sandbox B; toggling the attention eye filter hid idle Sandbox A and kept the 2 active/blocked sessions on Sandbox B, and rendered `"Nothing needs attention."` once zero sessions needed attention; stopping Sandbox B rendered `0` sessions without waking it (`state="stopped"`).
  - **Base-commit bug symptom recorded at `94aa53e8b8` and fixed in `#7319`:** clicking a named/OSC-7501 session in Sandbox B navigated to Sandbox B where `GET /{slug}/{env}/_fragments/terminal-sessions` returned `200` with `["name", "programStatus", "sessionId", "state"]`, which `packages/codewire-design/terminal-protocol.js` rejected via closed `["sessionId", "state"]`, rendering `0` tabs and `"Terminal sessions are unavailable right now."` instead of focusing the clicked session and clearing its unread dot.
  - **Re-observed on Dev, 2026-12-08, Dev source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), headless Chromium `1440×900` via `with-dev-personal-walk.sh --browser-sessions 1`:** clicking a named OSC 7501 `blocked` session (`walk-osc-7319`, `"Walk 7319 Approval"`) on Sandbox B navigated cleanly to Sandbox B, where `GET /{slug}/{env}/_fragments/terminal-sessions` returned HTTP `200` with `["name", "programStatus", "sessionId", "state"]`; `terminal-protocol.js` accepted it cleanly, rendering `1` selected terminal tab (`msg=""`) with zero page errors and zero CSP violations. Starting a second unread OSC 7501 `blocked` session (`walk-osc-7319-unread`) on Sandbox B and reloading Sandbox A with the desktop sidebar collapsed (`data-sidebar-collapsed="true"`, `expandedRailRects=0`) surfaced the unread badge on Sandbox B in `[data-sidebar-collapsed-rail]` without expanding the sidebar. Scratch Sandboxes deleted afterwards (`cw --cloud ls` returned `[]`). Kind and Production not yet observed.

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
- **Observed:** observed on Dev across `94aa53e8b8` (2026-12-07) and `ec5523bd55` (2026-12-08), headless Chromium with touch emulation (`390×844`, `hasTouch: true`, `isMobile: true`):
  - **2026-12-07, Dev source `94aa53e8b887bf1f976f5bf94d8447c7a1151521` (`codewire/deploy` `3d8c3ad398`, `promote-dev` #100908):** dark and light themes across two scratch Sandboxes showed zero horizontal overflow (`overflowX=0`) and zero page errors on Sandbox page and open drawer; all `.cw-mobile-drawer .cw-rail-session-row` touch targets measured `minRowHeight=44px` (`>= 44px`); `+` and `⌄` Sandbox header controls were directly visible without hover; `[data-mobile-dock]` rendered and toggled the attention eye filter (`aria-pressed="true"` / `"false"`); and tapping a session in Sandbox B navigated to Sandbox B. Base-commit bug symptoms recorded at `94aa53e8b8` and fixed in `#7319`: `[data-sidebar-toggle][data-has-unread]` stayed `"false"` before opening the drawer because `syncVisibleRails()` skipped hidden rails, and cross-Sandbox session focus hit the `terminal-protocol.js` rejection.
  - **2026-12-08, Dev source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), via `with-dev-personal-walk.sh --browser-sessions 1`:** navigating directly to Sandbox A with the mobile drawer closed (`data-mobile-open="false"`) flipped `[data-sidebar-toggle][data-has-unread]` to `"true"` before opening the drawer (`overflowX=0`); opening the drawer and tapping Sandbox B's unread OSC 7501 `blocked` session (`walk-osc-7319-unread`) navigated to Sandbox B, loaded `1` terminal tab (`msg=""`), and cleared `[data-sidebar-toggle][data-has-unread]` to `"false"` (`overflowX=0`, zero page errors, zero CSP violations). Scratch Sandboxes deleted afterwards (`cw --cloud ls` returned `[]`). Kind and Production not yet observed.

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
- **Observed:** observed on Dev, 2026-12-07, Dev source `94aa53e8b887bf1f976f5bf94d8447c7a1151521` (`codewire/deploy` `3d8c3ad398`, `promote-dev` #100908, `pod-runtime` `a2bc4cd89f`), via `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` (except live real-provider `claude` session inside a durable terminal, which requires a real provider credential not permitted on synthetic Dev walk identities):
  - **Capability probe with browser terminal attached (duplicate-reply check):** inside a live browser-attached durable PTY (`Connected` xterm.js tab), `OSC 7501 ; ? ST` returned exactly 1 reply (`\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\`, `st_count=1`, `st_exact=true`) and `OSC 7501 ; ? BEL` returned exactly 1 reply (`bel_count=1`, `bel_exact=true`) with zero duplicate replies.
  - **Full live transition matrix, adversarial inputs & zero polling:** a second browser tab viewing the org page received live `LiveService` `SessionChanged` transitions `working` (`"Building step 1"`, animated `•••`) → `blocked` (`kind=permission`, `"Approval needed"`) → `done` (`"Task finished"`) → `error` (`"Build failed"`, `data-tone="danger"`) → `idle` (`"Ready shell"`) → adversarial (malformed base64, 11-byte chunked writes, oversized 240-char payload containing `<b>` HTML and `\x07`/`\x1b[31m` control bytes bounded to 180 chars with `0` rendered HTML nodes and zero control bytes) → `clear` (reverted to `state="idle"`, `"Terminal 1"`), with zero periodic `/_fragments/sidebar-sessions` polling requests during 5 s idle (`12 -> 12`) and zero page errors. Not yet observed: live real-provider `claude` session inside a durable terminal, Kind, and Production.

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
- **Observed:** observed on Dev, 2026-12-07, Dev source `94aa53e8b887bf1f976f5bf94d8447c7a1151521` (`codewire/deploy` `3d8c3ad398`, `promote-dev` #100908, `pod-runtime` `a2bc4cd89f`), via `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` (plus 2026-12-06 Dev `224d1a029f` token-log/sidebar isolation check and local `crates/codewire-daemon/src/durable_session/osc7577_tests.rs` coverage):
  - **Per-PTY token isolation:** 3 durable PTY sessions received 3 distinct 64-hex `OSC7577_TOKEN` values (verified by SHA-256 hash comparison; zero token values logged or printed, and absent from `/_fragments/sidebar-sessions` and daemon journal).
  - **Cold Stop + Start allowlisted resume & forged/cleared refusal:** after cold `cw --cloud stop` → `cw --cloud start`, triggering `cw --cloud restart <env> --session <id> --output json` on the valid signed allowlisted session restored `command: ["claude", "--resume", "sess-7039-walk"]` in `working_dir: "/workspace/osc7577-sub"` at `launch_generation: 2` (`state: "Running"`, with `cw logs` confirming `claude` launched). Restarting the forged-MAC + disallowed (`/bin/sh -c id`, `nvim -c '!id'`) session and the signed `clear=1` withdrawn session both preserved their original `python3` command and `/workspace` working directory. Scratch Sandboxes deleted via `cw --cloud rm --yes` and confirmed absent from `cw --cloud ls`. Kind and Production not yet observed.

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

## `sidebar-sessions-rex-rail`: Native Rex split-rail (`cw ui --rail` + `Codewire: Toggle Sidebar`)

- **Entry points:** `cw setup rex` followed by `Codewire: Toggle Sidebar` in Rex's command palette, or `cw ui --rail` inside a Rex pane (#8026 Slice 4).
- **States to exercise:**
  - `cw ui --rail` outside Rex (no `REX_BLOCK`/`REX_SESSION`): refuses cleanly with a message pointing to `cw ui --view sidebar` and `cw setup rex`;
  - `Codewire: Toggle Sidebar` in Rex: opens a docked left split (`ratio = 0.22`) running `cw ui --rail`, emits OSC 7501 `id=codewire/rail`, and calling `Codewire: Toggle Sidebar` a second time closes that rail block cleanly;
  - selecting a session in `cw ui --rail` when no sibling pane holds it: spawns a native sibling Rex pane running `cw attach <env> --session <id> --view screen` (pure raw PTY passthrough, zero nested VT);
  - selecting a session that already has a live sibling Rex pane (identified via OSC 7501 `id=codewire/session`): focuses that existing block via `rex focus <block_id>` without opening a duplicate pane;
  - `Ctrl-] a` / `a` attention jump focuses or opens the next `blocked` session; `q` / `Ctrl-] d` closes the rail cleanly and withdraws `codewire/rail`.
- **Driving it:**
  1. Run `cw setup rex` with a built `cw` binary and verify `rex config check` accepts the updated `codewire.lua`.
  2. In a scratch Rex session, invoke `Codewire: Toggle Sidebar` (or `rex split --split=left --ratio=22 -- cw ui --rail`) and verify the rail lists environments/sessions and reports OSC 7501 `codewire/rail`.
  3. Select a session, verify a sibling Rex pane opens with `cw attach ... --view screen`, select the same session again, and verify Rex focuses the existing sibling pane instead of duplicating it.
  4. Invoke `Codewire: Toggle Sidebar` again (or press `q`) and verify the rail closes cleanly.
- **Proof:**
  - `rex config check` succeeds on the generated config;
  - sibling panes run native `cw attach --view screen` with zero nested VT;
  - duplicate panes are avoided by matching OSC 7501 `codewire/session` across sibling blocks;
  - outside-Rex invocation exits non-zero with a clear, actionable hint.
- **Gotchas:** never carry credentials in spawned `cw attach` arguments; only canonical environment/session identifiers and optional `--local`/`--cloud` placement flags.
- **Observed:** observed on host with built `cw` (`feat/8026-cli-herdr-slice-4`) inside Rex on 2026-12-17:
  - **`rex config check`:** accepted the updated `codewire.lua` plugin (`actions: 10`, including `codewire_sidebar` / `Codewire: Toggle Sidebar`).
  - **Outside Rex refusal:** `REX_BLOCK="" REX_SESSION="" cw ui --rail` exited `1` with `x \`cw ui --rail\` runs inside a Rex split pane. Outside Rex, use \`cw ui --view sidebar\`; inside Rex, run \`cw setup rex\` to add Codewire: Toggle Sidebar.`.
  - **Live Rex split pane (`rex split --split=left --ratio=25 -- cw --local ui --rail` in scratch session `cw-rail-walk-8026`):** `rex block call program_status` reported `id: "codewire/rail"`, `state: "idle"`, `app: "cw"`, `title: "Codewire"`; `rex capture` rendered the `CODEWIRE ✓ 0 [n:+VM]` rail cleanly; sending `q` exited cleanly and closed the rail split pane; scratch session `cw-rail-walk-8026` deleted via `rex kill`.
  - **Unit tests:** `commands::sessions::rex_rail::tests` (5/5) and `commands::rex::tests` (6/6) verified sibling-block matching by OSC 7501 `codewire/session` title, credential-free `--view screen` attach argv, and rail navigation/attention jump. Not yet observed: live multi-VM sibling pane focus/open on Dev, Kind, and Production.

## `sidebar-sessions-herdr-bridge`: Herdr protocol bridge (`HERDR_ENV=1` + pane enrichment)

- **Entry points:** `cw attach <env> --session <id>` or `cw run --in <env>` invoked inside a Herdr pane (`HERDR_ENV=1`, `HERDR_PANE_ID` set) (#8026 Herdr Phase 1).
- **States to exercise:**
  - `HERDR_ENV=1` automatically enables OSC 7501 status bubbling without probing and keeps `cli.view = "auto"` in `screen` mode (no nested sidebar);
  - `herdr pane report-metadata` publishes `$cw_env`, `$cw_placement` (`local`/`cloud`/`host`), and `$cw_session` tokens for the active pane, updates them on in-place session/VM switches, and clears them on clean detach;
  - `herdr pane report-agent` mirrors live inner `program_status` (`idle`/`working`/`blocked`) and registers a credential-free `cw [--local|--cloud] attach <env> --session <id> --view screen` resume command;
  - missing or failing `herdr` binary never blocks or fails the attachment (OSC 7501 stays active).
- **Driving it:**
  1. Inside a Herdr pane (`HERDR_ENV=1`, `HERDR_PANE_ID` set), run `cw attach <env> --session <id>` on a session that emits OSC 7501 `working` and `blocked` transitions.
  2. Inspect pane metadata and agent state via `herdr pane list` / sidebar tokens and verify `$cw_env`, `$cw_placement`, `$cw_session`, live state, and credential-free resume argv.
  3. Detach cleanly (`Ctrl-] d`) and verify `$cw_*` tokens are cleared.
- **Proof:**
  - Herdr reflects live inner agent `working`/`blocked`/`idle` states and `$cw_env`/`$cw_placement`/`$cw_session` tokens;
  - resume argv carries only canonical identifiers and placement flags, never credentials;
  - outside Herdr or when `herdr` is unavailable, attachment proceeds normally with zero errors.
- **Gotchas:** never spawn `herdr` synchronously on the PTY read/write path; preserve `--seq` ordering across rapid status updates.
- **Observed:** not yet observed on Dev, Kind, or Production.

## `sidebar-sessions-herdr-plugin`: Herdr Plugin v2 (`cw ui --picker --emit-target` + `cw setup herdr`)

- **Entry points:** `cw setup herdr [remove]`, `cw ui --picker --emit-target`, and Herdr plugin actions (`codewire.environments`, `codewire.msg`, `codewire.steer`, `codewire.interrupt`, `codewire.ports`, `codewire.vscode`, `codewire.snapshot`) (#8026 Herdr Phase 2).
- **States to exercise:**
  - `cw ui --picker --emit-target` on an interactive TTY with stdout piped: renders the fuzzy VM/Sessions/Attention overlay on stderr, prints one tab-separated `attach\t<placement>\t<env>\t<session_id>\t<session_name>` line on stdout when a session is chosen (including after waking a stopped VM or creating a new session/VM), prints nothing and exits `0` on cancel, and refuses cleanly when stderr/stdin is not an interactive terminal;
  - `cw setup herdr` invokes `herdr plugin install codewiresh/codewire/integrations/herdr` (or `herdr plugin link DIR` with `--link DIR`), prints the outcome and suggested keybinding in plain/colored output without raw ANSI escapes when piped, and `cw setup herdr remove` invokes `herdr plugin remove codewire`;
  - Herdr Plugin v2 (`integrations/herdr/bin/codewire.sh`) runs with zero `jq` dependency and zero `HERDR_AGENT=claude` override, focuses an existing Herdr pane already attached to `(env, session_id)` instead of opening a duplicate tab, opens new attachments with `cw [--local|--cloud] attach <env> --session <id> --view screen`, supports `claude`/`codex`/`agy` agent actions, and resolves `$cw_env`/`$cw_session`/`$cw_placement` pane metadata for `msg`, `steer`, `interrupt`, `ports`, `vscode`, and `snapshot`.
- **Driving it:**
  1. Run `cw setup herdr` and `cw setup herdr remove` against a stub or installed `herdr` binary and check plain/piped/`NO_COLOR`/`TERM=dumb` output.
  2. Run `cw ui --picker --emit-target` piped (non-TTY) to confirm actionable refusal, and via `integrations/herdr/tests/test-plugin.sh` against stub `cw` and `herdr` to verify overlay picking, pane deduplication/focus, `--view screen` attach, multi-agent launch, and active-pane actions.
- **Proof:**
  - `integrations/herdr/tests/test-plugin.sh` passes without `jq` and passes `shellcheck -s sh`;
  - `cw ui --picker --emit-target` emits sanitized single-line TSV with zero credentials and zero control characters;
  - `cw setup herdr [remove]` exits `0` on success, fails with an actionable hint when `herdr` is missing, and emits zero ANSI escapes when piped or under `NO_COLOR=1` / `TERM=dumb`.
- **Gotchas:** `cw ui --picker --emit-target` must keep all interactive UI and prompts on stderr so command substitution `target="$(cw ui --picker --emit-target)"` captures only the emitted target line.
- **Observed:** partly observed on host with built `cw` (`feat/8026-cli-osc-sessions-slice2`) on 2026-12-21:
  - **`cw ui --picker --emit-target` non-TTY refusal:** exited `1` with zero stdout and stderr ``x `cw ui --picker` requires an interactive terminal (stdin and stderr must be a TTY)``.
  - **`cw setup herdr`, `cw setup herdr --link`, `cw setup herdr remove`:** invoked `herdr plugin install codewiresh/codewire/integrations/herdr`, `herdr plugin link …`, and `herdr plugin remove codewire` cleanly; piped, `NO_COLOR=1`, and `TERM=dumb` outputs emitted zero ANSI escapes; missing `herdr` exited `1` with actionable hint.
  - **Plugin v2 (`integrations/herdr/tests/test-plugin.sh`):** 8/8 checks passed (zero `jq` dependency, zero `HERDR_AGENT=claude`, `--picker --emit-target` consumption, duplicate-pane focus via `herdr pane list`, `--view screen` attach, `claude`/`codex`/`agy` launch, active-pane `msg`/`steer`/`interrupt`/`ports`/`vscode`/`snapshot` metadata lookup, and `shellcheck -s sh`).
  - **Unit tests:** `commands::herdr::tests`, `commands::sessions::picker_target::tests`, `commands::tests::{setup_herdr_*, ui_picker_*}`, and `completion::*` (54/54) passed. Not yet observed: live Herdr TUI walk on Dev, Kind, and Production.

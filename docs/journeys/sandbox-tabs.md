# Sandbox tabs and agent workspace

This journey proves that a hosted Sandbox's page presents one unified tab bar
for Agent, Terminal, and Desktop tabs, opens a Tab Home Page when no tabs are
open or when `+` is clicked, and lets the user launch, switch, reattach, and
close tabs cleanly. `docs/dev/SANDBOX-DESKTOP.md` covers the Desktop viewer and
`docs/dev/BROWSER-TERMINALS.md` covers durable terminals. The format is in
[README.md](README.md).

Every step is written first and reads **not yet observed** until walked on a
running surface.

## Where the journey stands

Updated 2026-12-16. `sandbox-tabs-lifecycle-transitions` (#6952) and `sandbox-tabs-agent-pi-durable` (#6882) are partly observed on Dev; all other steps remain **not yet observed**.

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `sandbox-tabs-home` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-desktop` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-agent-composer` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-agent-attachments` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-agent-streaming` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-agent-pi-durable` | not yet observed | partly observed 2026-12-16 (`b2e327aba5`, `#6882`: workspace image `@earendil-works/pi-durable`, Pi Durable picker & cross-provider models, `#icon-pi` tab/pill, 390 px layout, launch POST; live provider turn/queue/Continue/Fork require a real provider key) | not yet observed |
| `sandbox-tabs-suspend-screen` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-usage-metrics` | not yet observed | not yet observed | not yet observed |
| `sandbox-tabs-lifecycle-transitions` | not yet observed | partly observed 2026-12-09 (`7f56e5c277`, `codewire/deploy` `7e91b447`, `#6952` Stop detail + inventory flows; Hibernate/Wake not yet observed) | not yet observed |

## `sandbox-tabs-home`: Tab Home Page on empty Sandbox and `+`

- **Entry points:** a running hosted Sandbox's page in the dashboard.
- **States to exercise:**
  - a fresh ready Sandbox with 0 running sessions (Tab Home Page opens by default);
  - a Sandbox with live terminal sessions (restores/reattaches open tabs; clicking `+` opens a Tab Home Page tab);
  - a Sandbox with detached live sessions (`Running in this Sandbox` lists them so one click reattaches);
  - a stopped or setting-up Sandbox (shows Sandbox status notice instead of interactive tab choices);
  - light and dark themes at desktop (1440 px) and mobile (390 px) widths.
- **Driving it:**
  1. Open a fresh running Sandbox in the dashboard.
  2. Verify the header has no separate `Terminal | Desktop` switch.
  3. Verify the default tab is `New tab` showing **Agent**, **Terminal**, and **Desktop** on one line with icon + title and a plain description, with no static `VNC`, `agy`, or `Durable PTY` badges.
  4. Click **Terminal** to launch a durable terminal in that tab.
  5. Click `+` (`New tab`) in the tab bar to open another Tab Home Page tab, and switch between tabs with mouse and keyboard (`ArrowLeft`/`ArrowRight`).
- **Proof:**
  - the Tab Home Page opens without auto-launching an unused shell on an empty Sandbox;
  - clicking **Terminal** launches a durable PTY session (`/_actions/terminal-sessions/launch`) and attaches xterm in the tab;
  - detached live sessions appear under `Running in this Sandbox` (sentence case) and reattach on click;
  - zero horizontal scroll at 390 px and zero CSP violations.
- **Gotchas:** a Sandbox with an already-running terminal session reattaches that session on arrival; test the empty-Sandbox default on a Sandbox with 0 live sessions.
- **Observed:** not yet observed.

## `sandbox-tabs-desktop`: Desktop as a tab with Close confirmation

- **Entry points:** Tab Home Page → **Desktop**, and the `Desktop` tab's close button (`×`).
- **States to exercise:**
  - opening **Desktop** when stopped, starting, or already running;
  - clicking **Desktop** a second time from another Tab Home Page (focuses the existing Desktop tab rather than duplicating it);
  - clicking `×` on a running Desktop tab and choosing Cancel, Keep running, or Stop desktop;
  - clicking `×` on a stopped Desktop tab (removes immediately without prompting).
- **Driving it:**
  1. From the Tab Home Page, click **Desktop**.
  2. Start the desktop and wait for the noVNC canvas to connect.
  3. Click `×` on the `Desktop` tab; verify the native `<dialog>` **Close Desktop tab?** opens with `Cancel`, `Keep running`, and `Stop desktop`.
  4. Choose `Keep running`, verify the tab closes and the desktop stays running (reopening **Desktop** reconnects without restarting).
  5. Click `×` again and choose `Stop desktop`; verify the desktop stops (`/_actions/desktop/stop`) and the tab closes.
- **Proof:**
  - at most one `Desktop` tab exists in the tab bar at a time;
  - `Keep running` closes the WebSocket viewer without calling `/_actions/desktop/stop`;
  - `Stop desktop` calls `/_actions/desktop/stop` and leaves the desktop stopped.
- **Gotchas:** switching away from the `Desktop` tab to a `Terminal` tab pauses the VNC WebSocket so hidden tabs hold no viewer slot.
- **Observed:** not yet observed.

## `sandbox-tabs-agent-composer`: Agent tab composer and cascading agent/model menu

- **Entry points:** Tab Home Page → **Agent**.
- **States to exercise:**
  - opening an Agent tab from the Tab Home Page;
  - opening the Agent/Model/Effort dropdown from the composer pill;
  - hovering Level 1 (`Agent` / `Effort`) → Level 2 (agent list with search filter or effort options) → Level 3 (models for the hovered agent);
  - selecting a model and effort level and closing the menu with Escape or outside click;
  - light and dark themes, desktop and mobile widths.
- **Driving it:**
  1. From the Tab Home Page, click **Agent**.
  2. Verify the centred `Start an agent session` heading sits above the rounded composer bar with equal left, right, and bottom padding around the bottom pill bar, normal placeholder text (`What would you like to work on?`), a single `+` (`Attach image`) button on the left (no decorative lock icon and no `/workspace` working-directory pill), and the Agent/Model/Effort pill + Send button on the right.
  3. Click the agent/model pill to open Level 1 (`Agent` and `Effort`). Verify Level 1 stays anchored above the pill and does not shift when hovering `Agent` or `Effort`.
  4. Verify hovering `Agent` opens only Level 2 (agent list with real brand icons for Antigravity, Claude Code, Codex, and Pi) and hovering an agent opens Level 3 (models for that agent).
  5. Select a model and verify the trigger pill updates with the agent's icon and chosen model name.
- **Proof:**
  - Level 1's viewport bounding box stays fixed while Level 2 and Level 3 open and close;
  - Level 3 does not open until an agent row in Level 2 is hovered or focused;
  - every provider mark uses its real vector icon from `icons.svg` (never generic keys or letter badges);
  - no dead lock button or `/workspace` pill appears in the composer bar, and launching without an explicit `working_dir` defaults to the Sandbox's declared working directory (falling back to `/workspace`), matching Terminal tabs.
- **Gotchas:** Slice 1 delivers the Agent tab shell, composer, and cascading picker; Slice 2 adds live managed execution and SSE token streaming for Claude Code and Codex; Slice 3 packages `agy` 1.5.18 in the workspace image (`#4341`) and adds managed `agy` streaming (`sandbox-tabs-agent-streaming`), while `pi` follows in Slice 4.
- **Observed:** not yet observed.

## `sandbox-tabs-agent-attachments`: Agent composer image attachments (picker, paste, drag-drop, native multimodal)

- **Entry points:** Agent tab composer `+` (`Attach image`) button, clipboard image paste (`Ctrl+V`/`Cmd+V`) in the prompt textarea, and drag-and-drop onto the composer.
- **States to exercise:**
  - attaching PNG, JPEG, WebP, or GIF images via `+`, paste, and drag-and-drop (up to 4 images per message, ≤ 5 MiB each);
  - removing a pending attachment thumbnail (`×`) before sending;
  - uploading feedback while staging and inline error recovery on unsupported file type, > 5 MiB file, > 4 images, or upload network failure;
  - sending a prompt with text + image(s) and an image-only prompt (empty text) on both launch and follow-up turns across Antigravity (`agy`), Claude Code, Codex, and Pi Durable;
  - reattaching or reloading a session and observing attached image thumbnails rendered in user turns from `/_fragments/agents/attachments/{filename}`;
  - attempting to attach or send an image on a Sandbox whose daemon/runtime (or Pi `codewire-pi-durable`) predates image attachment support (`attachments: false` in `GetEnvironmentAgentInfoResponse`): composer refuses inline with a general runtime-upgrade notice and a 1-click **Restart to upgrade** button (calling Stop -> Start to re-pin the Sandbox onto the current runtime while keeping `/workspace`, `#7066`, not yet observed on Dev), and BFF/orchestration fail closed (`409 agent-attachments-unsupported` / `PLATFORM_AGENT_ATTACHMENTS_UNSUPPORTED`) instead of silently dropping unknown protobuf fields;
  - calling `/_actions/agents/attachments` or `/_fragments/agents/attachments/{filename}` when `organization.agent_chat` is `false` (returns `403 agent-chat-disabled`) or with a non-image payload / non-canonical filename (returns `400`).
- **Driving it:**
  1. Open an Agent tab on a running Sandbox with `agent_chat` enabled.
  2. Click `+` (`Attach image`) and select a PNG image (or paste/drop an image onto the composer). Verify the thumbnail chip appears above the prompt input and uploads via `POST /_actions/agents/attachments`.
  3. Remove an unwanted thumbnail with `×` and verify it disappears without leaving orphaned UI state.
  4. Attach a PNG screenshot, leave or fill the prompt text, and send. Verify the user message bubble renders the attached image thumbnail and the agent describes the image accurately on the first turn without calling an extra file-read tool.
  5. Send a follow-up turn with an image attached, then close and reattach the Agent tab from `Running in this Sandbox`; verify both user turns display their image thumbnails via `GET /_fragments/agents/attachments/{filename}`.
  6. Try attaching a non-image file (or an SVG/text file renamed `.png`) and a > 5 MiB file; verify an inline danger alert explains why it was refused without breaking the composer.
  7. On a Sandbox whose agent inventory reports `attachments: false` (older `pod-runtime` / daemon, or older `workspace-disk` for Pi), try attaching an image via `+`, paste, or drag-and-drop; verify an inline alert shows the general older-runtime notice with a 1-click **Restart to upgrade** button (preserving `/workspace`), no silent text-only turn is sent, and clicking **Restart to upgrade** initiates Stop -> Start (`POST /{slug}/_actions/sandboxes/restart` followed by automatic `POST /{slug}/_actions/sandboxes/start` once stopped) while keeping focus on the button while the request is in flight (not yet observed on Dev).
- **Proof:**
  - `PlatformManagedAgentSupport.attachments` and `EnvironmentAgentSupport.attachments` advertise per-agent multimodal support (defaulting to `false` on older daemons and `false` for Pi until `codewire-pi-durable` supports `attachments`); orchestration refuses `Launch` and `Control` requests carrying attachments with `FAILED_PRECONDITION` (`PLATFORM_AGENT_ATTACHMENTS_UNSUPPORTED`) and the BFF returns `409 agent-attachments-unsupported` whenever the target runtime does not advertise support;
  - `POST /_actions/agents/attachments` enforces same-origin, CSRF, 2FA, `organization.agent_chat`, magic-byte sniffing (PNG/JPEG/WebP/GIF only), and a 5 MiB cap before staging to `/home/codewire/.cache/codewire/agent-attachments/<uuid>.<ext>` via `FileService::WriteFiles` (never polluting `/workspace`);
  - `EnvironmentAgentLaunch` and `EnvironmentAgentControl` validate attachment paths strictly against `/home/codewire/.cache/codewire/agent-attachments/<uuid>.<ext>` matching `media_type`, max 4 per turn, at every boundary (BFF, orchestration, daemon-proto, guest driver);
  - guest drivers pass native multimodal image inputs to Codex (`localImage`), Claude Code (`stream-json` base64 `image` block), Antigravity (`agy acp` `image` content block), and Pi Durable (`ImageContent` in `conversation.submit`/`steer`);
  - `GET /_fragments/agents/attachments/{filename}` accepts only canonical `<uuid>.<ext>` names, re-verifies magic bytes, and responds with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`;
  - zero CSP violations under `img-src 'self' data:` and zero horizontal scroll at 390 px.
- **Gotchas:** older Sandboxes whose `pod-runtime` / `daemon` predates the attachment contract report `attachments: false` and refuse attachments fail-closed until restarted onto the current runtime pin (via **Restart to upgrade**, `cw stop && cw start`, or auto-upgrade on wake from hibernate, `#7066`); Pi sessions on an older `workspace-disk` without multimodal `codewire-pi-durable` still need a newer disk image or switching agents.
- **Observed:** not yet observed.

## `sandbox-tabs-agent-streaming`: Live managed agent SSE streaming, tool steps, Stop, and reattach

- **Entry points:** Tab Home Page → **Agent** (enabled by default for all organizations; hidden when an admin disables `organization.agent_chat` in `/admin`), and Tab Home Page → **Running in this Sandbox** for existing live managed agent sessions.
- **States to exercise:**
  - sending a prompt for Antigravity (`agy`), Claude Code, or Codex from an empty Agent tab (centered hero transitions to a docked bottom composer with a scrollable transcript above);
  - receiving live SSE events (`/_events/agents/{session_id}`) over `EnvironmentSessionService::AttachSession` with `turn_start`, `tool_start`, `tool_end`, `delta`, and `turn_end`;
  - clicking **Stop** (`■`) mid-turn (`interrupt` for Claude Code / Codex, `stop` for `agy`) via `/_actions/agents/control`;
  - sending a follow-up prompt after `turn_end` or steering mid-turn via `/_actions/agents/control`;
  - reattaching a running managed agent session from `Running in this Sandbox` on a Tab Home Page and verifying history replay via `Last-Event-ID`;
  - attempting to call the agent BFF routes when `organization.agent_chat` is `false` (returns `403 agent-chat-disabled`).
- **Driving it:**
  1. Open an Agent tab on a Sandbox whose organization has `agent_chat` enabled, select Antigravity (`agy`), Claude Code, or Codex, enter a prompt, and click Send (or press `Enter`).
  2. Verify the typed user message appears immediately in the conversation thread before `/_actions/agents/launch` resolves, the composer clears and resets height while keeping focus, the tab switches to `data-agent-active="true"`, and a pulsing thinking indicator (`Thinking…`) appears immediately.
  3. Verify `/_actions/agents/launch` returns the managed session ID, reconciles with the optimistic turn in place (no duplicate user or assistant bubbles), and `EventSource` connects to `/_events/agents/{session_id}`.
  4. Watch a tool step stream in inside the open `<details class="cw-agent-activity">` block with its live pulse indicator, followed by token-by-token Markdown prose (headings, inline code, links, fenced code blocks with a working `Copy` button) without recreating earlier finished blocks or hijacking manual upward scroll.
  5. Verify that when `turn_end` arrives, `<details class="cw-agent-activity">` auto-collapses into a compact summary (`Worked for X.Xs · N step`), the **Stop** button returns to Send, and a follow-up prompt appends optimistically on the same session and reconciles cleanly (or rolls back and restores the prompt with an inline alert if send fails).
  6. Open a new Tab Home Page (`+`), verify the running agent session appears under `Running in this Sandbox`, and click it to reattach (or focus the existing tab).
  7. While a turn is running, click **Stop** (`■`) and verify `/_actions/agents/control` posts `action: "interrupt"` (for Claude Code / Codex) or `action: "stop"` (for `agy`).
- **Proof:**
  - live SSE streaming uses push-based `EnvironmentSessionService::AttachSession` over HTTP/2 with zero browser polling;
  - all rendered Markdown is constructed strictly via DOM nodes (zero `innerHTML`, zero CSP violations, only `http:`/`https:`/`mailto:` links allowed);
  - managed `agy` sessions require front-door interception (`antigravity` sign-in or `gemini` API key route with `--settings '{"modelProvider":"gemini"}'`), keeping real Google credentials outside the Sandbox;
  - closing an Agent tab calls `EventSource.close()` so the server detaches the upstream session stream promptly;
  - every `/_fragments/agents*`, `/_actions/agents/*`, and `/_events/agents/*` route rejects organizations with `agent_chat == false` with `403`.
- **Gotchas:** managed `pi` execution (`sandbox-tabs-agent-pi-durable`, `#6882`) adds follow-up queueing, Continue, and Fork on top of `@earendil-works/pi-durable`.
- **Observed:** not yet observed.

## `sandbox-tabs-agent-pi-durable`: Managed Pi Durable sessions with follow-up queue, Continue, and Fork (#6882)

- **Entry points:** Tab Home Page → **Agent** → Agent picker → **Pi Durable** (with any model backed by an attached Sandbox credential profile).
- **States to exercise:**
  - selecting **Pi Durable** and a cross-provider model (for example `Opus 5.5` or `GPT-6.1 Sol`) and verifying the tab strip keeps the Pi mark (`icon-pi`) while the composer pill shows `Pi Durable · <Model>`;
  - submitting follow-up prompts while a Pi Durable turn is still running (optimistically queued in the `Queued · N` tray above the composer, reconciled against `docs["pi.inbox"]`, cancellable with `×`, and auto-dequeued when the active turn ends);
  - clicking **Stop** (`■`) mid-turn (or hitting a provider error) and clicking **Continue** (`action: "continue"`) to resume the durable run without re-typing;
  - clicking **Fork** (`action: "fork"`) on any settled turn to open a new branched Agent tab from that point in history while leaving the original tab intact.
- **Driving it:**
  1. Open an Agent tab, pick **Pi Durable → Opus 5.5**, and confirm the tab icon shows `icon-pi` and the composer pill reads `Pi Durable · Opus 5.5`.
  2. Send a prompt and, while Pi is streaming, submit two follow-up prompts; verify both appear in `Queued · 2`, cancel the second with `×`, and confirm the first runs automatically as soon as Turn 1 settles.
  3. Send another prompt, click **Stop** mid-stream, verify **Continue** appears beside the interrupted status, and click **Continue** to resume to completion.
  4. Click **Fork** on Turn 1 and verify a second Agent tab opens hydrated with Turn 1's transcript while the original tab keeps all later turns.
- **Proof:**
  - Pi Durable stores conversation state in SQLite on the Sandbox's persistent disk and routes model requests through Codewire's existing credential placeholders and TLS front-door interception (zero raw provider keys in the Sandbox);
  - follow-up queueing, `×` cancellation, `Continue`, and `Fork` all operate through `EnvironmentAgentService` with same-origin CSRF checks and bounded payloads;
  - zero horizontal scroll at 390 px and zero CSP violations.
- **Gotchas:** requires a Sandbox image shipping `@earendil-works/pi-durable` and at least one attached provider credential (Anthropic, OpenAI/Codex, or Google/Gemini).
- **Observed:** partly observed on Dev, 2026-12-16, Dev source `b2e327aba5` (orchestration `sha256:d4bef12737ef`, dashboard `sha256:dbb145da244c`), headless Chromium at `1440×900` and `390×844` as `personal-walk` on a disposable `standard` sandbox (`cw-6882-walk-20261216`, `7fe76d2a-dd9e-42f4-9d84-74205ae8e792`, removed afterwards; #6882):
  - Verified `@earendil-works/pi-durable` (alongside `pi-ai`, `pi-agent-core`, `pi-coding-agent`, and `pi-mcp`) is shipped in the Dev workspace image under `/opt/codewire/agents/npm/lib/node_modules/@earendil-works/`.
  - Opening Tab Home Page → **Agent** → composer menu → **Agent** → **Pi Durable** (enabled) exposed cross-provider models `Opus 5.5`, `Sonnet 5.5`, `GPT-6.1 Sol`, and `Gemini 4 Neon`.
  - Selecting **Pi Durable → Opus 5.5** updated the composer pill to `Pi Durable · Opus 5.5` and switched both the composer trigger icon and the active Agent tab icon to `#icon-pi`.
  - At `390×844`, horizontal overflow was `0` (`scrollWidth - innerWidth === 0`) with `0` CSP violations.
  - Submitting a prompt posted a CSRF-protected JSON launch request (`agent: "pi"`, `model: "claude-opus-5-5"`, `request_id`, `_csrf`) to `/_actions/agents/launch`.
  - Live streaming turn execution (`Queued · N` follow-up tray + `×` cancel, `Stop` → `Continue`, `Fork`) is not yet observed on Dev because the synthetic `personal-walk` account carries no live LLM provider credential (`platform agent unavailable: the live binding records no projection selection`, HTTP `503`); those UI and BFF flows remain covered by the Playwright SSR fixture suite (`apps/dashboard/e2e/ssr-dashboard.durable-terminal.ssr.ts`) and Rust tests (#6885, #7758).

## `sandbox-tabs-suspend-screen`: Cryo-Frost suspend screen and explicit Resume flow

- **Entry points:** a running `standard` hosted Sandbox's workspace page → `More actions` → **Suspend**, and the suspended viewport's **Resume Sandbox** button (#6945).
- **States to exercise:**
  - clicking **Suspend** while a Terminal, Agent, or Desktop tab is open (in-place suspend, no full-page reload, Cryo-Frost dissolve over the viewport);
  - remaining suspended without terminal/desktop reconnects waking the VM;
  - opening an already-suspended Sandbox cold (clean minimal **Resume Sandbox** button + `Paused …` line, zero terminal WebSocket or `/desktop` requests);
  - clicking **Resume Sandbox** (focus preserved on the button with `aria-disabled="true"` while resuming, Cryo-Frost undissolves once ready, active terminal reconnects and takes focus for typing);
  - Resume failure (inline error alert shown beneath `Paused …`, focus stays on **Resume Sandbox** for retry);
  - `prefers-reduced-motion: reduce`, light and dark themes, desktop (1440 px) and mobile (390 px).
- **Driving it:**
  1. Open a running `standard` Sandbox with an active Terminal tab and run a command.
  2. Open `More actions` and click **Suspend**.
  3. Verify the page stays in place (no reload), the terminal WebSocket closes without reconnecting, the viewport freezes through the Cryo-Frost canvas layer, the status pill reads `suspended`, and the viewport shows only a centered **Resume Sandbox** button (bare play icon, no box) with quiet `Paused …` text below it.
  4. Reload the page while suspended; verify no terminal session list, terminal WebSocket, or `/desktop` request fires, keeping the Sandbox suspended.
  5. Click **Resume Sandbox**; verify the button stays focused while resuming, the Sandbox wakes, Cryo-Frost clears, the terminal reconnects, and typing works immediately.
- **Proof:**
  - zero terminal WebSocket or `/desktop` requests while `lifecycle.suspended === true`, both after live Suspend and on cold reload;
  - **Resume Sandbox** uses a bare play icon (`#icon-play`) with symmetric horizontal spacing and `capitalsOffset` within 0.75 px at 1440 px and 390 px, and no surrounding card box;
  - focus remains on **Resume Sandbox** during held Resume requests (success and error) and moves to the resumed terminal once ready;
  - zero CSP violations under `style-src-attr 'none'`.
- **Gotchas:** non-`standard` Sandboxes (`confidential`, `gvisor`) do not offer Suspend or Resume.
- **Observed:** not yet observed.

## `sandbox-tabs-usage-metrics`: Live footer meters, hover charts, and floating usage window (#7012)

- **Entry points:** a running hosted Sandbox's workspace page — footer status bar meters, Sandbox title hover card, `•••` menu (`Usage` summary + `Usage & history`), and the **Expand** floating window.
- **States to exercise:**
  - a running Sandbox streaming live 2-second CPU, memory, `/workspace` disk, and network `↓/↑` metrics over `GET /{slug}/{environment_id}/_events/metrics` (`EventSource`, zero browser polling);
  - switching historical ranges (`15m`, `1h`, `6h`) from the title hover card, footer hover card, or floating window and scrubbing across the 4 SVG charts with synchronized crosshair hairlines and timestamp readouts;
  - dragging the floating bottom-right usage window across the Sandbox viewport, resizing from its concentric top-left or bottom-right corner handles, and double-clicking its top bar to reset position and size;
  - suspending the Sandbox (metrics stream closes immediately, footer shows `Metrics paused`, and reloading while suspended opens zero `/_events/metrics` requests and never wakes the VM);
  - a stopped Sandbox or an older daemon returning `UNIMPLEMENTED` (metrics strip stays hidden with no error alert);
  - light and dark themes at desktop (1440 px) and mobile (390 px) widths.
- **Driving it:**
  1. Open a running hosted Sandbox in the dashboard and verify live inline meters + values appear in `.cw-workspace-statusbar` for CPU, RAM, Disk, and Net `↓/↑` (and compact `%` for CPU, RAM, Disk at 390 px with zero horizontal overflow).
  2. Hover the Sandbox title in the header; verify the 4 SVG charts (`15m | 1h | 6h`) render stacked above `Sandbox details` with synchronized hover scrubbing across all 4 charts.
  3. Hover or click the footer meters strip; verify the 4-chart popover opens cleanly above the status bar.
  4. Open the `•••` menu; verify `Sandbox details` includes a compact one-line `Usage` row and `Usage & history` opens the floating window.
  5. Click **Expand**; verify the non-modal floating window docks in the bottom-right corner with only the live/scrubbed clock, `15m | 1h | 6h` picker, close button, and 4 charts, then drag it by its top bar, resize it from the top-left and bottom-right corners, and double-click the top bar to reset.
  6. Suspend the Sandbox (on a `standard` Sandbox); verify `/_events/metrics` closes, the footer reads `Metrics paused`, and refreshing the page while suspended makes zero `/_events/metrics` requests.
- **Proof:**
  - live telemetry uses push-based `DaemonService.StreamMetrics` → `EnvironmentService.StreamEnvironmentMetrics` → SSE `/_events/metrics` with zero browser polling;
  - zero `/_events/metrics` requests or daemon connections occur while `suspended === true`;
  - SVG charts use semantic CSS tokens only with zero external libraries, zero `innerHTML`, and zero CSP violations under `style-src-attr 'none'`;
  - `design-tokens` and `live-state` repository checks pass with zero violations.
- **Gotchas:** Phase 1 keeps `15m`, `1h`, and `6h` in the daemon's fixed-size ring buffer (preserved across suspend/resume and hibernate/restore, reset on cold stop/start); `24h` and `7d` persisted history is planned as Phase 2 on the same proto contract.
- **Observed:** not yet observed.

## `sandbox-tabs-lifecycle-transitions`: Unified lifecycle transitions (Stop, Hibernate, Wake) without duplicate banners (#7010)

- **Entry points:** a running or suspended hosted Sandbox's workspace page (header **Stop**, `More actions` → **Hibernate**, sidebar `...` menu on the active Sandbox), a stopped/hibernated Sandbox's centered **Start** / **Wake Sandbox** button, and the Sandboxes list page.
- **States to exercise:**
  - stopping a running Sandbox in-place (header pill `stopping`, centered spinner **Stopping…**, zero `?message=` action banners, zero `"This Sandbox is stopping."` top banners, zero `"Sandbox status is unavailable…"` flash, tab bar hidden);
  - settled stopped Sandbox (minimal centered **Start Sandbox** button with bare `#icon-play` icon and quiet `"Stopped <time> · Files saved"` or `"Stopped after <duration> idle · Files saved"` line, matching Suspended and Hibernated);
  - hibernating a running or already-suspended `standard` Sandbox in-place (Cryo-Frost dissolve — reusing existing frost when already suspended — with inline spinner **Hibernating…** and quiet `"Saving memory and processes to disk."`, header pill `hibernating`, zero `"stopping"` banners);
  - settled hibernated Sandbox (atomic transition directly from `hibernating` to `hibernated` with zero intermediate `stopped` flash; minimal sleep-family screen with bare `#icon-play` **Wake Sandbox** button and quiet `"Hibernated … · Processes and files saved"` or idle/maintenance reason);
  - waking a hibernated Sandbox (**Wake Sandbox** transitions in-place to the centered progress view titled `"Waking your Sandbox"` before restoring tabs);
  - Sandboxes list page live transitions (`"Stopping <name>…"` → `"<name> stopped."`, `"Hibernating <name>…"` → `"<name> hibernated."`, `"<name> suspended."`, `"<name> is running."`) with no redundant redirect toast;
  - `prefers-reduced-motion: reduce`, light and dark themes, desktop (1440 px) and mobile (390 px).
- **Driving it:**
  1. Open a running `standard` Sandbox with an active Terminal tab and click **Stop → Stop Sandbox**.
  2. Verify no full-page reload occurs, no `"Sandbox status is unavailable…"` or `"Sandbox stop requested."` banner appears, the header pill reads `stopping`, and the viewport shows only a centered inline spinner with `"Stopping…"`.
  3. Wait for the Sandbox to settle; verify it transitions cleanly to the minimal **Start Sandbox** button (bare play icon) and `"Stopped … · Files saved"` line.
  4. Start the Sandbox, wait for `running`, then open `More actions` → **Hibernate → Hibernate Sandbox**.
  5. Verify no page reload occurs, Cryo-Frost dissolves over the viewport, the header pill reads `hibernating`, the viewport shows `"Hibernating…"` and `"Saving memory and processes to disk."`, and zero `"stopping"` banners appear.
  6. Wait for hibernate to complete; verify the page transitions directly from `hibernating` to `hibernated` without flashing `stopped`, showing the minimal **Wake Sandbox** button (bare play icon) and `"Hibernated … · Processes and files saved"`.
  7. Click **Wake Sandbox**; verify the centered progress screen reads `"Waking your Sandbox"` until the Sandbox is ready.
  8. Repeat **Hibernate** starting from a `suspended` Sandbox; verify Cryo-Frost stays frozen without un-frosting or reloading as it switches to `"Hibernating…"` and then settles into **Wake Sandbox**.
- **Proof:**
  - at most one lifecycle state surface narrates each state on the Sandbox detail page (never stacked `action-message` + `sandbox-notice` banners);
  - Postgres `environments_live_changes` notifies `environment_changes` on `suspended_at`, `hibernated_at`, `hibernate_reason`, `hibernate_fallback_reason`, and `stop_reason` changes, and orchestration writes hibernate metadata before `state = 'stopped'` so `stopped` never flashes before `hibernated`;
  - zero horizontal scroll at 390 px, `capitalsOffset` within 0.75 px on **Wake Sandbox**, and zero CSP violations under `style-src-attr 'none'`.
- **Gotchas:** no-JS form POSTs keep their 303 redirect fallback, while omitting transitional `?message=` banners on the detail page and stripping `?message=` with `history.replaceState` when JS runs.
- **Observed:** partly observed on Dev, 2026-12-09, Dev source `7f56e5c277` (`codewire/deploy` `7e91b447`, `promote-dev` idle, `#6952`, `#7022`), in headless Chromium (`1440×900`) as synthetic `e2e@codewire.sh` in org `codewire-dev-e2e` using scratch Sandbox `cw-6952-stop-walk-mxg0z16f` (`8ed7460a-fafa-4b0f-915c-823cafc70da1`):
  - **Detail page in-place Stop:** clicking **Stop → Stop Sandbox** kept the page in place (zero reload, URL stayed `/codewire-dev-e2e/<id>/` with no `?message=environment-stopping`), rendered `0` `[data-sandbox-action-message]` banners before, during (`+92ms`: pill `stopping`, centered `"Stopping…"`), and after live SSE settlement (`+4898ms`: pill `stopped`, `data-graphic="stopped"`, `"Stopped just now · Files saved"`, **Start Sandbox** visible). Navigating directly to `?message=environment-stopping` stripped `?message=` via `history.replaceState` and rendered `0` `"Sandbox stop requested."` banners.
  - **Inventory list Stop and auto-dismiss:** stopping from `/codewire-dev-e2e/` stayed on `/codewire-dev-e2e/` with no redirect banner; `[data-inventory-status]` announced `"Stopping cw-6952-stop-walk-mxg0z16f…"`, auto-dismissed at `+3500ms`, then announced `"cw-6952-stop-walk-mxg0z16f stopped."` on live SSE settlement (`+4726ms`) and auto-dismissed at `+3500ms`. Navigating directly to `/codewire-dev-e2e/?message=environment-stopping` showed `"Sandbox stop requested."` and auto-dismissed to empty within 3.5 s. Zero CSP violations. Note: submitting the shared `dialog[data-inventory-stop-dialog]` left the row's `details.cw-menu` open (`environments.js` only closes `form.closest("details[open]")`), so `refreshRow` waited until the row menu closed.
  - **Teardown:** deleted `8ed7460a-fafa-4b0f-915c-823cafc70da1` by exact ID and verified `activeCount=0` (`baseline=0`).
  - **Not yet observed:** Hibernate, Wake, `prefers-reduced-motion`, 390 px mobile layout, and Production.

## `sandbox-tabs-agent-long-conversations`: Long conversation pagination, context usage, Compact, and truncation notices

- **Entry points:** Tab Home Page → **Running in this Sandbox** (reattaching a session with >20 turns), or an active Agent Chat tab whose context window fills up or produces a >1 MiB reply.
- **States to exercise:**
  - reattaching a session with >20 stored turns (initial page loads the latest 20 turns concurrently and shows `Load earlier messages (N remaining)` at the top of the thread);
  - clicking **Load earlier messages** (fetches `?before=<oldest_message_id>&limit=20`, prepends older turns without jumping the viewport, and hides the button once `remainingCount === 0`, or shows an inline retryable error on failure);
  - viewing an assistant turn whose stored payload hit the 1 MiB cap (`result_truncated: true`), showing `Response truncated at the 1 MiB storage limit.`;
  - observing context usage (`Context 84% · 842k / 1M`) and **Compact** underneath the left edge of the sticky bottom composer, clicking **Compact** to send `/compact`, and watching the live `usage` SSE event drop usage back to neutral tone;
  - scrolling a long thread while verifying the sticky composer stays pinned to the bottom and stays horizontally aligned with the thread cards beside the full-height scrollbar.
- **Driving it:**
  1. Reattach an Agent Chat session with 55 stored turns where Turn #54 has `result_truncated: true` and context usage is at `84%` (`842k / 1M`).
  2. Verify the initial read loads Turns #36–#55, displays `Response truncated at the 1 MiB storage limit.` beneath Turn #54, and shows `Context 84% · 842k / 1M` with `Compact` underneath the left edge of the composer in `warning` tone.
  3. Scroll to the top of the panel, click `Load earlier messages (35 remaining)`, and verify Turns #16–#35 prepend in place while preserving scroll position and updating the button to `Load earlier messages (15 remaining)`.
  4. Click `Compact`, verify `/_actions/agents/control` submits `/compact`, and verify the streamed `usage` event updates the meter to `Context 14% · 142k / 1M` in `neutral` tone.
- **Proof:**
  - `GET /_fragments/agents/{session_id}?before=<id>&limit=<n>` reads up to 100 stored message summaries, slices newest-first pages, and fetches each page's message bodies concurrently;
  - `.cw-agent-panel[data-agent-active="true"]` owns the single vertical scrollbar (`scrollbar-gutter: stable`) with a sticky bottom `.cw-agent-empty` so thread cards and composer align to the exact pixel at desktop and narrow viewports;
  - zero `innerHTML`, zero CSP violations, zero browser polling.
- **Observed:** not yet observed on Dev (observed locally in Chromium against the fixture preview).

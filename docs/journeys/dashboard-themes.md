# Dashboard themes, sidebar toggle alignment, and terminal surface

Codewire's authenticated console defaults to **Slate Cream** (cool obsidian and
grayish-bluish slate surfaces with a lifted sidebar rail, archival cream
headings, buttons and wordmark, cool silver-slate body copy, and cool mist-slate
with deep slate-blue in Light mode) and offers eleven user-selectable palettes
in **Settings → Account → Appearance**:

1. **Slate Cream** (Default)
2. **Enterprise Cream**
3. **Enterprise Teal**
4. **Codewire Classic**
5. **Crisp Slate**
6. **Midnight Indigo**
7. **Forest & Sage**
8. **Blush Rose**
9. **Neon Pulse**
10. **Acid Signal**
11. **Redline**

Every palette ships verified WCAG AA+ Dark and Light variants (`>= 4.5:1`),
applies before first paint via `theme.js` (`data-theme` + `data-palette` in
`localStorage`), and live-syncs the xterm.js terminal palette and edge-to-edge
dark terminal container (`--terminal-bg`, `color-scheme: dark`).

The sidebar's collapse/expand toggle sits in the upper left beside the Codewire
wordmark, centered on the left sidebar icon anchor line (`--cw-sidebar-anchor`)
and optically centered horizontally with the wordmark's lowercase letters.

## Acceptance journey

Run the design fixture suite (`scripts/ci/verify/run-design-fixtures.sh`) and
inspect the dashboard in the local application or `make design-system` at
desktop (1440px) and mobile (390px) widths, in both dark and light modes.

| Step | Expected behavior | Observation |
| --- | --- | --- |
| Open the dashboard with no saved preference | Slate Cream renders by default: cool obsidian canvas, lifted grayish-bluish slate sidebar rail, warm archival cream headings/buttons, cool silver-slate body text in dark mode; cool mist-slate with deep slate-blue accent in light mode | Observed locally in Playwright fixtures (`run-design-fixtures.sh`, 769 passed) and interactive preview; Dev observation pending post-merge delivery |
| Inspect the upper-left sidebar header (expanded and collapsed) | The collapse/expand button sits left of the Codewire wordmark on the vertical icon anchor line, optically centered through the wordmark's lowercase letters, and stays fixed horizontally when collapsed | Observed locally (`ssr-dashboard.anchor-lines.ssr.ts` at 1440px and 390px, vertical lowercase delta <= 1px, collapsed/expanded x delta <= 1px); Dev observation pending post-merge delivery |
| Open Settings → Account → Appearance | Color mode segmented control (`System`, `Light`, `Dark`) and the 11-palette visual card grid (with Slate Cream default and Enterprise Cream retained beside it) render with zero text truncation, no inline styles, and visible keyboard focus | Observed locally (`settings-account.html` & `components.html` design-contract checks at 1440px and 390px in dark & light modes, plus `design-tokens` zero inline styles); Dev observation pending post-merge delivery |
| Select another palette (e.g. Enterprise Cream, Enterprise Teal, Blush Rose, Neon Pulse, Redline) and reload or navigate | The chosen palette and mode apply immediately across the sidebar, settings, and other pages, and persist without a flash of unstyled theme on reload | Observed locally (`ssr-dashboard.design-system.ssr.ts` Settings Appearance persistence test); Dev observation pending post-merge delivery |
| Open a Sandbox Detail workspace in dark and light modes across non-black palettes | The terminal container, padding gutter, viewport, and scrollbar share `--terminal-bg` edge-to-edge with no light/mismatched top or left border, and xterm colors update live on theme switches | Observed locally (`ssr-dashboard.design-system.ssr.ts` terminal surface test + `ssr-dashboard.terminal-renderer.ssr.ts` Tango ANSI & CSP checks); Dev observation pending post-merge delivery |
| Run `python3 scripts/checks/repo_checks.py design-tokens --self-test` and `scripts/ci/verify/run-design-fixtures.sh` | Zero policy violations; all fixtures pass scale, WCAG AA+ contrast, anchor-line, and keyboard-focus checks at 1440px and 390px | Observed locally: `design-tokens --self-test` OK (0 violations in 305 inputs, 77 fixtures), `live-state` OK, `run-design-fixtures.sh` 769/769 passed (550 desktop, 219 mobile, 0 flaky), `cargo test -p codewire-dashboard-web` 875/875 passed |

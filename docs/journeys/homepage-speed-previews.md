# Homepage Speed and Live previews sections

Spec: `packages/codewire-design/README.md`, "Speed panels" and "Live
previews". The public homepage shows how fast a hosted sandbox starts, how a
local VM suspends, hibernates and forks with its memory, and how a published
port becomes an HTTPS preview URL. It is a picture of existing behaviour and
changes none of it: the behaviour itself is proved by
[local-vm-sleep.md](local-vm-sleep.md), the `cw checkpoint` reference and
[preview-environments](../../apps/docs/zola/content/use-cases/preview-environments.md).
The numbers it prints are the measured ones named in the spec.

## speed-01: the three panels explain themselves

- **Entry point:** the homepage, "Start in seconds. Sleep and fork live.",
  between Sessions and Safety.
- **States to exercise:** light and dark themes; 1440, 1024, 1023, 900, 390
  and 320 pixels wide; reduced motion; JavaScript disabled.
- **Driving it:** serve the real homepage with `make web` and open it at each
  width in both themes. Watch the clock run through the ladder once and each drawing reveal once. Turn on reduced motion and reload. Disable JavaScript and reload.

| Step | Expected behavior | Observation |
| --- | --- | --- |
| Watch the Instant startup panel | The bar starts empty and the clock at 0.0 in the signal colour, labelled "Slow motion"; the bar fills at one pace from its left end to its right over about 2.4 seconds, the first segment full as the clock reaches 1.4, the second as it reaches 5.6, the third as it reaches 13.5, each in the signal colour while filling and ink once full, stages not reached dim; then it holds on 13.5 ms, labelled "Warm start · awake from swap", for about 2.6 seconds and starts over empty | not yet observed |
| Watch the Suspend and resume panel | The plot is revealed left to right over nine seconds behind a signal-coloured edge. CPU is noisy while running and flat while suspended or hibernated; memory stays level through the suspended span and drops to the disk row through the hibernated span; the four events above the plot light up as the edge passes their tick | not yet observed |
| Watch the Live forks panel | The `app` line and the checkpoint mark are revealed first, then the three forks branch from the mark; every line ends in a pulsing live mark, and the original keeps going | not yet observed |
| Compare the panels at desktop widths, then narrow the window | The three panels are the same height at 1440 and 1024 and stack from 1023 down; no horizontal scrolling at any width; no clipped label | not yet observed |
| Scroll the section off screen and back | Nothing runs while it is off screen; back on screen the clock and the drawings continue | not yet observed |
| Turn on reduced motion and reload | Nothing moves: the clock reads 13.5, all three segments are filled, both drawings are complete, the live marks do not pulse | not yet observed |
| Disable JavaScript and reload | The same still picture | not yet observed |
| Scroll from the hero to Local + cloud | The rope behind the page lies along the hero, tilts at Sessions, turns a step steeper at each of Speed, Safety, Live previews and Your tools, and stands upright at "Choose where your sandbox runs." | not yet observed |

## previews-01: a port becomes a URL

- **Entry point:** the homepage, "Give your app a preview URL.", between
  Safety and Compatible tools.
- **States to exercise:** the same widths and themes; JavaScript disabled.

| Step | Expected behavior | Observation |
| --- | --- | --- |
| Read the section | One line of copy under the headline; on the left, half the width, a browser window with a tab "Hello from Codewire", back and forward arrows, a lock and `https://web-28b97-acme.cwpreview.sh`, and a page with a nav, the heading "Hello from Codewire.", a placeholder paragraph and a "Count is 3" button; on the right, the other half, a padded terminal with `cw create`, `cw run --detach` and `cw ports` and what each prints, the URL in the accent colour | not yet observed |
| Narrow the window | The browser and the terminal stack at 900 pixels and below; the whole URL shows at 390, and at 320 the bar ends it with an ellipsis; a command longer than the box is cut off at its right edge with no scrollbar | not yet observed |
| Disable JavaScript and reload | The same picture | not yet observed |

- **Gotchas:** the sandbox id, the organization `acme` and the command's
  output are made up; the URL shape is the documented one. The warm starts come
  from the suspend and hibernate measurements and the sleep times from the
  local VM sleep journey; if either is re-measured, this section
  changes with it. Each caption says where its figure was measured and must track
  the documentation.

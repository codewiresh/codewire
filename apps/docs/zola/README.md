# Codewire Zola documentation

This directory is the source of the documentation served by the Rust web
runtime. Zola is a pinned build dependency and is not present in the final
image.

## Trusted local build

Use Zola 0.22.1 only. Before extracting or executing a downloaded archive,
verify it with the checked-in checksum and offline Sigstore bundle:

```bash
apps/docs/zola/tests/verify-zola-release.sh /path/to/zola-v0.22.1-x86_64-unknown-linux-gnu.tar.gz
```

After extracting the verified binary, build through the deterministic wrapper:

```bash
ZOLA_BIN=/path/to/zola apps/docs/zola/build.sh /tmp/codewire-docs
ZOLA_BIN=/path/to/zola apps/docs/zola/tests/verify.sh
```

The wrapper normalizes Zola's nondeterministic Fuse index ordering and emits
the no-trailing-slash link contract consumed by the Rust server. `routes.toml`
is the exact route mount and redirect manifest: one entry per page and per
section landing page, and `tests/verify_site.py` pins the count.

`tests/verify_site.py` also refuses a page whose code fence is malformed: a
closing fence with text after it on the same line, an opening fence that
carries more than a language, or a fence that never closes. Such a fence does
not close its block, and the rest of the page renders as code. A fence
indented four or more spaces, as in a nested list, is not checked.

Pages use YAML front matter (`title`, `description`, `weight`); section
landing pages (`_index.md`) use TOML front matter and render with
`section.html`. The sidebar in `templates/base.html` lists every route by
hand, so adding a page means adding its route, its sidebar entry and the
count in `tests/verify_site.py` and `tests/browser.mjs`. Within a section,
`weight` follows the sidebar order, which is also the order of `llms.txt`.

A page that moves keeps its old URL with `aliases: ["/old/path"]` (relative
to `/docs`). Zola writes a redirect page there from
`templates/internal/alias.html`: a relative meta refresh, since the docs CSP
forbids scripts. `tests/verify_site.py` checks every alias and its target.

After Zola, `build.sh` runs `export_markdown.py`, which writes the
machine-readable documentation from the page sources: every route as
Markdown at its canonical path plus `.md` (`/docs/index.md` for the
overview), `llms.txt` (an index) and `llms-full.txt` (every page in one
file). Internal `@/` links become absolute links to the Markdown copies and
shortcodes become plain Markdown; a shortcode the exporter does not know fails
the build. The Rust server also serves the two text files at `/llms.txt` and
`/llms-full.txt`.

An `agent_prompt` block holds plain setup-prompt text and a copy button in its
upper right. The Markdown export retains the text without the button. Keep
the human commands below the prompt; prompts refer to the same canonical
walkthrough, rather than maintaining a separate set of instructions.

A diagram is a `figure` shortcode: `source` names an SVG in `figures/`, `alt`
is its text alternative, and the body is the caption. The SVG is inlined into
the page and carries only the `fig-` classes from `sass/docs.scss`, with no
colours, `style` attributes or scripts of its own, so it follows the theme and
the CSP. The Markdown copy holds the text alternative and the caption.

`tool_logo(name="rex")` and `tool_logo(name="orca")` show decorative marks on
the existing plugin guides. The Markdown export omits them and retains the
guide's title and setup instructions. Their static artwork matches the shared
design assets; the dashboard asset test checks that parity.

`sdk_example` and `sdk_example_tabs` embed the checked-in SDK examples from
`libs/sdk-examples/` and `crates/codewire/examples/` without copies. Because
Zola's `load_data` stays inside the site root, `stage_sdk_examples.py` stages
the canonical files into the gitignored `.sdk-examples/` directory before
`zola check` and `zola build`, `export_markdown.py` reads the same source files
directly, and `tests/verify_site.py` checks both HTML and Markdown outputs
against those files for zero drift.

The OpenSSF page is the one HTML exception to checked-in-only content: its
shortcode fetches the public Scorecard and Best Practices APIs at build time.
An unavailable API produces a source-linked fallback, never a failed build or a
browser request to OpenSSF. The Markdown copy links to those authoritative
results instead. `tests/verify.sh` disables remote loading for its two
reproducibility builds, then uses the checked-in JSON fixtures to verify the
populated report and the unavailable state. `CODEWIRE_OPENSSF_OFFLINE=1` also
disables remote loading for an offline local build. The snapshot records
`CODEWIRE_BUILD_TIMESTAMP`; `build.sh` sets it from UTC when the caller has not
provided a reproducible-build timestamp.

## Production-equivalent container

The dashboard image uses a digest-pinned Debian build stage, checksum-bound
official Zola archives, no package installation, and a non-root distroless
runtime:

```bash
docker buildx bake --file docker-bake.hcl --pull --load \
  --set 'dashboard.tags=codewire-dashboard:local' dashboard
docker run --rm -p 5173:5173 \
  -e CODEWIRE_PUBLIC_ORIGIN=http://127.0.0.1:5173 \
  codewire-dashboard:local
```

The generated site is mounted at `/docs` using `routes.toml`. The production
image contains only that output and the Rust server, never Zola or a compiler.

## Open Graph cards

Every route has a dedicated `1200x630` JPEG share card under `static/og/`,
indexed by `og-manifest.json` and embedded into `<meta property="og:image">`
and `<meta name="twitter:image">` by `templates/base.html`.

Each filename carries a 10-character SHA-256 content hash derived from
`OG_TEMPLATE_VERSION` and the page's route, section, title, and description
(`og/<slug>.<hash>.jpg`), served with immutable caching. Whenever a page's
title or description changes, or you bump `OG_TEMPLATE_VERSION` in
`generate_og.mjs`, run:

```bash
node apps/docs/zola/generate_og.mjs
```

The generator renders only missing or changed cards (pass `--force` to
re-render all), deletes stale images from `static/og/`, and rewrites
`og-manifest.json` so social crawlers and CDNs pick up the new URL immediately.
`tests/verify_site.py` checks manifest hashes, image dimensions, and stale
files on every build.

## Writing voice

User documentation follows [docs/TONE-OF-VOICE.md](../../../docs/TONE-OF-VOICE.md).
In short:

- **Define it plainly first.** Open each page with a calm, direct sentence
  stating what the feature is and what you can do with it. Put threat models,
  comparisons to laptops or shared containers, and edge cases after the reader
  already has the mental model.
- **Address the reader as "you".** Write in clear second person instead of
  abstract gerunds or internal system nouns.
- **Use concrete artifacts.** Name `.env` files, SSH keys, `port 3000`, Docker,
  and `npm install` rather than vague categories like "sensitive values" or
  "untrusted workloads".
- **Keep overview pages scannable.** Explain each concept once on a landing
  page, and leave hardware ceilings, edge flags, and implementation internals
  for the dedicated topic pages.
- **Avoid unnecessary em dashes.** Prefer periods, commas, colons, or
  parentheses so prose reads plainly and directly.

The browser verification uses the repository's already-locked Playwright
dependency directly. It rejects requests to any host outside the configured
preview origin and writes desktop/mobile evidence only to the selected
temporary directory.

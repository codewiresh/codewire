#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from stage_sdk_examples import CANONICAL_SDK_EXAMPLES, SDK_EXAMPLE_PAGES, read_example_source


CANONICAL_ORIGIN = "https://codewire.sh"
EXPECTED_ROUTE_COUNT = 68


def fail(message: str) -> None:
    raise RuntimeError(message)


def canonical_path(value: str) -> str:
    path = urlparse(value).path.rstrip("/")
    return path or "/docs"


class DocumentParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.canonical: str | None = None
        self.resources: list[tuple[str, str]] = []
        self.links: list[str] = []
        self.ids: set[str] = set()
        self.active_navigation = 0
        self.h1_count = 0
        self.csp: str | None = None
        self.markdown_alternate: str | None = None
        self.refresh: str | None = None
        self.title = ""
        self.in_title = False
        self.share: dict[str, list[str]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if "id" in values:
            self.ids.add(values["id"])
        if tag == "h1":
            self.h1_count += 1
        if tag == "a":
            href = values.get("href")
            if href:
                self.links.append(href)
            if values.get("aria-current") == "page":
                self.active_navigation += 1
        if tag == "link":
            rel = set(values.get("rel", "").split())
            href = values.get("href")
            if "canonical" in rel:
                self.canonical = href
            if "alternate" in rel and values.get("type") == "text/markdown":
                self.markdown_alternate = href
            if href and rel.intersection({"stylesheet", "icon", "apple-touch-icon", "preload", "modulepreload"}):
                self.resources.append((tag, href))
        if tag in {"script", "img", "iframe", "source", "video", "audio"}:
            source = values.get("src")
            if source:
                self.resources.append((tag, source))
        if tag == "meta" and values.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = values.get("content")
        if tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            self.refresh = values.get("content")
        if tag == "meta" and (key := values.get("property") or values.get("name", "")).startswith(("og:", "twitter:")):
            self.share.setdefault(key, []).append(values.get("content", ""))
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data


def parse_document(path: Path) -> tuple[DocumentParser, str]:
    text = path.read_text(encoding="utf-8")
    parser = DocumentParser()
    parser.feed(text)
    return parser, text


def source_documents(content_root: Path) -> set[str]:
    # Every page and every section landing page (`_index.md`) is a route.
    return {
        f"content/{path.relative_to(content_root).as_posix()}"
        for path in content_root.rglob("*.md")
    }


def front_matter(path: Path) -> dict[str, object]:
    # Section landing pages use TOML; pages use flat YAML whose values are
    # scalars, quoted strings or JSON-style lists.
    text = path.read_text(encoding="utf-8")
    if text.startswith("+++\n"):
        return tomllib.loads(text[4 : text.index("\n+++\n", 4)])
    if not text.startswith("---\n"):
        fail(f"missing front matter in {path}")
    values: dict[str, object] = {}
    for line in text[4 : text.index("\n---\n", 4)].splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("["):
            values[key.strip()] = json.loads(value)
        elif len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            values[key.strip()] = value[1:-1]
        else:
            values[key.strip()] = value
    return values


def markdown_path(canonical: str) -> str:
    return "/docs/index.md" if canonical == "/docs" else f"{canonical}.md"


def route_aliases(site_root: Path, routes: list[dict[str, str]]) -> dict[str, str]:
    """Every old URL a page keeps, mapped to the page's canonical path."""
    canonical_routes = {route["canonical"] for route in routes}
    aliases: dict[str, str] = {}
    for route in routes:
        for alias in front_matter(site_root / route["source"]).get("aliases", []):
            old = "/docs" + "/" + str(alias).strip("/")
            if old in canonical_routes or old in aliases:
                fail(f"alias {alias} of {route['source']} collides with a route or another alias")
            aliases[old] = route["canonical"]
    return aliases


def verify_routes(site_root: Path, output_root: Path) -> tuple[list[dict[str, str]], dict[str, DocumentParser]]:
    manifest = tomllib.loads((site_root / "routes.toml").read_text(encoding="utf-8"))
    og_manifest = json.loads((site_root / "og-manifest.json").read_text(encoding="utf-8"))
    og_cards: dict[str, dict[str, str]] = og_manifest.get("cards", {})
    routes = manifest.get("routes", [])
    if manifest.get("schema") != 1 or manifest.get("base_path") != "/docs":
        fail("route manifest schema/base_path is invalid")
    if len(routes) != EXPECTED_ROUTE_COUNT:
        fail(f"expected {EXPECTED_ROUTE_COUNT} routes, found {len(routes)}")

    canonical_routes = {route["canonical"] for route in routes}
    if len(canonical_routes) != EXPECTED_ROUTE_COUNT:
        fail("route manifest contains duplicate canonical paths")
    if any(not route.startswith("/docs") or route.endswith("/") for route in canonical_routes):
        fail("canonical documentation paths must begin with /docs and omit trailing slashes")

    redirects = {route["redirect_from"] for route in routes}
    if len(redirects) != EXPECTED_ROUTE_COUNT:
        fail("route manifest contains duplicate trailing-slash redirects")
    for route in routes:
        if route["redirect_from"] != f'{route["canonical"]}/':
            fail(f"redirect does not map directly to canonical route: {route['canonical']}")

    manifest_sources = {route["source"] for route in routes}
    actual_sources = source_documents(site_root / "content")
    if manifest_sources != actual_sources:
        fail(f"route/source mismatch: missing={sorted(actual_sources - manifest_sources)} extra={sorted(manifest_sources - actual_sources)}")

    aliases = route_aliases(site_root, routes)
    alias_outputs = {f'{old.removeprefix("/docs/")}/index.html': target for old, target in aliases.items()}
    expected_outputs = {route["output"] for route in routes} | set(alias_outputs)
    actual_outputs = {
        path.relative_to(output_root).as_posix()
        for path in output_root.rglob("index.html")
    }
    if expected_outputs != actual_outputs:
        fail(f"rendered route mismatch: missing={sorted(expected_outputs - actual_outputs)} extra={sorted(actual_outputs - expected_outputs)}")

    for output, target in alias_outputs.items():
        parser, _ = parse_document(output_root / output)
        if parser.refresh != f"0; url={target}":
            fail(f"alias page {output} does not redirect to {target}: {parser.refresh!r}")
        if parser.canonical != f"{CANONICAL_ORIGIN}{target}":
            fail(f"alias page {output} names the wrong canonical URL: {parser.canonical!r}")
        if not parser.csp or "default-src 'none'" not in parser.csp:
            fail(f"alias page {output} is missing its script-free CSP")

    parsed: dict[str, DocumentParser] = {}
    combined_html = ""
    for route in routes:
        output = output_root / route["output"]
        parser, html = parse_document(output)
        combined_html += html
        expected_canonical = f'{CANONICAL_ORIGIN}{route["canonical"]}'
        if parser.canonical != expected_canonical:
            fail(f"wrong canonical URL in {route['output']}: {parser.canonical!r}")
        if parser.h1_count != 1:
            fail(f"expected one h1 in {route['output']}, found {parser.h1_count}")
        if parser.active_navigation != 1:
            fail(f"expected one active navigation item in {route['output']}, found {parser.active_navigation}")
        if (
            not parser.csp
            or "default-src 'self'" not in parser.csp
            or "font-src 'self'" not in parser.csp
            or "connect-src 'self'" not in parser.csp
        ):
            fail(f"missing restrictive CSP in {route['output']}")
        # A link to any docs page, shared on iMessage, LinkedIn, X or Slack,
        # shows that page's own title, description, URL and single content-hashed
        # Open Graph card (a second og:image causes iMessage to render a 2-up
        # gallery collage).
        og_card = og_cards.get(route["canonical"])
        if not og_card:
            fail(f"missing og-manifest.json entry for {route['canonical']}")
        share_image = f'{CANONICAL_ORIGIN}/docs/{og_card["file"]}'
        description = parser.share.get("og:description", [""])[0]
        share_expected = {
            "og:type": ["website"],
            "og:site_name": ["Codewire"],
            "og:title": [parser.title],
            "og:url": [expected_canonical],
            "og:image": [share_image],
            "og:image:type": ["image/jpeg"],
            "og:image:width": ["1200"],
            "og:image:height": ["630"],
            "og:image:alt": [parser.title],
            "twitter:card": ["summary_large_image"],
            "twitter:title": [parser.title],
            "twitter:description": [description],
            "twitter:image": [share_image],
            "twitter:image:alt": [parser.title],
        }
        for key, values in share_expected.items():
            if parser.share.get(key) != values:
                fail(f"wrong {key} in {route['output']}: {parser.share.get(key)!r}")
        if not parser.title or not description:
            fail(f"missing title or og:description in {route['output']}")
        if parser.markdown_alternate != markdown_path(route["canonical"]):
            fail(f"wrong Markdown alternate in {route['output']}: {parser.markdown_alternate!r}")
        for tag, resource in parser.resources:
            parsed_resource = urlparse(resource)
            if parsed_resource.scheme and f"{parsed_resource.scheme}://{parsed_resource.netloc}" != CANONICAL_ORIGIN:
                fail(f"external browser resource in {route['output']}: {tag} {resource}")
            if not parsed_resource.scheme and not resource.startswith(("/docs/", "data:")):
                fail(f"resource escapes the documentation origin in {route['output']}: {resource}")
            if not parsed_resource.scheme and parsed_resource.path.startswith("/docs/"):
                rel_asset = parsed_resource.path.removeprefix("/docs/")
                if not (output_root / rel_asset).is_file():
                    fail(f"missing built resource in {route['output']}: {tag} {resource}")
        parsed[route["canonical"]] = parser

    if "docs-card-grid" not in combined_html or "docs-aside" not in combined_html:
        fail("shortcode output is missing from rendered documentation")
    if re.search(r"<(?:Aside|CardGrid|LinkCard)\b|@astrojs/starlight", combined_html):
        fail("Astro/Starlight markup leaked into rendered documentation")

    for route, parser in parsed.items():
        for href in parser.links:
            parsed_href = urlparse(href)
            if href.startswith("#"):
                if href[1:] and href[1:] not in parser.ids:
                    fail(f"missing local anchor {href} on {route}")
                continue
            if parsed_href.scheme and parsed_href.netloc != "codewire.sh":
                continue
            if parsed_href.path.startswith("/docs"):
                if parsed_href.path.endswith("/"):
                    fail(f"trailing-slash internal documentation link on {route}: {href}")
                target = canonical_path(parsed_href.path)
                if target not in canonical_routes:
                    if (output_root / target.removeprefix("/docs/")).is_file():
                        continue
                    fail(f"broken internal documentation link on {route}: {href}")
                if parsed_href.fragment and parsed_href.fragment not in parsed[target].ids:
                    fail(f"broken internal documentation anchor on {route}: {href}")

    stylesheet = (output_root / "docs.css").read_text(encoding="utf-8")
    font_faces = re.findall(r"@font-face\{[^}]*\}", stylesheet)
    if len(font_faces) != 1 or "/assets/codewire/fonts/geist-mono-1.9.0.woff2" not in font_faces[0]:
        fail(f"docs.css must keep the single same-origin Geist Mono @font-face, found {font_faces!r}")

    return routes, parsed


class CodeBlockCollector(HTMLParser):
    """Collect plain text inside every `<pre><code>` block of a rendered page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_pre = False
        self.in_code = False
        self.current: list[str] = []
        self.blocks: list[tuple[str, str]] = []
        self.lang = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre":
            self.in_pre = True
        elif tag == "code" and self.in_pre:
            self.in_code = True
            self.current = []
            self.lang = dict(attrs).get("data-lang") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self.in_code:
            self.blocks.append((self.lang, "".join(self.current)))
            self.in_code = False
            self.current = []
            self.lang = ""
        elif tag == "pre":
            self.in_pre = False

    def handle_data(self, data: str) -> None:
        if self.in_code:
            self.current.append(data)


def verify_sdk_examples(site_root: Path, output_root: Path) -> None:
    """Every canonical SDK example is embedded directly with zero drift."""
    llms_full = (output_root / "llms-full.txt").read_text(encoding="utf-8")
    page_cache: dict[str, tuple[str, list[tuple[str, str]], str]] = {}

    def load_page(page_slug: str) -> tuple[str, list[tuple[str, str]], str]:
        if page_slug not in page_cache:
            page_source = (site_root / f"content/{page_slug}.md").read_text(encoding="utf-8")
            page_html = (output_root / f"{page_slug}/index.html").read_text(encoding="utf-8")
            page_markdown = (output_root / f"{page_slug}.md").read_text(encoding="utf-8")
            collector = CodeBlockCollector()
            collector.feed(page_html)
            rendered_blocks = [(lang, text.rstrip()) for lang, text in collector.blocks]
            page_cache[page_slug] = (page_source, rendered_blocks, page_markdown)
        return page_cache[page_slug]

    for relative_path, expected_lang in CANONICAL_SDK_EXAMPLES:
        page_slug = SDK_EXAMPLE_PAGES.get(relative_path, "reference/sdks")
        page_source, rendered_blocks, page_markdown = load_page(page_slug)
        if f'"{relative_path}"' not in page_source:
            fail(f"content/{page_slug}.md does not embed canonical SDK example {relative_path}")
        expected_code = read_example_source(site_root, relative_path).rstrip()
        if (expected_lang, expected_code) not in rendered_blocks:
            fail(
                f"rendered {page_slug}/index.html drifted from {relative_path} "
                f"(expected highlighted {expected_lang!r} code block)"
            )
        if expected_code not in page_markdown:
            fail(f"exported {page_slug}.md drifted from {relative_path}")
        if expected_code not in llms_full:
            fail(f"exported llms-full.txt drifted from {relative_path}")


def verify_markdown(routes: list[dict[str, str]], site_root: Path, output_root: Path) -> None:
    markdown_urls = {f"{CANONICAL_ORIGIN}{markdown_path(route['canonical'])}" for route in routes}
    linked_markdown = re.compile(r"\]\((?P<url>https://codewire\.sh/docs[^)#\s]*)")
    full = (output_root / "llms-full.txt").read_text(encoding="utf-8")
    index = (output_root / "llms.txt").read_text(encoding="utf-8")
    for route in routes:
        path = output_root / markdown_path(route["canonical"]).removeprefix("/docs/")
        if not path.is_file():
            fail(f"missing Markdown copy of {route['canonical']}")
        text = path.read_text(encoding="utf-8")
        title = front_matter(site_root / route["source"])["title"]
        if not text.startswith(f"# {title}\n"):
            fail(f"Markdown copy of {route['canonical']} does not start with its title")
        source_line = f"\nSource: {CANONICAL_ORIGIN}{route['canonical']}\n"
        if source_line not in text:
            fail(f"Markdown copy of {route['canonical']} has no Source line")
        if full.count(source_line) != 1:
            fail(f"llms-full.txt does not hold {route['canonical']} exactly once")
        url = f"{CANONICAL_ORIGIN}{markdown_path(route['canonical'])}"
        if index.count(f"]({url})") != 1:
            fail(f"llms.txt does not list {url} exactly once")
        for leftover in ("](@/", "{{", "{%"):
            if leftover in text:
                fail(f"unconverted Zola syntax {leftover!r} in the Markdown copy of {route['canonical']}")
        for match in linked_markdown.finditer(text):
            target = match.group("url")
            if target not in markdown_urls and not (output_root / urlparse(target).path.removeprefix("/docs/")).is_file():
                fail(f"broken link {target} in the Markdown copy of {route['canonical']}")


def verify_search(routes: list[dict[str, str]], site_root: Path, output_root: Path) -> None:
    index_path = output_root / "search_index.en.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if len(index) != EXPECTED_ROUTE_COUNT:
        fail(f"expected {EXPECTED_ROUTE_COUNT} search entries, found {len(index)}")
    indexed_routes = [canonical_path(entry["url"]) for entry in index]
    expected_routes = {route["canonical"] for route in routes}
    if set(indexed_routes) != expected_routes or len(set(indexed_routes)) != len(indexed_routes):
        fail("search index does not map one-to-one to the route manifest")
    for entry in index:
        if not all(entry.get(field) for field in ("title", "description", "body", "path")):
            fail(f"search entry is missing required local fields: {entry.get('url')}")
        if urlparse(entry["url"]).netloc != "codewire.sh":
            fail(f"search entry escapes canonical origin: {entry['url']}")
        if urlparse(entry["url"]).path.endswith("/"):
            fail(f"search entry uses a trailing-slash URL: {entry['url']}")

    search_script = (site_root / "static/search.js").read_text(encoding="utf-8")
    forbidden = ("innerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "http://", "https://", "unpkg", "jsdelivr")
    for token in forbidden:
        if token in search_script:
            fail(f"unsafe or external search implementation token: {token}")
    for required in ("textContent", "replaceChildren", "aria-activedescendant", "ArrowDown", "ArrowUp", "credentials: \"same-origin\""):
        if required not in search_script:
            fail(f"search accessibility/safety behavior missing: {required}")


def verify_sitemap(routes: list[dict[str, str]], output_root: Path) -> None:
    root = ElementTree.parse(output_root / "sitemap.xml").getroot()
    locations = {
        element.text
        for element in root.findall("{http://www.sitemaps.org/schemas/sitemap/0.9}url/{http://www.sitemaps.org/schemas/sitemap/0.9}loc")
    }
    expected = {f'{CANONICAL_ORIGIN}{route["canonical"]}' for route in routes}
    if locations != expected:
        fail("sitemap URLs do not exactly match the no-trailing-slash route manifest")


def verify_supply_chain(site_root: Path) -> None:
    docs_root = site_root.parent
    dockerfile_path = site_root.parent.parent / "dashboard" / "Dockerfile"
    dockerfile = dockerfile_path.read_text(encoding="utf-8")
    checksums = (site_root / "tests/provenance/zola-v0.22.1.sha256").read_text(encoding="utf-8")
    required_digests = {
        "0ca09aa40376aaa9ddfb512ff9ad963262ef95edb0d0f2d5ec6961b6f5cf22ef",
        "8af437ec6352f33ccd24d7a1cfcb54a3db95d3ce376dc69525b4ef3fb6b8c1d1",
    }
    if "debian:bookworm-slim@sha256:" not in dockerfile:
        fail("Zola dev container base image is not digest-pinned")
    if "ADD --checksum=sha256:" not in dockerfile or "apt-get" in dockerfile:
        fail("Zola dev container must verify remote ADD and avoid mutable package installation")
    if not required_digests.issubset(set(re.findall(r"[0-9a-f]{64}", dockerfile))):
        fail("Zola dev container is missing an approved release digest")
    if not required_digests.issubset(set(re.findall(r"[0-9a-f]{64}", checksums))):
        fail("Zola checksum inventory is incomplete")
    for digest in required_digests:
        bundle = site_root / f"tests/provenance/sha256-{digest}.jsonl"
        if not bundle.is_file() or bundle.stat().st_size < 1000:
            fail(f"checked-in Sigstore bundle is missing: {digest}")
    license_path = site_root / "tests/provenance/ZOLA-LICENSE-EUPL-1.2.txt"
    if hashlib.sha256(license_path.read_bytes()).hexdigest() != "6fc9e709ccbfe0d77fbffa2427a983282be2eb88e47b1cdb49f21a83b4d1e665":
        fail("Zola release license is missing or changed")
    for theme, digest in (
        ("dark", "fb6bfef1747cf20d61d5beef4eb3a65992abbb3cff35a6b71c53c182df7e3341"),
        ("light", "5cefe4954cda1947c74d407fe9f1bf5ce2748fd37236dfbff702c8a19925d80a"),
    ):
        highlighting = site_root / f"static/giallo-{theme}.css"
        if hashlib.sha256(highlighting.read_bytes()).hexdigest() != digest:
            fail(f"generated github-{theme} syntax theme is missing or changed")
    if "/usr/share/licenses/zola/LICENSE" not in dockerfile:
        fail("Zola dev container does not retain the verified release license")

    prohibited = re.compile(r"unpkg|jsdelivr|fonts\.googleapis|cdn\.jsdelivr|\bnpx\b|\bbunx\b|\bbun\s+x\b", re.IGNORECASE)
    raster_magic = {
        ".jpg": b"\xff\xd8\xff",
        ".jpeg": b"\xff\xd8\xff",
        ".png": b"\x89PNG\r\n\x1a\n",
    }
    scanned_paths = [site_root / "config.toml", site_root / "routes.toml", dockerfile_path]
    for directory in ("content", "templates", "sass", "static"):
        scanned_paths.extend(path for path in (site_root / directory).rglob("*") if path.is_file())
    for path in scanned_paths:
        raw = path.read_bytes()
        # Compressed raster bitstreams (such as generated OG card JPEGs) randomly
        # contain short ASCII tokens like `NPx` and cannot load external assets or
        # invoke dynamic runners. Skip only after the magic header confirms the format.
        magic = raster_magic.get(path.suffix.lower())
        if magic is not None and raw.startswith(magic):
            continue
        text = raw.decode("utf-8", errors="surrogateescape")
        if prohibited.search(text):
            fail(f"prohibited external dependency or dynamic runner in {path.relative_to(site_root)}")


FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
FENCE_LANGUAGE = re.compile(r"[A-Za-z0-9_+.#,=:-]*")


def code_fence_faults(text: str) -> list[tuple[int, str]]:
    """The lines of a Markdown page where a code fence is malformed.

    A closing fence followed by text on its own line does not close the
    block, so the rest of the page renders as code (#4698). An opening fence
    may carry only a language, and every fence must close.
    """
    faults: list[tuple[int, str]] = []
    opened: tuple[str, int, int] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if not match:
            continue
        marker, rest = match.group(1), match.group(2).strip()
        if opened is None:
            if not FENCE_LANGUAGE.fullmatch(rest):
                faults.append((number, "an opening code fence carries more than a language"))
            opened = (marker[0], len(marker), number)
        elif marker[0] == opened[0] and len(marker) >= opened[1]:
            if rest:
                faults.append((number, "text follows a closing code fence on its line"))
            opened = None
    if opened is not None:
        faults.append((opened[2], "a code fence never closes"))
    return faults


def verify_code_fences(site_root: Path) -> None:
    for path in sorted((site_root / "content").rglob("*.md")):
        for number, fault in code_fence_faults(path.read_text()):
            fail(f"{path.relative_to(site_root).as_posix()}:{number}: {fault}")


def verify_updated_dates(routes: list[dict[str, str]], site_root: Path) -> None:
    """Every page names when it last changed, and the date is never older than its last edit.

    The edit is the page's last commit, unless that commit is a squash merge:
    `scripts/dev/merge-pr.sh` squashes with a `Reviewed-on: #N` trailer and
    both its dates are the merge's, so a page written one day and merged the
    next would look stale although nothing changed (#4632). A squash merge
    carries no edit date, so such a page is not compared; the edit's own
    commit is, wherever the change still has it (its branch, before merge).
    """
    for route in routes:
        source = route["source"]
        if source.endswith("_index.md"):
            continue
        updated = str(front_matter(site_root / source).get("updated", ""))
        try:
            stated = date.fromisoformat(updated)
        except ValueError:
            fail(f"{source} needs `updated: YYYY-MM-DD` in its front matter")
        # Outside a Git checkout (an image build) there is no history to compare with.
        result = subprocess.run(
            ["git", "log", "-1", "--format=%cs%x00%(trailers:key=Reviewed-on,valueonly)", "--", source],
            cwd=site_root, capture_output=True, text=True, check=False,
        )
        committed, _, reviewed_on = result.stdout.strip().partition("\0")
        if result.returncode != 0 or not committed or reviewed_on.strip():
            continue
        if stated < date.fromisoformat(committed):
            fail(f"{source} says updated {updated} but last changed {committed}; update the date")


def verify_changed_dates(site_root: Path, base: str) -> int:
    """Every page a change touches is dated no earlier than that change.

    A pull request is compared with where it left `base`. For each page it
    changes, the stated date may not be older than the author date of the
    pull request's latest commit to it; a rebase keeps author dates. This runs
    outside the image build, which has no history for
    `verify_updated_dates` to compare with.
    """
    def git(*args: str) -> str:
        result = subprocess.run(["git", *args], cwd=site_root, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            fail(f"git {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    # A checkout too shallow to hold the merge base fails here, never skips.
    merge_base = git("merge-base", base, "HEAD")
    manifest = tomllib.loads((site_root / "routes.toml").read_text(encoding="utf-8"))
    sources = {route["source"] for route in manifest.get("routes", []) if not route["source"].endswith("_index.md")}
    changed = set(git("diff", "--relative", "--name-only", f"{merge_base}..HEAD", "--", "content").splitlines())
    checked = sorted(changed & sources)
    for source in checked:
        updated = str(front_matter(site_root / source).get("updated", ""))
        try:
            stated = date.fromisoformat(updated)
        except ValueError:
            fail(f"{source} needs `updated: YYYY-MM-DD` in its front matter")
        authored = git("log", "-1", "--format=%as", f"{merge_base}..HEAD", "--", source)
        if authored and stated < date.fromisoformat(authored):
            fail(f"{source} says updated {updated} but this change last edited it on {authored}; update the date")
    return len(checked)


def og_slug(canonical: str) -> str:
    return "index" if canonical == "/docs" else canonical.removeprefix("/docs/").replace("/", "-")


def jpeg_dimensions(data: bytes) -> tuple[int, int]:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        fail("OG card is not a valid JPEG")
    pos = 2
    while pos + 4 <= len(data):
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(data):
            break
        length = int.from_bytes(data[pos : pos + 2], "big")
        if length < 2 or pos + length > len(data):
            break
        if marker in {0xC0, 0xC1, 0xC2, 0xC3} and length >= 7:
            height = int.from_bytes(data[pos + 3 : pos + 5], "big")
            width = int.from_bytes(data[pos + 5 : pos + 7], "big")
            return width, height
        pos += length
    fail("could not parse JPEG dimensions from OG card")


def verify_og_cards(site_root: Path, output_root: Path, routes: list[dict[str, str]]) -> None:
    manifest_path = site_root / "og-manifest.json"
    if not manifest_path.is_file():
        fail("missing og-manifest.json; run: node apps/docs/zola/generate_og.mjs")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != 1 or manifest.get("width") != 1200 or manifest.get("height") != 630:
        fail("og-manifest.json schema or dimensions are invalid")

    gen_source = (site_root / "generate_og.mjs").read_text(encoding="utf-8")
    version_match = re.search(r"export const OG_TEMPLATE_VERSION = (\d+);", gen_source)
    if not version_match:
        fail("could not read OG_TEMPLATE_VERSION from generate_og.mjs")
    template_version = int(version_match.group(1))
    if manifest.get("template_version") != template_version:
        fail(
            f"og-manifest.json template_version is {manifest.get('template_version')} "
            f"but generate_og.mjs is {template_version}; run: node apps/docs/zola/generate_og.mjs"
        )

    cards = manifest.get("cards", {})
    expected_canonicals = {route["canonical"] for route in routes}
    if set(cards) != expected_canonicals:
        fail(
            f"og-manifest.json routes out of sync: missing={sorted(expected_canonicals - set(cards))} "
            f"extra={sorted(set(cards) - expected_canonicals)}; run: node apps/docs/zola/generate_og.mjs"
        )

    og_static_dir = site_root / "static/og"
    if not og_static_dir.is_dir():
        fail("missing static/og directory; run: node apps/docs/zola/generate_og.mjs")

    expected_files: set[str] = set()
    for route in routes:
        canonical = route["canonical"]
        fm = front_matter(site_root / route["source"])
        title = str(fm.get("title") or "Codewire documentation").strip()
        description = str(fm.get("description") or "Codewire documentation").strip()
        payload = json.dumps(
            {
                "canonical": canonical,
                "description": description,
                "template_version": template_version,
                "title": title,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]
        expected_rel = f"og/{og_slug(canonical)}.{expected_hash}.jpg"
        card = cards[canonical]
        if card.get("hash") != expected_hash or card.get("file") != expected_rel:
            fail(
                f"OG card for {canonical} is stale (manifest has {card.get('file')!r}, "
                f"expected {expected_rel!r}); run: node apps/docs/zola/generate_og.mjs"
            )
        expected_files.add(Path(expected_rel).name)
        static_file = site_root / "static" / expected_rel
        built_file = output_root / expected_rel
        if not static_file.is_file():
            fail(f"missing generated OG card {static_file}; run: node apps/docs/zola/generate_og.mjs")
        if not built_file.is_file():
            fail(f"built docs output is missing {built_file}")
        dims = jpeg_dimensions(static_file.read_bytes())
        if dims != (1200, 630):
            fail(f"OG card {expected_rel} has dimensions {dims}, expected (1200, 630)")

    actual_files = {p.name for p in og_static_dir.iterdir() if p.is_file()}
    stale_files = sorted(actual_files - expected_files)
    if stale_files:
        fail(
            f"stale/orphan OG cards in static/og: {stale_files}; "
            "run: node apps/docs/zola/generate_og.mjs"
        )


def verify_brand_logo(output_root: Path, parsed: dict[str, DocumentParser]) -> None:
    """Ensure the docs brand wordmark and any <img>-loaded SVGs are visible in both themes.

    External SVGs loaded via <img> do not inherit CSS `color` from the host
    document; `currentColor` evaluates to black (#000000), which disappears on
    the dark header and inverts to white on the light header.
    """
    wordmark_path = output_root / "codewire-wordmark.svg"
    if not wordmark_path.is_file():
        fail("built docs output is missing codewire-wordmark.svg")
    wordmark_svg = wordmark_path.read_text(encoding="utf-8")
    if "currentColor" in wordmark_svg:
        fail("codewire-wordmark.svg must not use currentColor when loaded via <img>")
    if 'stroke="#FFFFFF"' not in wordmark_svg or 'fill="#FFFFFF"' not in wordmark_svg:
        fail("codewire-wordmark.svg must use explicit #FFFFFF stroke and fill for dark/light theme parity")

    checked_svg_imgs: set[str] = set()
    for route, parser in parsed.items():
        img_paths = [
            urlparse(resource).path
            for tag, resource in parser.resources
            if tag == "img" and not resource.startswith("data:")
        ]
        if "/docs/codewire-wordmark.svg" not in img_paths:
            fail(f"docs page {route} is missing the /docs/codewire-wordmark.svg header logo")
        for img_path in img_paths:
            if img_path.startswith("/docs/") and img_path.endswith(".svg") and img_path not in checked_svg_imgs:
                checked_svg_imgs.add(img_path)
                asset = output_root / img_path.removeprefix("/docs/")
                if not asset.is_file():
                    fail(f"missing built SVG image asset {img_path} referenced on {route}")
                if "currentColor" in asset.read_text(encoding="utf-8"):
                    fail(f"<img>-referenced SVG {img_path} uses currentColor, which resolves to black in external images")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--site-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--dates-since",
        metavar="BASE",
        help="check only that the pages changed since BASE are dated no earlier than their change",
    )
    args = parser.parse_args()
    site_root = args.site_root.resolve()
    if args.dates_since:
        checked = verify_changed_dates(site_root, args.dates_since)
        print(f"verified the updated date of {checked} changed pages")
        return 0
    if args.output is None:
        parser.error("--output is required unless --dates-since is given")
    output_root = args.output.resolve()

    verify_code_fences(site_root)
    routes, parsed = verify_routes(site_root, output_root)
    verify_brand_logo(output_root, parsed)
    verify_og_cards(site_root, output_root, routes)
    verify_markdown(routes, site_root, output_root)
    verify_sdk_examples(site_root, output_root)
    verify_search(routes, site_root, output_root)
    verify_sitemap(routes, output_root)
    verify_updated_dates(routes, site_root)
    verify_supply_chain(site_root)

    digest = hashlib.sha256((site_root / "routes.toml").read_bytes()).hexdigest()
    print(f"verified {len(routes)} routes; route-manifest-sha256={digest}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as error:
        print(f"verification failed: {error}", file=sys.stderr)
        raise SystemExit(1)

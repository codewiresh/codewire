#!/usr/bin/env python3
"""Write the machine-readable documentation next to the rendered site.

Every route in routes.toml gets a Markdown copy at its canonical path plus
`.md` (`/docs` itself is `/docs/index.md`). `llms.txt` indexes them and
`llms-full.txt` holds every page in one file. Pages are read from their
sources, with Zola's internal links made absolute and its shortcodes turned
into plain Markdown, so the output depends only on the checked-in content.
"""
from __future__ import annotations

import argparse
import ast
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from stage_sdk_examples import read_example_source


CANONICAL_ORIGIN = "https://codewire.sh"

CARD_GRID = re.compile(r"\{\{\s*card_grid\((?P<args>.*?)\)\s*\}\}", re.DOTALL)
SDK_EXAMPLE = re.compile(r"\{\{\s*sdk_example\((?P<args>.*?)\)\s*\}\}", re.DOTALL)
SDK_EXAMPLE_TABS = re.compile(r"\{\{\s*sdk_example_tabs\((?P<args>.*?)\)\s*\}\}", re.DOTALL)
ASIDE = re.compile(r'\{%\s*aside\(kind="(?P<kind>\w+)"\)\s*%\}(?P<body>.*?)\{%\s*end\s*%\}', re.DOTALL)
DETAILS = re.compile(
    r'\{%\s*details\(title="(?P<title>[^"]*)"(?:,\s*open=(?:true|false))?\)\s*%\}(?P<body>.*?)\{%\s*end\s*%\}',
    re.DOTALL,
)
TABS = re.compile(r'\{%\s*tabs\(labels=(?P<labels>\[.*?\])\)\s*%\}(?P<body>.*?)\{%\s*end\s*%\}', re.DOTALL)
FIGURE = re.compile(
    r'\{%\s*figure\(source="(?P<source>[\w-]+)",\s*alt="(?P<alt>[^"]*)"\)\s*%\}(?P<body>.*?)\{%\s*end\s*%\}',
    re.DOTALL,
)
INTERNAL_LINK = re.compile(r"\]\(@/(?P<source>[^)#\s]+\.md)(?P<fragment>#[^)\s]*)?\)")
DOCS_LINK = re.compile(r"\]\((?P<path>/docs(?:/[^)#\s]*)?)(?P<fragment>#[^)\s]*)?\)")


@dataclass(frozen=True)
class Page:
    source: str
    canonical: str
    title: str
    description: str
    weight: int
    body: str

    @property
    def markdown_path(self) -> str:
        return markdown_path(self.canonical)

    @property
    def section(self) -> str:
        parts = self.source.removeprefix("content/").split("/")
        return parts[0] if len(parts) > 1 else ""

    @property
    def is_section_index(self) -> bool:
        return self.source.endswith("/_index.md") or self.source == "content/_index.md"


def markdown_path(canonical: str) -> str:
    return "/docs/index.md" if canonical == "/docs" else f"{canonical}.md"


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def split_front_matter(text: str, source: str) -> tuple[dict[str, object], str]:
    if text.startswith("+++\n"):
        end = text.index("\n+++\n", 4)
        return tomllib.loads(text[4:end]), text[end + 5 :]
    if text.startswith("---\n"):
        end = text.index("\n---\n", 4)
        values: dict[str, object] = {}
        for line in text[4:end].splitlines():
            key, separator, value = line.partition(":")
            if not separator:
                raise ValueError(f"unsupported front matter line in {source}: {line!r}")
            values[key.strip()] = unquote(value)
        return values, text[end + 5 :]
    raise ValueError(f"{source} has no front matter")


def parse_call_kwargs(name: str, args: str) -> dict[str, object]:
    call = ast.parse(f"{name}({args})", mode="eval").body
    assert isinstance(call, ast.Call)
    return {str(keyword.arg): ast.literal_eval(keyword.value) for keyword in call.keywords}


def fenced_code(code: str, syntax: str) -> str:
    content = code.rstrip()
    fence = "````" if "```" in content else "```"
    return f"{fence}{syntax}\n{content}\n{fence}"


def card_grid(match: re.Match[str]) -> str:
    arguments = parse_call_kwargs("card_grid", match.group("args"))
    rows = zip(arguments["titles"], arguments["hrefs"], arguments["descriptions"], strict=True)
    return "\n".join(f"- [{title}]({href}): {description}" for title, href, description in rows)


def sdk_example(site_root: Path, match: re.Match[str]) -> str:
    arguments = parse_call_kwargs("sdk_example", match.group("args"))
    code = read_example_source(site_root, str(arguments["file"]))
    return fenced_code(code, str(arguments["syntax"]))


def sdk_example_tabs(site_root: Path, match: re.Match[str]) -> str:
    arguments = parse_call_kwargs("sdk_example_tabs", match.group("args"))
    labels = list(arguments["labels"])
    files = list(arguments["files"])
    syntaxes = list(arguments["syntaxes"])
    if not (len(labels) == len(files) == len(syntaxes)):
        raise ValueError("sdk_example_tabs labels, files, and syntaxes must have equal length")
    sections = []
    for label, relative_path, syntax in zip(labels, files, syntaxes, strict=True):
        code = read_example_source(site_root, str(relative_path))
        sections.append(f"#### {label}\n\n{fenced_code(code, str(syntax))}")
    return "\n\n".join(sections)


def aside(match: re.Match[str]) -> str:
    lines = [line.strip() for line in match.group("body").strip().splitlines()]
    text = " ".join(line for line in lines if line)
    return f"> **{match.group('kind').capitalize()}:** {text}"


def details(match: re.Match[str]) -> str:
    title = match.group("title").strip()
    body = match.group("body").strip()
    return f"### {title}\n\n{body}"


def tabs(match: re.Match[str]) -> str:
    labels = ast.literal_eval(match.group("labels"))
    panels = [panel.strip() for panel in match.group("body").split("<!-- tab -->")]
    if len(labels) != len(panels):
        raise ValueError(f"tabs shortcode has {len(labels)} labels but {len(panels)} panels")
    return "\n\n".join(f"#### {label}\n\n{panel}" for label, panel in zip(labels, panels, strict=True))


def figure(match: re.Match[str]) -> str:
    # A drawing has no Markdown form: its text alternative and its caption
    # stand in for it.
    lines = [line.strip() for line in match.group("body").strip().splitlines()]
    caption = " ".join(line for line in lines if line)
    return f"> **Figure:** {match.group('alt').strip()} {caption}"


def convert(body: str, canonical_by_source: dict[str, str], routes: set[str], site_root: Path | None = None) -> str:
    body = re.sub(r'\{\{\s*tool_logo\(name="(?:rex|orca)"\)\s*\}\}', "", body)
    body = re.sub(
        r"\{%\s*agent_prompt\(\)\s*%\}(.*?)\{%\s*end\s*%\}",
        lambda match: match.group(1).strip(),
        body,
        flags=re.DOTALL,
    )
    body = CARD_GRID.sub(card_grid, body)
    if site_root is not None:
        body = SDK_EXAMPLE.sub(lambda match: sdk_example(site_root, match), body)
        body = SDK_EXAMPLE_TABS.sub(lambda match: sdk_example_tabs(site_root, match), body)
    body = ASIDE.sub(aside, body)
    body = DETAILS.sub(details, body)
    body = TABS.sub(tabs, body)
    body = FIGURE.sub(figure, body)
    body = re.sub(
        r"\{\{\s*security_posture\(\)\s*\}\}",
        "OpenSSF data is rendered into the HTML page at build time. Verify the current results in the "
        "[Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/codewiresh/codewire) and the "
        "[Best Practices project](https://www.bestpractices.dev/en).",
        body,
    )

    def internal(match: re.Match[str]) -> str:
        source = f"content/{match.group('source')}"
        if source not in canonical_by_source:
            raise ValueError(f"internal link to an unknown page: @/{match.group('source')}")
        fragment = match.group("fragment") or ""
        return f"]({CANONICAL_ORIGIN}{markdown_path(canonical_by_source[source])}{fragment})"

    def docs(match: re.Match[str]) -> str:
        path = match.group("path").rstrip("/") or "/docs"
        target = markdown_path(path) if path in routes else path
        return f"]({CANONICAL_ORIGIN}{target}{match.group('fragment') or ''})"

    body = INTERNAL_LINK.sub(internal, body)
    body = DOCS_LINK.sub(docs, body)
    for leftover in ("{{", "{%", "](@/"):
        if leftover in body:
            raise ValueError(f"unconverted Zola syntax {leftover!r} remains")
    return body.strip() + "\n"


def load_pages(site_root: Path) -> list[Page]:
    manifest = tomllib.loads((site_root / "routes.toml").read_text(encoding="utf-8"))
    canonical_by_source = {route["source"]: route["canonical"] for route in manifest["routes"]}
    routes = set(canonical_by_source.values())
    pages = []
    for source, canonical in canonical_by_source.items():
        front_matter, body = split_front_matter((site_root / source).read_text(encoding="utf-8"), source)
        try:
            converted = convert(body, canonical_by_source, routes, site_root=site_root)
        except ValueError as error:
            raise ValueError(f"{source}: {error}") from error
        pages.append(
            Page(
                source=source,
                canonical=canonical,
                title=str(front_matter["title"]),
                description=str(front_matter.get("description", "")),
                weight=int(front_matter.get("weight", 0)),
                body=converted,
            )
        )
    return pages


def ordered(pages: list[Page]) -> list[tuple[Page, list[Page]]]:
    """Sections in sidebar order, each followed by its pages by weight."""
    indexes = {page.section: page for page in pages if page.is_section_index}
    root = indexes.pop("")
    groups = [(root, sorted((page for page in pages if page.section == "" and page is not root), key=lambda page: (page.weight, page.source)))]
    for name, index in sorted(indexes.items(), key=lambda item: (item[1].weight, item[0])):
        members = sorted((page for page in pages if page.section == name and page is not index), key=lambda page: (page.weight, page.source))
        groups.append((index, members))
    return groups


def render_page(page: Page) -> str:
    lines = [f"# {page.title}", ""]
    if page.description:
        lines += [f"> {page.description}", ""]
    lines += [f"Source: {CANONICAL_ORIGIN}{page.canonical}", "", page.body]
    return "\n".join(lines)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--site-root", type=Path, required=True)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    pages = load_pages(args.site_root)
    groups = ordered(pages)
    root = groups[0][0]

    for page in pages:
        write(args.output / page.markdown_path.removeprefix("/docs/"), render_page(page))

    index = [
        "# Codewire",
        "",
        f"> {root.description}",
        "",
        f"Every page below is Markdown. The whole documentation is one file at {CANONICAL_ORIGIN}/docs/llms-full.txt.",
        "",
        "## Machine-readable endpoints & developer resources",
        "",
        f"- [OpenAPI 3.1 Specification]({CANONICAL_ORIGIN}/openapi.json): Self-describing API schema for Codewire control-plane RPCs (`/codewire.v1.*`, `Codewire-API-Version: v1`), RFC 9745/8594 `Deprecation`/`Sunset` policy, IETF `RateLimit`/`RateLimit-Policy` headers, and hosted MCP.",
        f"- [API Catalog (RFC 9727)]({CANONICAL_ORIGIN}/.well-known/api-catalog): Linkset pointing to OpenAPI description, MCP Server Card, documentation, and status endpoints.",
        f"- [Hosted MCP Server]({CANONICAL_ORIGIN}/mcp): Streamable HTTP JSON-RPC 2.0 MCP endpoint (server card at {CANONICAL_ORIGIN}/.well-known/mcp/server-card.json; RFC 9728 OAuth metadata at {CANONICAL_ORIGIN}/.well-known/oauth-protected-resource/mcp; guide at {CANONICAL_ORIGIN}/docs/reference/mcp).",
        f"- [Codewire CLI (`cw`)]({CANONICAL_ORIGIN}/docs/reference/cli): Install via `curl -fsSL https://get.codewire.sh | sh`, Homebrew (`brew install codewiresh/codewire/codewire`), Nix (`github:codewiresh/codewire`), Windows PowerShell (`https://codewire.sh/install.ps1`), or [GitHub Releases](https://github.com/codewiresh/codewire/releases).",
        f"- [Codewire SDKs]({CANONICAL_ORIGIN}/docs/reference/sdks): Official packages on npm (`@codewire/sdk`), PyPI (`codewire`), Go (`codewire.sh/sdk-go`), and Rust (`codewire`).",
        f"- [Self-Serve Free Tier & Pricing]({CANONICAL_ORIGIN}/pricing): Local VMs are free forever with no account (`cw create --local`); self-serve cloud signup at {CANONICAL_ORIGIN}/signup grants $3 free compute credit with active Pay-as-you-go (no credit card required up front, plus $20 bonus credit when adding a card) and self-serve API keys (`cw api-keys create`).",
        f"- [XML Sitemap]({CANONICAL_ORIGIN}/sitemap.xml): Indexable site and documentation URLs with lastmod dates.",
        f"- [About Codewire]({CANONICAL_ORIGIN}/about): Architecture, open-source licensing, and operator details.",
        f"- [Contact Codewire]({CANONICAL_ORIGIN}/contact): Support, demos, security disclosures, and legal entity details.",
        "- [GitHub Organization](https://github.com/codewiresh): Public open-source repositories including codewiresh/codewire.",
        "",
    ]
    full = []
    for section_index, members in groups:
        heading = "Overview" if section_index is root else section_index.title
        index += [f"## {heading}", ""]
        for page in [section_index, *members]:
            index.append(f"- [{page.title}]({CANONICAL_ORIGIN}{page.markdown_path}): {page.description}")
            full.append(render_page(page))
        index.append("")
    write(args.output / "llms.txt", "\n".join(index))
    write(args.output / "llms-full.txt", "\n".join(full))


if __name__ == "__main__":
    main()

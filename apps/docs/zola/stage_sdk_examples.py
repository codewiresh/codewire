#!/usr/bin/env python3
"""Stage checked-in SDK example files inside the Zola site root for load_data.

Zola's `load_data` rejects paths outside the site directory, so `build.sh` and
`tests/verify.sh` stage the canonical example files from the repository root
into the gitignored `.sdk-examples/` directory right before Zola runs.
"""
from __future__ import annotations

import argparse
import shutil
from pathlib import Path

STAGED_DIRNAME = ".sdk-examples"

# Every canonical SDK example file embedded in Zola documentation pages.
CANONICAL_SDK_EXAMPLES: tuple[tuple[str, str], ...] = (
    ("libs/sdk-examples/quickstart/go/main.go", "go"),
    ("libs/sdk-examples/quickstart/python/quickstart.py", "python"),
    ("libs/sdk-examples/quickstart/typescript/quickstart.ts", "typescript"),
    ("crates/codewire/examples/quickstart.rs", "rust"),
    ("libs/sdk-examples/run-agent/go/main.go", "go"),
    ("libs/sdk-examples/run-agent/python/run_agent.py", "python"),
    ("libs/sdk-examples/run-agent/typescript/run_agent.ts", "typescript"),
    ("crates/codewire/examples/run_agent.rs", "rust"),
    ("libs/sdk-examples/pi-durable/typescript/durable.ts", "typescript"),
    ("libs/sdk-examples/anchor-browser/python/anchor_browser.py", "python"),
    ("libs/sdk-examples/anchor-browser/typescript/anchor_browser.ts", "typescript"),
    ("integrations/langchain-codewire/examples/deep_agent_quickstart.py", "python"),
)

# Documentation route slug (under content/ and output/) that embeds each example;
# defaults to "reference/sdks".
SDK_EXAMPLE_PAGES: dict[str, str] = {
    "libs/sdk-examples/pi-durable/typescript/durable.ts": "integrations/pi-durable",
    "libs/sdk-examples/anchor-browser/python/anchor_browser.py": "integrations/anchor-browser",
    "libs/sdk-examples/anchor-browser/typescript/anchor_browser.ts": "integrations/anchor-browser",
    "integrations/langchain-codewire/examples/deep_agent_quickstart.py": "integrations/langchain-deep-agents",
}

ALLOWED_EXAMPLE_PATHS: frozenset[str] = frozenset(path for path, _ in CANONICAL_SDK_EXAMPLES)


def repo_root_for(site_root: Path) -> Path:
    return site_root.resolve().parents[2]


def read_example_source(site_root: Path, relative_path: str) -> str:
    """Read a checked-in SDK example from the repository root, failing closed on escape."""
    normalized = Path(relative_path).as_posix()
    if normalized not in ALLOWED_EXAMPLE_PATHS:
        raise ValueError(f"SDK example path is not in CANONICAL_SDK_EXAMPLES: {relative_path!r}")
    repo_root = repo_root_for(site_root)
    source = (repo_root / normalized).resolve()
    try:
        source.relative_to(repo_root)
    except ValueError as error:
        raise ValueError(f"SDK example path escapes repository root: {relative_path!r}") from error
    if not source.is_file():
        raise FileNotFoundError(f"missing SDK example source file: {normalized}")
    text = source.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError(f"SDK example source file is empty: {normalized}")
    return text


def stage_sdk_examples(site_root: Path) -> list[str]:
    staged_root = site_root.resolve() / STAGED_DIRNAME
    if staged_root.exists():
        shutil.rmtree(staged_root)
    staged_root.mkdir(parents=True, exist_ok=True)
    staged: list[str] = []
    for relative_path, _ in CANONICAL_SDK_EXAMPLES:
        text = read_example_source(site_root, relative_path)
        destination = staged_root / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
        staged.append(relative_path)
    return staged


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--site-root", type=Path, required=True)
    args = parser.parse_args()
    stage_sdk_examples(args.site_root)


if __name__ == "__main__":
    main()

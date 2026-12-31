#!/usr/bin/env python3
"""Tests for zero-drift SDK example staging, Markdown export, and HTML verification."""

from __future__ import annotations

import html
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SITE_ROOT = HERE.parent
sys.path.insert(0, str(SITE_ROOT))

import export_markdown  # noqa: E402
import stage_sdk_examples  # noqa: E402

spec = importlib.util.spec_from_file_location("verify_site", HERE / "verify_site.py")
verify_site = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(verify_site)


class SdkExampleEmbedTests(unittest.TestCase):
    def test_canonical_examples_exist_and_stage(self) -> None:
        self.assertEqual(len(stage_sdk_examples.CANONICAL_SDK_EXAMPLES), 10)
        for relative_path, _ in stage_sdk_examples.CANONICAL_SDK_EXAMPLES:
            text = stage_sdk_examples.read_example_source(SITE_ROOT, relative_path)
            self.assertTrue(text.strip(), f"empty example: {relative_path}")

    def test_unknown_path_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "not in CANONICAL_SDK_EXAMPLES"):
            stage_sdk_examples.read_example_source(SITE_ROOT, "../Cargo.toml")

    def test_markdown_export_embeds_rust_with_longer_fence(self) -> None:
        body = '{{ sdk_example(file="crates/codewire/examples/quickstart.rs", syntax="rust") }}\n'
        rendered = export_markdown.convert(body, {}, set(), site_root=SITE_ROOT)
        self.assertIn("````rust\n", rendered)
        self.assertIn("cargo run -p codewire --example quickstart", rendered)
        self.assertNotIn("{{", rendered)

    def test_markdown_export_expands_tabs_from_source_files(self) -> None:
        body = (
            '{{ sdk_example_tabs(\n'
            '  labels=["Go", "Python"],\n'
            '  files=["libs/sdk-examples/quickstart/go/main.go", "libs/sdk-examples/quickstart/python/quickstart.py"],\n'
            '  syntaxes=["go", "python"]\n'
            ') }}\n'
        )
        rendered = export_markdown.convert(body, {}, set(), site_root=SITE_ROOT)
        self.assertIn("#### Go\n\n```go\n", rendered)
        self.assertIn("#### Python\n\n```python\n", rendered)
        self.assertIn("go-sdk-quickstart", rendered)
        self.assertIn("python-sdk-quickstart", rendered)

    def test_verify_sdk_examples_catches_html_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "reference/sdks").mkdir(parents=True)
            (output / "reference/sdks/index.html").write_text(
                "<pre><code data-lang=\"go\">drifted</code></pre>", encoding="utf-8"
            )
            (output / "reference/sdks.md").write_text("", encoding="utf-8")
            (output / "llms-full.txt").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "drifted from"):
                verify_site.verify_sdk_examples(SITE_ROOT, output)

    def test_verify_sdk_examples_catches_integration_page_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            pages_blocks: dict[str, list[str]] = {}
            pages_md: dict[str, list[str]] = {}
            llms_chunks: list[str] = []
            for relative_path, lang in stage_sdk_examples.CANONICAL_SDK_EXAMPLES:
                code = stage_sdk_examples.read_example_source(SITE_ROOT, relative_path)
                llms_chunks.append(code)
                slug = stage_sdk_examples.SDK_EXAMPLE_PAGES.get(relative_path, "reference/sdks")
                pages_blocks.setdefault(slug, []).append(
                    f'<pre><code data-lang="{lang}">{html.escape(code)}</code></pre>'
                )
                pages_md.setdefault(slug, []).append(code)
            for slug, blocks in pages_blocks.items():
                page_dir = output / slug
                page_dir.mkdir(parents=True, exist_ok=True)
                if slug == "integrations/langchain-deep-agents":
                    (page_dir / "index.html").write_text(
                        '<pre><code data-lang="python">drifted</code></pre>',
                        encoding="utf-8",
                    )
                else:
                    (page_dir / "index.html").write_text("\n".join(blocks), encoding="utf-8")
                (output / f"{slug}.md").write_text("\n".join(pages_md[slug]), encoding="utf-8")
            (output / "llms-full.txt").write_text("\n".join(llms_chunks), encoding="utf-8")
            with self.assertRaisesRegex(
                RuntimeError,
                r"rendered integrations/langchain-deep-agents/index\.html drifted from integrations/langchain-codewire/examples/deep_agent_quickstart\.py",
            ):
                verify_site.verify_sdk_examples(SITE_ROOT, output)


if __name__ == "__main__":
    unittest.main()

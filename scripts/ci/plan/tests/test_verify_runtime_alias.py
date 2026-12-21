"""verify-runtime-alias.py: a release accepts a runtime image built for an
earlier commit only when the planner certifies that commit as a valid ancestor
baseline and that exact runtime family unaffected (#2353).
"""

from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from test_planner import FixtureRepository, fixture_cargo_metadata, run

VERIFIER_PATH = Path(__file__).parents[1] / "verify-runtime-alias.py"
SPEC = importlib.util.spec_from_file_location("codewire_ci_verify_runtime_alias", VERIFIER_PATH)
assert SPEC and SPEC.loader
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)


class VerifyRuntimeAliasTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="codewire-runtime-alias-test-")
        self.repo = FixtureRepository(Path(self.temporary.name))
        cargo = mock.patch.object(
            verifier.planner, "cargo_metadata", side_effect=fixture_cargo_metadata
        )
        cargo.start()
        self.addCleanup(cargo.stop)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def main(self, source: str, origin: str, family: str = "derp") -> tuple[int, str]:
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            status = verifier.main(
                [
                    "--repository",
                    str(self.repo.root),
                    "--source",
                    source,
                    "--origin",
                    origin,
                    "--family",
                    family,
                ]
            )
        return status, output.getvalue()

    def test_runtime_image_built_for_an_ancestor_with_same_inputs_is_accepted(self) -> None:
        source = self.repo.change("apps/dashboard/README.md", "unrelated to derp\n")
        status, output = self.main(source, self.repo.base, "derp")
        self.assertEqual(status, 0, output)
        self.assertIn(f"has the derp inputs of {self.repo.base}", output)

    def test_changed_family_input_is_refused(self) -> None:
        source = self.repo.change(
            "deployments/docker/derp.Dockerfile", "FROM scratch\nLABEL test=changed\n"
        )
        status, output = self.main(source, self.repo.base, "derp")
        self.assertEqual(status, 1, output)
        self.assertIn("the runtime inputs differ (derp affected)", output)

    def test_changed_other_family_keeps_unaffected_family_valid(self) -> None:
        source = self.repo.change(
            "deployments/docker/derp.Dockerfile", "FROM scratch\nLABEL test=changed\n"
        )
        status, output = self.main(source, self.repo.base, "dashboard")
        self.assertEqual(status, 0, output)

    def test_input_changed_and_reverted_in_between_is_still_accepted(self) -> None:
        original = (self.repo.root / "deployments/docker/derp.Dockerfile").read_text()
        self.repo.change("deployments/docker/derp.Dockerfile", "FROM scratch\nLABEL test=tmp\n")
        source = self.repo.change("deployments/docker/derp.Dockerfile", original)
        status, output = self.main(source, self.repo.base, "derp")
        self.assertEqual(status, 0, output)

    def test_commit_that_is_not_an_ancestor_is_refused(self) -> None:
        source = self.repo.change("apps/dashboard/README.md", "head\n")
        tree = run(["git", "rev-parse", "HEAD^{tree}"], self.repo.root)
        unrelated = run(["git", "commit-tree", tree, "-m", "unrelated build"], self.repo.root)
        status, output = self.main(source, unrelated, "derp")
        self.assertEqual(status, 1, output)
        self.assertIn("not an ancestor of the exact head", output)

    def test_descendant_is_not_an_alias_of_its_ancestor(self) -> None:
        later = self.repo.change("apps/dashboard/README.md", "later\n")
        status, output = self.main(self.repo.base, later, "derp")
        self.assertEqual(status, 1, output)

    def test_invalid_arguments_are_refused(self) -> None:
        source = self.repo.change("apps/dashboard/README.md", "head\n")
        for arguments in (
            (source, source, "derp"),
            (source, self.repo.base[:12], "derp"),
            (source, "0" * 40, "derp"),
            (source, self.repo.base, "base"),
            (source, self.repo.base, "egress"),
        ):
            with self.subTest(arguments=arguments):
                status, _ = self.main(*arguments)
                self.assertEqual(status, 2)

    def test_command_line_runs_from_any_directory(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(VERIFIER_PATH), "--help"],
            cwd=self.repo.root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--family", completed.stdout)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Static, mutation, and behavioral proofs for .github/workflows/sdk-release.yml
(codewire#3512, codewire#3511, codewire#7318).

npm, PyPI and crates.io trust .github/workflows/sdk-release.yml by its file
name and its environment, so these properties are the release's whole
authorization:

- it runs only on push to main (touching an SDK manifest or this workflow) and
  on manual workflow_dispatch, on GitHub-hosted runners — never on pull
  requests, forks, or non-main refs;
- it holds no permission by default, reads no secret, and never cancels an
  in-flight release;
- the detect job enforces codewiresh/codewire + refs/heads/main, restricts
  workflow_dispatch to noeljackson, and on push checks registry.npmjs.org,
  pypi.org, and crates.io read-only JSON endpoints so unchanged versions are
  skipped idempotently;
- only the npm, pypi and crates-io jobs may mint an OIDC token, each in the
  environment of the same name, after detect and its own build job, and only
  when publish is true;
- every action is pinned to a full commit and every checkout disables
  persist-credentials;
- each Node.js it installs is one setup-node.sh pins;
- npm only stages a version with `npm stage publish`, for the owner to approve
  with 2FA;
- package.json names the repository npm checks the token against;
- crates.io's token comes from crates.io's own trusted-publishing exchange,
  never from a third-party action, and is revoked when the job ends.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import textwrap
import types
import urllib.error
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github/workflows/sdk-release.yml"
PUBLISHERS = {
    "npm": "typescript",
    "pypi": "python",
    "pypi-inspect-codewire": "inspect-codewire",
    "crates-io": "rust",
}
PUBLISHER_ENVIRONMENTS = {
    "npm": "npm",
    "pypi": "pypi",
    "pypi-inspect-codewire": "pypi",
    "crates-io": "crates-io",
}
DETECT_OUTPUT_KEYS = {
    "typescript": "typescript",
    "python": "python",
    "inspect-codewire": "inspect_codewire",
    "rust": "rust",
}
BUILD_JOBS = {f"build-{sdk}": sdk for sdk in PUBLISHERS.values()}
PUSH_PATHS = [
    "libs/sdk-ts/package.json",
    "libs/sdk-python/pyproject.toml",
    "integrations/inspect/pyproject.toml",
    "Cargo.toml",
    "crates/codewire/Cargo.toml",
    "crates/codewire-proto/Cargo.toml",
    ".github/workflows/sdk-release.yml",
]
EXPECTED_DETECT_OUTPUTS = {
    "typescript",
    "typescript_version",
    "python",
    "python_version",
    "inspect_codewire",
    "inspect_codewire_version",
    "rust",
    "rust_version",
    "publish",
}
TRUST_GUARD_FRAGMENTS = (
    "github.repository == 'codewiresh/codewire'",
    "github.ref == 'refs/heads/main'",
    "github.event_name == 'push'",
    "github.event_name == 'workflow_dispatch' && github.actor == 'noeljackson'",
)


def normalize_expr(expr: object) -> str:
    return " ".join(str(expr or "").split())


def errors(text: str) -> list[str]:
    found: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            found.append(message)

    workflow = yaml.safe_load(text)
    # PyYAML reads the bare key `on` as True.
    triggers = workflow.get("on", workflow.get(True))
    need(
        isinstance(triggers, dict) and set(triggers) == {"push", "workflow_dispatch"},
        f"the release must trigger only on push and workflow_dispatch, not {sorted(triggers) if isinstance(triggers, dict) else triggers!r}",
    )
    if isinstance(triggers, dict):
        push = triggers.get("push")
        need(
            isinstance(push, dict)
            and push.get("branches") == ["main"]
            and push.get("paths") == PUSH_PATHS
            and set(push) == {"branches", "paths"},
            f"push trigger must target only branches: [main] with manifest paths, got {push!r}",
        )
        wd = triggers.get("workflow_dispatch")
        inputs = wd.get("inputs", {}) if isinstance(wd, dict) else {}
        need(
            isinstance(inputs, dict)
            and inputs.get("sdk", {}).get("options") == list(PUBLISHERS.values())
            and inputs.get("version", {}).get("required") is True
            and inputs.get("publish", {}).get("default") is False,
            "workflow_dispatch inputs must choose typescript, python, inspect-codewire or rust, require version, and default publish to false",
        )

    need(workflow.get("permissions") == {}, "the workflow must hold no permission by default")
    concurrency = workflow.get("concurrency", {})
    need(
        isinstance(concurrency, dict)
        and concurrency.get("group") == "sdk-release"
        and concurrency.get("cancel-in-progress") is False,
        "concurrency must serialize sdk-release with cancel-in-progress: false",
    )
    need("secrets." not in text and "GITHUB_TOKEN" not in text,
         "the release must read no secret; the registries trust its OIDC identity")

    jobs = workflow.get("jobs", {})
    expected_jobs = {"detect", *BUILD_JOBS, *PUBLISHERS}
    need(set(jobs) == expected_jobs, f"unexpected jobs: {sorted(jobs)}")

    for name, job in jobs.items():
        need(
            job.get("runs-on") == "ubuntu-24.04",
            f"{name} must run on a GitHub-hosted runner; trusted publishing refuses self-hosted ones",
        )
        need(not set(job) & {"container", "services"}, f"{name} must not add containers or services")
        permissions = job.get("permissions", {})
        if name == "detect":
            need(permissions == {"contents": "read"} and "environment" not in job,
                 "detect must read the repository only and hold no environment")
            detect_if = normalize_expr(job.get("if"))
            need(
                "github.repository == 'codewiresh/codewire'" in detect_if
                and "github.event_name == 'push'" in detect_if
                and "github.event_name == 'workflow_dispatch'" in detect_if
                and "pull_request" not in detect_if,
                f"detect if guard must restrict to codewiresh/codewire push/workflow_dispatch: {detect_if!r}",
            )
            need(
                set((job.get("outputs") or {}).keys()) == EXPECTED_DETECT_OUTPUTS,
                f"detect outputs mismatch: {sorted((job.get('outputs') or {}).keys())}",
            )
            continue

        if name in BUILD_JOBS:
            sdk = BUILD_JOBS[name]
            out_key = DETECT_OUTPUT_KEYS[sdk]
            need(permissions == {"contents": "read"} and "environment" not in job,
                 f"{name} must read the repository only and hold no environment")
            need(job.get("needs") == "detect", f"{name} must depend on detect")
            job_if = normalize_expr(job.get("if"))
            for fragment in TRUST_GUARD_FRAGMENTS:
                need(fragment in job_if, f"{name} if guard missing {fragment!r}")
            need(f"needs.detect.outputs.{out_key} == 'true'" in job_if,
                 f"{name} must run only when detect selects {sdk}")
            uploads = [s for s in job.get("steps", []) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
            need(
                len(uploads) == 1
                and uploads[0].get("with", {}).get("name") == f"sdk-dist-{sdk}"
                and uploads[0].get("with", {}).get("if-no-files-found") == "error",
                f"{name} must upload sdk-dist-{sdk} with if-no-files-found: error",
            )
            continue

        if name in PUBLISHERS:
            sdk = PUBLISHERS[name]
            out_key = DETECT_OUTPUT_KEYS[sdk]
            expected_env = PUBLISHER_ENVIRONMENTS[name]
            need(
                permissions.get("id-token") == "write"
                and not (set(permissions) - {"id-token", "contents"})
                and permissions.get("contents", "read") == "read",
                f"{name} may hold only id-token: write and contents: read",
            )
            need(job.get("environment") == expected_env,
                 f"{name} must publish from the environment {expected_env}, the one its registry trusts")
            need(job.get("needs") == ["detect", f"build-{sdk}"],
                 f"{name} must depend on detect and build-{sdk}")
            job_if = normalize_expr(job.get("if"))
            for fragment in TRUST_GUARD_FRAGMENTS:
                need(fragment in job_if, f"{name} if guard missing {fragment!r}")
            need(
                f"needs.detect.outputs.{out_key} == 'true'" in job_if
                and "needs.detect.outputs.publish == 'true'" in job_if,
                f"{name} must run only when detect selects {sdk} with publish true",
            )

    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", text, re.MULTILINE)
    need(bool(uses), "no actions found")
    for action, comment in uses:
        need(
            bool(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action)) and bool(re.match(r"\s*# v\d", comment)),
            f"{action} must be pinned to a full commit with its version in a comment",
        )

    for name, job in jobs.items():
        for step in job.get("steps", []):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                need(step.get("with", {}).get("persist-credentials") is False,
                     f"{name}: actions/checkout must set persist-credentials: false")

    pinned = set(re.findall(r"^  ([0-9.]+)-linux-x64\)", (ROOT / "scripts/ci/setup/setup-node.sh").read_text(), re.MULTILINE))
    for version in re.findall(r"setup-node\.sh (\S+)", text):
        need(version in pinned, f"setup-node.sh does not pin Node.js {version}")

    # npm's trusted publisher allows only staged publishing, which refuses a
    # direct publish, and staging needs npm 11.15.0 (Node.js 24.22.1 has 11.19.1).
    npm_job = jobs.get("npm", {})
    npm_steps = "\n".join(step.get("run", "") for step in npm_job.get("steps", []))
    need("npm stage publish" in npm_steps and not re.search(r"(?<!stage )npm publish", npm_steps),
         "the npm job must stage the version with npm stage publish, never publish it directly")
    need('jq -er .version libs/sdk-ts/package.json' in npm_steps,
         "the npm job must confirm VERSION matches libs/sdk-ts/package.json")

    pypi_job = jobs.get("pypi", {})
    need(pypi_job.get("permissions") == {"id-token": "write"},
         "the pypi job must hold only id-token: write")
    pypi_steps = "\n".join(step.get("run", "") for step in pypi_job.get("steps", []))
    need('codewire-$VERSION-py3-none-any.whl' in pypi_steps and 'codewire-$VERSION.tar.gz' in pypi_steps,
         "the pypi job must verify the exact wheel and sdist filenames")

    pypi_inspect_job = jobs.get("pypi-inspect-codewire", {})
    need(pypi_inspect_job.get("permissions") == {"id-token": "write"},
         "the pypi-inspect-codewire job must hold only id-token: write")
    pypi_inspect_steps = "\n".join(step.get("run", "") for step in pypi_inspect_job.get("steps", []))
    need(
        'inspect_codewire-$VERSION-py3-none-any.whl' in pypi_inspect_steps
        and 'inspect_codewire-$VERSION.tar.gz' in pypi_inspect_steps,
        "the pypi-inspect-codewire job must verify the exact wheel and sdist filenames",
    )
    pypi_inspect_downloads = [
        s for s in pypi_inspect_job.get("steps", [])
        if str(s.get("uses", "")).startswith("actions/download-artifact@")
    ]
    need(
        len(pypi_inspect_downloads) == 1
        and pypi_inspect_downloads[0].get("with", {}).get("name") == "sdk-dist-inspect-codewire",
        "the pypi-inspect-codewire job must download sdk-dist-inspect-codewire",
    )

    crates = jobs.get("crates-io", {})
    crates_step_list = crates.get("steps", [])
    need(not any("uses" in step and not step["uses"].startswith("actions/checkout@") for step in crates_step_list),
         "the crates-io job may use no action but checkout; it exchanges its token itself")
    crates_steps = "\n".join(step.get("run", "") for step in crates_step_list)
    need(
        "https://crates.io/api/v1/trusted_publishing/tokens" in crates_steps
        and "audience=crates.io" in crates_steps
        and "::add-mask::" in crates_steps,
        "the crates-io job must trade its OIDC token at crates.io and mask the result",
    )
    if crates_step_list:
        revoke = crates_step_list[-1]
        need("-X DELETE" in revoke.get("run", "") and "always()" in str(revoke.get("if", "")),
             "the crates-io job must always revoke its token last")
        step_names = [s.get("name") for s in crates_step_list]
        need(
            "Verify crate versions match" in step_names
            and "Get a short-lived crates.io token" in step_names
            and step_names.index("Verify crate versions match") < step_names.index("Get a short-lived crates.io token"),
            "the crates-io job must verify crate versions before minting an OIDC token",
        )
        token_step = next((step for step in crates_step_list if step.get("id") == "token"), {})
        token_run = token_step.get("run", "")
        need(
            "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in token_run
            and token_run.count("@-") == 2
            and "-H @-" in revoke.get("run", ""),
            "the crates-io job must send every credential on curl's stdin",
        )
        publish_step = next((step for step in crates_step_list if step.get("name") == "Publish"), {})
        publish = publish_step.get("run", "")
        staged = 'scripts/ci/release/stage-sdk-rust-source.sh "$RUNNER_TEMP/sdk-source"'
        need(
            "cargo publish --locked -p codewire-proto -p codewire" in publish
            and staged in publish
            and publish.index(staged) < publish.index("cargo publish"),
            "the crates-io job must publish codewire-proto, then codewire, from staged sources",
        )

    package = json.loads((ROOT / "libs/sdk-ts/package.json").read_text())
    need(
        package["repository"]["url"] == "git+https://github.com/codewiresh/codewire.git",
        "npm's trusted publishing requires package.json's repository to be codewiresh/codewire",
    )
    return found


MUTATIONS = {
    "pull_request trigger": lambda t: t.replace("  workflow_dispatch:\n", "  pull_request:\n  workflow_dispatch:\n", 1),
    "pull_request_target trigger": lambda t: t.replace("  workflow_dispatch:\n", "  pull_request_target:\n  workflow_dispatch:\n", 1),
    "non-main push branch": lambda t: t.replace("branches: [main]", "branches: [main, release]", 1),
    "missing manifest path": lambda t: t.replace("      - Cargo.toml\n", "", 1),
    "missing inspect manifest path": lambda t: t.replace("      - integrations/inspect/pyproject.toml\n", "", 1),
    "inspect filename check weakened": lambda t: t.replace("inspect_codewire-$VERSION-py3-none-any.whl", "*.whl", 1),
    "publish default true": lambda t: t.replace("        default: false\n", "        default: true\n", 1),
    "cancel in progress": lambda t: t.replace("cancel-in-progress: false", "cancel-in-progress: true", 1),
    "direct npm publish": lambda t: t.replace("npm stage publish", "npm publish", 1),
    "fork guard removed": lambda t: t.replace("github.repository == 'codewiresh/codewire' &&", "true &&", 1),
    "main ref guard removed": lambda t: t.replace("github.ref == 'refs/heads/main' &&", "true &&", 1),
    "actor restriction removed": lambda t: t.replace("&& github.actor == 'noeljackson'", "", 1),
    "secret referenced": lambda t: t.replace("permissions: {}", "permissions: {}\n# secrets.NPM_TOKEN", 1),
    "persisted credentials": lambda t: t.replace("persist-credentials: false", "persist-credentials: true", 1),
    "unpinned action": lambda t: t.replace("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "actions/checkout@v7", 1),
    "token not revoked": lambda t: t.replace("-X DELETE", "-X GET", 1),
}


def extract_detect_python(text: str) -> str:
    workflow = yaml.safe_load(text)
    step = next(s for s in workflow["jobs"]["detect"]["steps"] if s.get("id") == "plan")
    run_script = step["run"]
    match = re.search(r"python3 -I -B - <<'PY'\n(.*)\nPY\s*$", run_script, re.DOTALL)
    if not match:
        raise AssertionError("could not extract inline Python from detect.plan step")
    return textwrap.dedent(match.group(1))


class FakeHTTPResponse:
    def __init__(self, status: int, payload: object) -> None:
        self.status = status
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def write_fake_repo(
    root: pathlib.Path,
    *,
    ts: str = "0.1.1",
    py: str = "0.1.0",
    inspect: str = "0.1.0",
    ws_rust: str = "0.1.0",
    proto_version: str | None = None,
    sdk_version: str | None = None,
) -> None:
    (root / "libs/sdk-ts").mkdir(parents=True, exist_ok=True)
    (root / "libs/sdk-ts/package.json").write_text(json.dumps({"name": "@codewire/sdk", "version": ts}), encoding="utf-8")
    (root / "libs/sdk-python").mkdir(parents=True, exist_ok=True)
    (root / "libs/sdk-python/pyproject.toml").write_text(f'[project]\nname = "codewire"\nversion = "{py}"\n', encoding="utf-8")
    (root / "integrations/inspect").mkdir(parents=True, exist_ok=True)
    (root / "integrations/inspect/pyproject.toml").write_text(
        f'[project]\nname = "inspect-codewire"\nversion = "{inspect}"\n',
        encoding="utf-8",
    )
    (root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{ws_rust}"\n', encoding="utf-8")
    for crate, explicit in (("codewire-proto", proto_version), ("codewire", sdk_version)):
        (root / f"crates/{crate}").mkdir(parents=True, exist_ok=True)
        ver_line = f'version = "{explicit}"' if explicit is not None else "version.workspace = true"
        (root / f"crates/{crate}/Cargo.toml").write_text(f'[package]\nname = "{crate}"\n{ver_line}\n', encoding="utf-8")


def run_detect(
    code: str,
    repo_dir: pathlib.Path,
    env: dict[str, str],
    responses: dict[str, list[tuple[int, object] | Exception]],
) -> tuple[int, dict[str, str], str, list[str]]:
    module = types.ModuleType("detect_under_test")
    exec(compile(code, "sdk-release.yml:detect", "exec"), module.__dict__)

    seen_urls: list[str] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int = 20) -> FakeHTTPResponse:
        url = req.full_url
        seen_urls.append(url)
        if req.get_method() != "GET":
            raise AssertionError(f"expected GET, got {req.get_method()}")
        if "User-Agent" not in req.headers and "User-agent" not in req.headers:
            raise AssertionError("missing User-Agent header")
        queue = responses.get(url)
        if not queue:
            raise AssertionError(f"unexpected URL requested: {url}")
        outcome = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(outcome, Exception):
            raise outcome
        status, payload = outcome
        if status >= 400:
            raise urllib.error.HTTPError(url, status, f"HTTP {status}", {}, io.BytesIO(json.dumps(payload).encode("utf-8")))
        return FakeHTTPResponse(status, payload)

    module.urllib.request.urlopen = fake_urlopen  # type: ignore[attr-defined]
    module.time.sleep = lambda _seconds: None  # type: ignore[attr-defined]

    with tempfile.TemporaryDirectory() as tmp:
        out_file = pathlib.Path(tmp) / "github_output"
        summary_file = pathlib.Path(tmp) / "github_summary"
        full_env = {
            "GITHUB_OUTPUT": str(out_file),
            "GITHUB_STEP_SUMMARY": str(summary_file),
            **env,
        }
        old_cwd = pathlib.Path.cwd()
        old_env = os.environ.copy()
        buf = io.StringIO()
        exit_code = 0
        try:
            os.chdir(repo_dir)
            os.environ.clear()
            os.environ.update(full_env)
            with contextlib.redirect_stdout(buf):
                try:
                    module.main()
                except SystemExit as exc:
                    exit_code = int(exc.code) if isinstance(exc.code, int) else 1
        finally:
            os.chdir(old_cwd)
            os.environ.clear()
            os.environ.update(old_env)

        outputs: dict[str, str] = {}
        if out_file.exists():
            for line in out_file.read_text(encoding="utf-8").splitlines():
                key, value = line.split("=", 1)
                outputs[key] = value
        return exit_code, outputs, buf.getvalue(), seen_urls


def run_behavioral_tests(text: str) -> None:
    code = extract_detect_python(text)

    # Verify the real repository manifests parse cleanly.
    mod = types.ModuleType("detect_real_repo")
    exec(compile(code, "sdk-release.yml:detect", "exec"), mod.__dict__)
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", mod.read_ts_version(ROOT))
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", mod.read_python_version(ROOT))
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", mod.read_inspect_codewire_version(ROOT))
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", mod.read_rust_version(ROOT))

    with tempfile.TemporaryDirectory() as tmp:
        repo = pathlib.Path(tmp)
        write_fake_repo(repo, ts="0.2.0", py="0.1.0", inspect="0.1.0", ws_rust="0.1.0")

        # 1. Push to main (mirror App actor): only TypeScript is unpublished.
        rc, out, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(404, "version not found")],
                "https://pypi.org/pypi/codewire/0.1.0/json": [(200, {"info": {"name": "codewire", "version": "0.1.0"}, "urls": [{"filename": "a.whl"}]})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
                "https://crates.io/api/v1/crates/codewire-proto/0.1.0": [(200, {"version": {"crate": "codewire-proto", "num": "0.1.0"}})],
                "https://crates.io/api/v1/crates/codewire/0.1.0": [(200, {"version": {"crate": "codewire", "num": "0.1.0"}})],
            },
        )
        assert rc == 0, f"expected 0, got {rc}: {log}"
        assert out == {
            "typescript": "true",
            "typescript_version": "0.2.0",
            "python": "false",
            "python_version": "0.1.0",
            "inspect_codewire": "false",
            "inspect_codewire_version": "0.1.0",
            "rust": "false",
            "rust_version": "0.1.0",
            "publish": "true",
        }, f"unexpected outputs: {out}"
        assert len(urls) == 5

        # 1b. Push to main: only inspect-codewire is unpublished (independent of codewire).
        rc, out, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(200, {"name": "@codewire/sdk", "version": "0.2.0"})],
                "https://pypi.org/pypi/codewire/0.1.0/json": [(200, {"info": {"name": "codewire", "version": "0.1.0"}, "urls": [{"filename": "a.whl"}]})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(404, {"message": "Not Found"})],
                "https://crates.io/api/v1/crates/codewire-proto/0.1.0": [(200, {"version": {"crate": "codewire-proto", "num": "0.1.0"}})],
                "https://crates.io/api/v1/crates/codewire/0.1.0": [(200, {"version": {"crate": "codewire", "num": "0.1.0"}})],
            },
        )
        assert rc == 0, f"expected 0, got {rc}: {log}"
        assert out == {
            "typescript": "false",
            "typescript_version": "0.2.0",
            "python": "false",
            "python_version": "0.1.0",
            "inspect_codewire": "true",
            "inspect_codewire_version": "0.1.0",
            "rust": "false",
            "rust_version": "0.1.0",
            "publish": "true",
        }, f"unexpected outputs: {out}"
        assert len(urls) == 5

        # 2. Push to main idempotency: all 4 already published -> all skipped.
        rc, out, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(200, {"name": "@codewire/sdk", "version": "0.2.0"})],
                "https://pypi.org/pypi/codewire/0.1.0/json": [(200, {"info": {"name": "codewire", "version": "0.1.0"}, "urls": [{"filename": "a.whl"}]})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
                "https://crates.io/api/v1/crates/codewire-proto/0.1.0": [(200, {"version": {"crate": "codewire-proto", "num": "0.1.0"}})],
                "https://crates.io/api/v1/crates/codewire/0.1.0": [(200, {"version": {"crate": "codewire", "num": "0.1.0"}})],
            },
        )
        assert rc == 0, log
        assert (
            out["typescript"] == "false"
            and out["python"] == "false"
            and out["inspect_codewire"] == "false"
            and out["rust"] == "false"
        )

        # 3. Push to main: multiple SDKs unpublished (Python empty urls + Rust 404).
        write_fake_repo(repo, ts="0.2.0", py="0.3.0", inspect="0.1.0", ws_rust="0.1.0", proto_version="0.4.0", sdk_version="0.4.0")
        rc, out, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(200, {"name": "@codewire/sdk", "version": "0.2.0"})],
                "https://pypi.org/pypi/codewire/0.3.0/json": [(200, {"info": {"name": "codewire", "version": "0.3.0"}, "urls": []})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
                "https://crates.io/api/v1/crates/codewire-proto/0.4.0": [(404, {"errors": []})],
                "https://crates.io/api/v1/crates/codewire/0.4.0": [(404, {"errors": []})],
            },
        )
        assert rc == 0, log
        assert out == {
            "typescript": "false",
            "typescript_version": "0.2.0",
            "python": "true",
            "python_version": "0.3.0",
            "inspect_codewire": "false",
            "inspect_codewire_version": "0.1.0",
            "rust": "true",
            "rust_version": "0.4.0",
            "publish": "true",
        }, out

        # 4. Partial crates.io state fails closed.
        rc, _, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(200, {"name": "@codewire/sdk", "version": "0.2.0"})],
                "https://pypi.org/pypi/codewire/0.3.0/json": [(404, {})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
                "https://crates.io/api/v1/crates/codewire-proto/0.4.0": [(200, {"version": {"crate": "codewire-proto", "num": "0.4.0"}})],
                "https://crates.io/api/v1/crates/codewire/0.4.0": [(404, {"errors": []})],
            },
        )
        assert rc == 1 and "partial crates.io state" in log, log

        # 5. Transient 503 retries and succeeds; persistent 500 fails closed.
        rc, out, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [
                    (503, {"error": "unavailable"}),
                    (200, {"name": "@codewire/sdk", "version": "0.2.0"}),
                ],
                "https://pypi.org/pypi/codewire/0.3.0/json": [(200, {"info": {"name": "codewire", "version": "0.3.0"}, "urls": [{"filename": "a.whl"}]})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
                "https://crates.io/api/v1/crates/codewire-proto/0.4.0": [(200, {"version": {"crate": "codewire-proto", "num": "0.4.0"}})],
                "https://crates.io/api/v1/crates/codewire/0.4.0": [(200, {"version": {"crate": "codewire", "num": "0.4.0"}})],
            },
        )
        assert rc == 0 and out["typescript"] == "false", (rc, out, log)

        rc, _, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(500, {"error": "boom"})],
            },
        )
        assert rc == 1 and "HTTP 500" in log, log

        # 6. PR, fork, and non-main ref are all refused before any HTTP call.
        for bad_env in (
            {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "noeljackson", "GITHUB_REPOSITORY": "codewiresh/codewire"},
            {"GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "noeljackson", "GITHUB_REPOSITORY": "codewiresh/codewire"},
            {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "noeljackson", "GITHUB_REPOSITORY": "fork/codewire"},
            {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/feature", "GITHUB_ACTOR": "noeljackson", "GITHUB_REPOSITORY": "codewiresh/codewire"},
            {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/feature", "GITHUB_ACTOR": "noeljackson", "GITHUB_REPOSITORY": "codewiresh/codewire"},
        ):
            rc, _, _, urls = run_detect(code, repo, bad_env, {})
            assert rc == 1 and not urls, f"expected refusal with no HTTP for {bad_env}"

        # 7. workflow_dispatch enforces noeljackson actor and matching package version,
        # and runs dry-runs/re-runs without querying or skipping on registry state.
        for bad_actor in ("someone-else", "codewire-releases[bot]", ""):
            rc, _, log, urls = run_detect(
                code,
                repo,
                {
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_ACTOR": bad_actor,
                    "GITHUB_REPOSITORY": "codewiresh/codewire",
                    "INPUT_SDK": "typescript",
                    "INPUT_VERSION": "0.2.0",
                    "INPUT_PUBLISH": "false",
                },
                {},
            )
            assert rc == 1 and not urls and "only the owner dispatches" in log, log

        rc, _, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "noeljackson",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
                "INPUT_SDK": "typescript",
                "INPUT_VERSION": "9.9.9",
                "INPUT_PUBLISH": "false",
            },
            {},
        )
        assert rc == 1 and not urls and "not 9.9.9" in log, log

        rc, out, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "noeljackson",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
                "INPUT_SDK": "typescript",
                "INPUT_VERSION": "0.2.0",
                "INPUT_PUBLISH": "false",
            },
            {},
        )
        assert rc == 0 and not urls, (rc, log, urls)
        assert out == {
            "typescript": "true",
            "typescript_version": "0.2.0",
            "python": "false",
            "python_version": "",
            "inspect_codewire": "false",
            "inspect_codewire_version": "",
            "rust": "false",
            "rust_version": "",
            "publish": "false",
        }, out

        rc, out, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "noeljackson",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
                "INPUT_SDK": "inspect-codewire",
                "INPUT_VERSION": "0.1.0",
                "INPUT_PUBLISH": "true",
            },
            {},
        )
        assert rc == 0 and not urls, (rc, log, urls)
        assert out == {
            "typescript": "false",
            "typescript_version": "",
            "python": "false",
            "python_version": "",
            "inspect_codewire": "true",
            "inspect_codewire_version": "0.1.0",
            "rust": "false",
            "rust_version": "",
            "publish": "true",
        }, out

        rc, out, log, urls = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "noeljackson",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
                "INPUT_SDK": "rust",
                "INPUT_VERSION": "0.4.0",
                "INPUT_PUBLISH": "true",
            },
            {},
        )
        assert rc == 0 and not urls, (rc, log, urls)
        assert out == {
            "typescript": "false",
            "typescript_version": "",
            "python": "false",
            "python_version": "",
            "inspect_codewire": "false",
            "inspect_codewire_version": "",
            "rust": "true",
            "rust_version": "0.4.0",
            "publish": "true",
        }, out

        # 8. Rust crate version mismatch is refused.
        write_fake_repo(repo, ts="0.2.0", py="0.3.0", inspect="0.1.0", ws_rust="0.1.0", proto_version="0.4.0", sdk_version="0.5.0")
        rc, _, log, _ = run_detect(
            code,
            repo,
            {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "codewire-releases[bot]",
                "GITHUB_REPOSITORY": "codewiresh/codewire",
            },
            {
                "https://registry.npmjs.org/@codewire%2fsdk/0.2.0": [(200, {"name": "@codewire/sdk", "version": "0.2.0"})],
                "https://pypi.org/pypi/codewire/0.3.0/json": [(200, {"info": {"name": "codewire", "version": "0.3.0"}, "urls": [{"filename": "a.whl"}]})],
                "https://pypi.org/pypi/inspect-codewire/0.1.0/json": [(200, {"info": {"name": "inspect-codewire", "version": "0.1.0"}, "urls": [{"filename": "b.whl"}]})],
            },
        )
        assert rc == 1 and "versions differ" in log, log


def main() -> int:
    text = WORKFLOW.read_text(encoding="utf-8")
    found = errors(text)
    for name, mutate in MUTATIONS.items():
        mutated = mutate(text)
        if mutated == text or not errors(mutated):
            found.append(f"mutation {name!r} was not rejected")
    if found:
        print("test-sdk-release-workflow: FAIL\n  " + "\n  ".join(found), file=sys.stderr)
        return 1
    run_behavioral_tests(text)
    print(f"sdk-release workflow contract passed (mutations_rejected={len(MUTATIONS)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

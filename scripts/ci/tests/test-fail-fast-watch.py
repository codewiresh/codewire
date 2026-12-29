#!/usr/bin/env python3
"""A CI run stops at its first failed job (infra#1632; owner, 2026-10-25).

Recorded-response tests of scripts/ci/select/fail-fast-watch.py and the
ci.yaml jobs that run it. On a pull request nothing new starts after a failure:
each costly job asks at its start, is stopped only for a check whose latest
attempt ended in failure, and can never cancel or rerun anything. On a push to
main or a merge-queue batch (`refs/heads/mq/*`) the chain of watcher jobs acts.
It cancels the run only after another job has ended in failure (never from
inside a failing job, so that job keeps its result and log, #3126), defers
cancellation while Build test archives is running, counts only each job's latest
attempt, and stops quietly when every check finished. On a push to main a test
job's first failure is rerun once at once, and anything else stops the run; on
refs/heads/mq/* it is cancel-only. Before the rerun on main the watcher prints
the failed attempt's failure lines, bounded, and a failed log fetch still
reruns. Nothing needs a watcher, and each link hands over to the next only at
its deadline.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "codewire_ci_fail_fast_watch", ROOT / "scripts/ci/select/fail-fast-watch.py"
)
assert SPEC and SPEC.loader
watcher = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = watcher
SPEC.loader.exec_module(watcher)

RUN = 77


def job(job_id: int, name: str, status: str, attempt: int = 1, ended: str | None = None) -> dict:
    record = {"id": job_id, "run_id": RUN, "name": name, "status": status, "attempt": attempt}
    if ended:
        record["completed_at"] = ended
    return record


def base(policy: str = "running", rust: str = "running", **extra) -> list[dict]:
    return [
        job(1, "Verification selection", "success"),
        job(2, "Policy verification", policy),
        job(3, "Rust / transport packages", rust),
        job(4, "Required verification", "blocked"),
        job(5, watcher.WATCHER_JOB, "running"),
        *extra.get("more", []),
    ]


class FakeForgejo:
    def __init__(self, polls: list, cancel_status: int = 204, rerun_status: int = 204,
                 logs: dict | None = None):
        self.polls = polls
        self.served = 0
        self.cancel_status = cancel_status
        self.rerun_status = rerun_status
        self.posts: list[str] = []
        # Each job's log, or the exception its fetch raises.
        self.logs = logs or {}
        # Log fetches, printed lines and posts, in order.
        self.events: list[tuple[str, str]] = []
        self.fetch_bounds: list[int] = []

    def get_json(self, path: str):
        assert path == f"/actions/runs/{RUN}/jobs?page=1&limit=100", path
        poll = self.polls[min(self.served, len(self.polls) - 1)]
        self.served += 1
        if isinstance(poll, Exception):
            raise poll
        return {"total_count": len(poll), "jobs": poll}

    def get_text(self, path: str, max_seconds: int = 30) -> str:
        self.events.append(("get", path))
        self.fetch_bounds.append(max_seconds)
        job_id = int(path.removeprefix("/actions/jobs/").removesuffix("/logs"))
        assert path == f"/actions/jobs/{job_id}/logs", path
        found = self.logs.get(job_id, watcher.verdicts.Unproven("verdict-log-unavailable"))
        if isinstance(found, Exception):
            raise found
        return found

    def post(self, path: str) -> int:
        self.events.append(("post", path))
        self.posts.append(path)
        return self.rerun_status if path.endswith("/rerun") else self.cancel_status


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def __call__(self) -> float:
        return self.now


class WatchTests(unittest.TestCase):
    def watch(self, api: FakeForgejo, deadline: float = 600, main: bool = False, mq: bool = False):
        lines: list[str] = []
        clock = Clock()

        def log(line: str) -> None:
            lines.append(line)
            api.events.append(("log", line))

        result = watcher.watch(api, RUN, main=main, mq=mq, poll_seconds=20, deadline_seconds=deadline,
                               sleep=clock.sleep, clock=clock, log=log)
        return result, "\n".join(lines)

    def test_the_first_failure_cancels_the_run(self) -> None:
        api = FakeForgejo([base(), base(), base(policy="failure")])
        result, log = self.watch(api)
        self.assertEqual((result, api.posts), ("cancelled", [f"/actions/runs/{RUN}/cancel"]))
        self.assertEqual(api.served, 3)
        self.assertIn("stopping this pull request run at its first failure: Policy verification failed", log)

    def test_success_and_skips_finish_without_cancelling(self) -> None:
        api = FakeForgejo([base(), base(policy="success", rust="skipped")])
        result, log = self.watch(api)
        self.assertEqual((result, api.posts), ("finished", []))
        self.assertIn("without a failure", log)

    def test_a_rerun_of_a_failed_job_is_not_cancelled_for_its_earlier_attempt(self) -> None:
        rerun = [job(2, "Policy verification", "failure", attempt=1),
                 job(6, "Policy verification", "running", attempt=2)]
        jobs = [j for j in base() if j["name"] != "Policy verification"] + rerun
        finished = [j for j in jobs if j["id"] != 6] + [job(6, "Policy verification", "success", attempt=2)]
        finished = [j if j["id"] != 3 else job(3, "Rust / transport packages", "success") for j in finished]
        api = FakeForgejo([jobs, finished])
        result, _ = self.watch(api)
        self.assertEqual((result, api.posts), ("finished", []))

    def test_the_selection_aggregate_and_watcher_never_count(self) -> None:
        jobs = [job(1, "Verification selection", "failure"), job(4, "Required verification", "failure"),
                job(5, watcher.WATCHER_JOB, "failure"), job(2, "Policy verification", "success")]
        api = FakeForgejo([jobs])
        result, _ = self.watch(api)
        self.assertEqual((result, api.posts), ("finished", []))

    def test_unreadable_jobs_are_retried_and_a_refused_cancel_is_reported(self) -> None:
        api = FakeForgejo([watcher.verdicts.Unproven("forgejo-api-unavailable"), base(rust="failure")],
                          cancel_status=403)
        result, log = self.watch(api)
        self.assertEqual((result, api.posts), ("refused", [f"/actions/runs/{RUN}/cancel"]))
        self.assertIn("cannot read this run's jobs", log)
        self.assertIn("HTTP 403", log)

    def test_the_deadline_ends_the_watch_quietly(self) -> None:
        api = FakeForgejo([base()])
        result, _ = self.watch(api, deadline=60)
        self.assertEqual((result, api.posts), ("deadline", []))

    def test_on_main_a_test_job_s_first_failure_is_rerun_once_at_once(self) -> None:
        # Owner, 2026-10-25: any failure stops main too, but a flaky test job
        # first gets one immediate rerun in the same run.
        rerunning = [j if j["id"] != 3 else job(3, "Rust / transport packages", "waiting", attempt=2)
                     for j in base()]
        passed = [j if j["id"] not in (2, 3) else (job(2, "Policy verification", "success") if j["id"] == 2
                  else job(3, "Rust / transport packages", "success", attempt=2)) for j in base()]
        api = FakeForgejo([base(rust="failure"), base(rust="failure"), rerunning, passed])
        result, log = self.watch(api, main=True)
        self.assertEqual((result, api.posts), ("finished", ["/actions/jobs/3/rerun"]))
        self.assertIn("rerunning Rust / transport packages once at once", log)

    def test_on_main_a_second_failure_policy_or_a_refused_rerun_stops_the_run(self) -> None:
        cancel = f"/actions/runs/{RUN}/cancel"
        second = [j if j["id"] != 3 else job(3, "Rust / transport packages", "failure", attempt=2) for j in base()]
        for label, polls, posts, rerun_status in (
                ("second failure", [second], [cancel], 204),
                ("policy", [base(policy="failure")], [cancel], 204),
                ("refused rerun", [base(rust="failure")], ["/actions/jobs/3/rerun", cancel], 409)):
            with self.subTest(case=label):
                api = FakeForgejo(polls, rerun_status=rerun_status)
                result, log = self.watch(api, main=True)
                self.assertEqual((result, api.posts), ("cancelled", posts))
                if label == "policy":
                    self.assertIn("stopping this main run at its first failure: Policy verification failed", log)

    def test_on_main_the_failed_attempt_s_evidence_is_printed_before_its_rerun(self) -> None:
        # Main run 23658 (2026-10-26) reran two jobs whose first attempts'
        # logs were then gone: the evidence is printed before the rerun.
        stamp = "2026-10-26T09:42:01.0000000Z "
        log_text = "\n".join(stamp + line for line in (
            "secret-looking setup line that matches nothing",
            *(f"   Compiling codewire-crate-{n} v0.1.0" for n in range(5)),
            "        PASS [   0.020s] codewire-transport tests::ok",
            "        FAIL [   1.234s] codewire-transport tests::relay_reconnects",
            "--- STDERR: codewire-transport tests::relay_reconnects ---",
            "thread 'tests::relay_reconnects' panicked at crates/transport/src/relay.rs:88:9:",
            "assertion `left == right` failed",
            "  left: 1",
            "  right: 2",
            *(f"unrelated output {n}" for n in range(50)),
            "::error::Rust / transport packages failed",
            "\x1b[31merror\x1b[0m: test run failed",
        ))
        rerunning = [j if j["id"] != 3 else job(3, "Rust / transport packages", "waiting", attempt=2)
                     for j in base()]
        passed = [j if j["id"] not in (2, 3) else (job(2, "Policy verification", "success") if j["id"] == 2
                  else job(3, "Rust / transport packages", "success", attempt=2)) for j in base()]
        api = FakeForgejo([base(rust="failure"), rerunning, passed], logs={3: log_text})
        result, log = self.watch(api, main=True)
        self.assertEqual((result, api.posts), ("finished", ["/actions/jobs/3/rerun"]))
        self.assertEqual(api.fetch_bounds, [watcher.LOG_FETCH_SECONDS])
        self.assertLessEqual(watcher.LOG_FETCH_SECONDS, 10)
        rerun_at = api.events.index(("post", "/actions/jobs/3/rerun"))
        before = [text for kind, text in api.events[:rerun_at] if kind == "log"]
        self.assertEqual(api.events[0], ("get", "/actions/jobs/3/logs"))
        group = before.index("::group::Rust / transport packages: first attempt's failure lines")
        end = before.index("::endgroup::")
        summary = "\n".join(before[group + 1:end])
        self.assertIn("FAIL [   1.234s] codewire-transport tests::relay_reconnects", summary)
        self.assertIn("panicked at crates/transport/src/relay.rs:88:9", summary)
        self.assertIn("  right: 2", summary)  # context after the panic
        self.assertIn("::error::Rust / transport packages failed", summary)
        # Only matching lines and their context, never the whole log; every
        # quoted line is inert, so none acts as a workflow command.
        self.assertNotIn("secret-looking setup line", summary)
        self.assertNotIn("unrelated output 20", summary)
        self.assertTrue(all(line.startswith("| ") for line in before[group + 1:end]))
        warnings = [text for text in before if text.startswith("::warning::")]
        self.assertEqual(warnings, [
            "::warning::Rust / transport packages failed its first attempt and is rerun once as a possible "
            "flake; first failing test: codewire-transport tests::relay_reconnects; its failure lines are "
            "in this watcher's log. Fix a flake at its cause."])
        self.assertIn("rerunning Rust / transport packages once at once", log)

    def test_the_evidence_is_capped(self) -> None:
        log_text = "\n".join(f"        FAIL [   0.100s] crate tests::case_{n}" for n in range(1000))
        summary, first_test = watcher.failure_evidence(log_text)
        self.assertEqual(len(summary), watcher.EVIDENCE_LINES)
        self.assertEqual(first_test, "crate tests::case_0")
        self.assertIn("more lines not shown", summary[-1])
        long_line = watcher.failure_evidence("Error: " + "x" * 10_000)[0]
        self.assertEqual(len(long_line), 1)
        self.assertLessEqual(len(long_line[0]), watcher.EVIDENCE_LINE_CHARS + 2)
        # libtest and a bare panic also name the first failing test.
        self.assertEqual(watcher.failure_evidence("test a::b ... FAILED")[1], "a::b")
        self.assertEqual(watcher.failure_evidence("thread 'c::d' panicked at x.rs:1:1:")[1], "c::d")
        self.assertEqual(watcher.failure_evidence("all fine\nnothing here"), ([], None))
        # A script-test family names only the failing script (#4040, main run
        # 40975); a test-level name still wins when the log has both.
        family = ("==> scripts/runtime/tests/test-a.sh: stopped after 2s\n"
                  "==> first failure: scripts/runtime/tests/test-kill-test-round.sh\n"
                  "::error::scripts/runtime/tests/test-kill-test-round.sh failed (exit 1) after 2s")
        summary, first_test = watcher.failure_evidence(family)
        self.assertEqual(first_test, "scripts/runtime/tests/test-kill-test-round.sh")
        self.assertIn("| ==> first failure: scripts/runtime/tests/test-kill-test-round.sh", summary)
        both = "        FAIL [   0.100s] crate tests::case\n" + family
        self.assertEqual(watcher.failure_evidence(both)[1], "crate tests::case")

    def test_on_main_a_failed_log_fetch_still_reruns(self) -> None:
        for label, failure in (("forgejo", watcher.verdicts.Unproven("forgejo-api-unavailable")),
                               ("timeout", TimeoutError()), ("anything", RuntimeError("boom"))):
            with self.subTest(case=label):
                api = FakeForgejo([base(rust="failure"), base(rust="failure")], logs={3: failure},
                                  rerun_status=204)
                result, log = self.watch(api, main=True, deadline=20)
                self.assertEqual((result, api.posts), ("deadline", ["/actions/jobs/3/rerun"]))
                kinds = [kind for kind, _ in api.events if kind != "log"]
                self.assertEqual(kinds, ["get", "post"])
                self.assertIn("its log could not be fetched", log)
                self.assertIn("rerunning anyway", log)
                self.assertNotIn("::group::", log)

    def test_the_real_api_bounds_the_log_fetch(self) -> None:
        # The bound reaches curl and its backstop; the token never reaches
        # curl's arguments.
        seen: list[tuple[list[str], float]] = []

        def run(argv, **kwargs):
            seen.append((argv, kwargs["timeout"]))
            Path(argv[argv.index("--output") + 1]).write_text("log")
            return mock.Mock(returncode=0, stdout="200")

        api = watcher.verdicts.ForgejoAPI("https://forge.invalid", "codewire/codewire", "t0ken")
        with mock.patch.object(watcher.verdicts.subprocess, "run", run):
            self.assertEqual(api.get_text("/actions/jobs/3/logs", max_seconds=watcher.LOG_FETCH_SECONDS), "log")
        argv, backstop = seen[0]
        self.assertEqual(argv[argv.index("--max-time") + 1], str(watcher.LOG_FETCH_SECONDS))
        self.assertEqual(backstop, 2 * watcher.LOG_FETCH_SECONDS)
        self.assertNotIn("t0ken", " ".join(argv))

    def test_a_pull_request_never_reruns(self) -> None:
        api = FakeForgejo([base(rust="failure")])
        result, _ = self.watch(api)
        self.assertEqual((result, api.posts), ("cancelled", [f"/actions/runs/{RUN}/cancel"]))

    def test_on_mq_a_retryable_job_failure_cancels_without_rerunning(self) -> None:
        api = FakeForgejo([base(rust="failure")])
        result, log = self.watch(api, mq=True)
        self.assertEqual((result, api.posts), ("cancelled", [f"/actions/runs/{RUN}/cancel"]))
        self.assertIn("stopping this merge-queue run at its first failure: Rust / transport packages failed", log)

    def test_cancel_is_deferred_while_build_test_archives_is_running(self) -> None:
        cancel = f"/actions/runs/{RUN}/cancel"
        for label, kwargs, failed_polls, done_poll in (
            (
                "mq waits for build to finish before cancelling",
                {"mq": True},
                [
                    base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "running")]),
                    base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "running")]),
                ],
                base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "success")]),
            ),
            (
                "main policy failure waits for build to finish before cancelling",
                {"main": True},
                [
                    base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "running")]),
                ],
                base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "failure")]),
            ),
        ):
            with self.subTest(case=label):
                api = FakeForgejo([*failed_polls, done_poll])
                result, log = self.watch(api, **kwargs)
                self.assertEqual((result, api.posts), ("cancelled", [cancel]))
                self.assertEqual(api.served, len(failed_polls) + 1)
                self.assertIn("deferring cancel while Build test archives is still running", log)
                self.assertEqual(log.count("deferring cancel while Build test archives is still running"), 1)

        # A waiting (not-started) Build test archives has not started compiling,
        # so cancellation proceeds immediately.
        api = FakeForgejo([base(policy="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "waiting")])])
        result, log = self.watch(api, mq=True)
        self.assertEqual((result, api.posts), ("cancelled", [cancel]))
        self.assertEqual(api.served, 1)
        self.assertNotIn("deferring cancel", log)

    def test_on_main_a_refused_rerun_defers_cancel_while_build_test_archives_is_running(self) -> None:
        cancel = f"/actions/runs/{RUN}/cancel"
        while_building = base(rust="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "running")])
        after_build = base(rust="failure", more=[job(6, watcher.BUILD_ARCHIVE_JOB, "success")])
        api = FakeForgejo([while_building, while_building, after_build], rerun_status=409)
        result, log = self.watch(api, main=True)
        self.assertEqual((result, api.posts), ("cancelled", ["/actions/jobs/3/rerun", cancel]))
        self.assertEqual(api.served, 3)
        self.assertIn("deferring cancel while Build test archives is still running", log)

    def test_only_pull_request_main_and_mq_push_runs_are_watched_and_it_never_fails(self) -> None:
        for environ in ({"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/feature", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/mq/", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/mq/bad/branch", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "schedule", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ID": "x"},
                        {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": "77"},
                        {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/mq/1798421533098", "GITHUB_RUN_ID": "77"}):
            with self.subTest(environ), mock.patch.dict(os.environ, environ, clear=True), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watcher.main(), 0)

        # Verify main() passes main=False, mq=True for refs/heads/mq/* and
        # main=True, mq=False for refs/heads/main.
        for ref, expected_main, expected_mq in (
            ("refs/heads/main", True, False),
            ("refs/heads/mq/1798421533098", False, True),
        ):
            env = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": ref, "GITHUB_RUN_ID": str(RUN)}
            with self.subTest(ref=ref), mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(watcher.verdicts.ForgejoAPI, "from_environ", return_value=object()), \
                    mock.patch.object(watcher, "watch", return_value="finished") as mocked_watch, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watcher.main(), 0)
                mocked_watch.assert_called_once()
                _, kwargs = mocked_watch.call_args
                self.assertEqual((kwargs["main"], kwargs["mq"]), (expected_main, expected_mq))

    def test_a_link_hands_over_only_at_its_deadline(self) -> None:
        import tempfile
        for result, expected in (("deadline", "continue=true\n"), ("finished", "continue=false\n"),
                                 ("cancelled", "continue=false\n")):
            with tempfile.NamedTemporaryFile("r+") as output:
                watcher.handover(result, {"GITHUB_OUTPUT": output.name})
                self.assertEqual(output.read(), expected)


class AtStartTests(unittest.TestCase):
    """A pull request's costly job asks once, before it does anything."""

    def ask(self, api: FakeForgejo) -> tuple[str, str]:
        lines: list[str] = []
        return watcher.at_start(api, RUN, log=lines.append), "\n".join(lines)

    def test_a_job_starts_while_no_check_has_failed(self) -> None:
        for jobs in (base(), base(policy="success", rust="skipped"), base(policy="cancelled"),
                     base(policy="waiting", rust="blocked")):
            with self.subTest(jobs=[j["status"] for j in jobs]):
                api = FakeForgejo([jobs])
                self.assertEqual(self.ask(api)[0], "go")
                self.assertEqual((api.served, api.posts), (1, []))

    def test_a_job_does_not_start_after_a_failure_and_names_the_first(self) -> None:
        jobs = base(policy="running", more=[
            job(6, "Standard verification", "failure", ended="2026-11-16T10:02:00Z"),
            job(7, "Build test archives", "failure", ended="2026-11-16T10:09:00Z"),
            job(8, "Database verification", "failure"),
        ])
        api = FakeForgejo([jobs])
        result, log = self.ask(api)
        self.assertEqual(result, "stop")
        # The earliest to end is the cause; the others were stopped the same
        # way or failed later, and one without an end time sorts last.
        self.assertIn("::error::not started: Standard verification failed first in this run", log)
        self.assertIn("also failed by now: Build test archives, Database verification", log)
        self.assertIn("fix Standard verification", log)
        # It ends its own job and nothing else: no cancel, no rerun.
        self.assertEqual(api.posts, [])

    def test_only_a_check_s_latest_attempt_counts(self) -> None:
        # A whole-run rerun gives every job a new attempt; the failure that
        # caused the rerun must not stop the jobs of the rerun.
        jobs = [j for j in base() if j["name"] != "Policy verification"] + [
            job(2, "Policy verification", "failure", attempt=1, ended="2026-11-16T10:02:00Z"),
            job(9, "Policy verification", "running", attempt=2)]
        self.assertEqual(self.ask(FakeForgejo([jobs]))[0], "go")

    def test_a_green_run_cannot_be_stopped_by_what_is_not_a_check(self) -> None:
        # The aggregate, the selection and a watcher are not checks. On
        # 2026-11-15 a watcher that died made a fully green run read failure
        # (run 52591); asking at the start must never do that.
        jobs = [job(1, "Verification selection", "failure"), job(4, "Required verification", "failure"),
                job(5, watcher.WATCHER_JOB, "failure"), job(10, f"{watcher.WATCHER_JOB} (2)", "failure"),
                job(2, "Policy verification", "success"), job(3, "Rust / transport packages", "running")]
        self.assertEqual(self.ask(FakeForgejo([jobs]))[0], "go")

    def test_anything_unreadable_starts_the_job(self) -> None:
        for answer in (watcher.verdicts.Unproven("forgejo-api-unavailable"),
                       # A job entry that is not an object, and an error that is
                       # not the API's own (codewire#5024 review).
                       ["not-an-object", 7, None],
                       RuntimeError("anything at all")):
            with self.subTest(answer=str(answer)[:40]):
                api = FakeForgejo([answer])
                result, log = self.ask(api)
                self.assertEqual((result, api.posts), ("go", []))
                # Either it could not read the answer, or the answer holds no
                # failed check: both start the job.
                self.assertIn("starting", log)
                # Asked once: a job never waits on the API.
                self.assertEqual(api.served, 1)

    def test_a_state_it_does_not_know_never_stops_a_job(self) -> None:
        # A verdict reads a completed job with an unknown conclusion as a
        # failure; asking at the start must not. Only "failure" stops a job.
        for record in ({"status": "no-such-state"}, {"status": "completed", "conclusion": "neutral"},
                       {"status": "completed"}, {"status": "completed", "conclusion": "cancelled"},
                       {"status": "cancelled"}, {"status": "skipped"}, {}):
            with self.subTest(record=record):
                jobs = [{"id": 2, "run_id": RUN, "name": "Policy verification", "attempt": 1, **record}]
                result, _ = self.ask(FakeForgejo([jobs]))
                self.assertEqual(result, "go")
        for record in ({"status": "failure"}, {"status": "completed", "conclusion": "failure"}):
            with self.subTest(record=record):
                jobs = [{"id": 2, "run_id": RUN, "name": "Policy verification", "attempt": 1, **record}]
                self.assertEqual(self.ask(FakeForgejo([jobs]))[0], "stop")

    def test_the_command_stops_only_a_pull_request_job_and_only_for_a_failure(self) -> None:
        failed = FakeForgejo([base(policy="failure")])
        running = FakeForgejo([base()])
        pull_request = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ID": str(RUN)}
        cases = (
            (pull_request, failed, 1),
            (pull_request, running, 0),
            ({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ID": "x"}, failed, 0),
            ({"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ID": str(RUN)}, failed, 0),
            ({"GITHUB_EVENT_NAME": "schedule", "GITHUB_RUN_ID": str(RUN)}, failed, 0),
        )
        for environ, api, expected in cases:
            with self.subTest(environ=environ, expected=expected), \
                    mock.patch.dict(os.environ, environ, clear=True), \
                    mock.patch.object(watcher.verdicts.ForgejoAPI, "from_environ", return_value=api), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watcher.main(["--at-start"]), expected)
        self.assertEqual(failed.posts + running.posts, [])
        # An unusable API starts the job, and an unknown argument is refused.
        with mock.patch.dict(os.environ, pull_request, clear=True), \
                mock.patch.object(watcher.verdicts.ForgejoAPI, "from_environ",
                                  side_effect=watcher.verdicts.Unproven("forgejo-token-missing")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watcher.main(["--at-start"]), 0)
        # Nor can an error of any other kind stop a job.
        for error in (RuntimeError("boom"), AttributeError("'str' object has no attribute 'get'")):
            with self.subTest(error=type(error).__name__), mock.patch.dict(os.environ, pull_request, clear=True), \
                    mock.patch.object(watcher.verdicts.ForgejoAPI, "from_environ", side_effect=error), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watcher.main(["--at-start"]), 0)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(watcher.main(["--at-end"]), 2)


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = yaml.safe_load((ROOT / ".gitea/workflows/ci.yaml").read_text())["jobs"]

    def links(self) -> list[tuple[str, dict]]:
        ids = ["fail-fast", *(f"fail-fast-{link}" for link in range(2, watcher.WATCH_LINKS + 1))]
        return [(job_id, self.jobs[job_id]) for job_id in ids]

    def test_the_watcher_chain_watches_main_and_mq_and_nothing_needs_it(self) -> None:
        links = self.links()
        self.assertEqual({job_["name"] for _, job_ in links}, watcher.WATCHER_JOBS)
        previous = None
        for job_id, job_ in links:
            self.assertEqual(job_["needs"], ["verification-selection"] + ([previous] if previous else []))
            self.assertIn(
                "github.event_name == 'push' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/mq/'))",
                job_["if"],
            )
            # A pull request's run has no watcher: its jobs ask at their start.
            self.assertNotIn("pull_request", job_["if"])
            if previous:
                # A link starts only when the one before reached its deadline.
                self.assertIn(f"needs.{previous}.outputs.continue == 'true'", job_["if"])
            self.assertEqual(job_["outputs"], {"continue": "${{ steps.watch.outputs.continue }}"})
            self.assertIn("scripts/ci/select/fail-fast-watch.py", job_["steps"][-1]["run"])
            previous = job_id
        watchers = {job_id for job_id, _ in links}
        for name, other in self.jobs.items():
            needs = other.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            if name not in watchers:
                self.assertFalse(watchers & set(needs), name)
        # The end-of-run retry job is gone: the watcher reruns at once instead.
        self.assertNotIn("retry-failed-once", self.jobs)

    def test_database_run_step_has_bounded_timeout(self) -> None:
        database = self.jobs["database"]
        run_steps = [step for step in database["steps"] if step.get("name") == "Run Database"]
        self.assertEqual(len(run_steps), 1)
        step_timeout = run_steps[0].get("timeout-minutes")
        self.assertIsInstance(step_timeout, int)
        self.assertGreater(step_timeout, 0)
        self.assertLess(step_timeout, database["timeout-minutes"])

    AT_START = "Stop if a check of this run has already failed"
    # The jobs that cost a build machine, a test runner or a Kind runner.
    COSTLY = {"rust-compile", "rust-checks", "rust-stack-frames", "rust-packages", "rust-features", "rust-transport",
              "database", "services-control", "services-runtime", "kind-workspace", "kind-product", "kind-daemon",
              "kind-smokes", "edge-kind"}

    def test_on_a_pull_request_every_costly_job_asks_at_its_start(self) -> None:
        carrying = set()
        for name, job_ in self.jobs.items():
            steps = job_.get("steps", [])
            asks = [index for index, step in enumerate(steps) if step.get("name") == self.AT_START]
            if not asks:
                continue
            carrying.add(name)
            self.assertEqual(len(asks), 1, name)
            step, before = steps[asks[0]], steps[asks[0] - 1]
            self.assertEqual(step["run"], "python3 -I -B scripts/ci/select/fail-fast-watch.py --at-start", name)
            self.assertEqual(step["env"], {"GITEA_TOKEN": "${{ github.token }}"}, name)
            self.assertIn("github.event_name == 'pull_request'", step["if"], name)
            # It needs the checkout for its script and runs before anything
            # else the job does, under the checkout's own condition.
            self.assertIn("actions-checkout@", before.get("uses", ""), name)
            if "if" in before:
                self.assertIn(before["if"].removeprefix("${{ ").removesuffix(" }}"), step["if"], name)
            self.assertFalse(any("actions-checkout@" not in other.get("uses", "x") and "run" in other
                                 and "not selected" not in other.get("name", "")
                                 and "Resolve" not in other.get("name", "")
                                 and "Reuse exact PR-head" not in other.get("name", "")
                                 for other in steps[:asks[0]]), name)
        self.assertEqual(carrying, self.COSTLY)
        # A job added behind the build or the Kind builds must ask too.
        for name, job_ in self.jobs.items():
            needs = job_.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            if set(needs) & self.COSTLY and name != "required-verification":
                self.assertIn(name, self.COSTLY, name)

    def test_the_watcher_ends_quietly_before_its_runner_stops_it(self) -> None:
        # A light runner kills a task after 25 minutes, and a killed watcher
        # shows as a failed check (run 21980's rerun). Its own deadline comes
        # first, then the job's timeout, then the runner's limit.
        for _, job_ in self.links():
            timeout = job_["timeout-minutes"]
            self.assertLess(watcher.DEADLINE_SECONDS + 2 * watcher.POLL_SECONDS, timeout * 60)
            self.assertLess(timeout, watcher.LIGHT_TASK_LIMIT_MINUTES)
            self.assertIn("UNTRUSTED_LIGHT", job_["runs-on"])
        # The chain covers main's verifying p50 (65 min, 2026-10-25).
        self.assertGreaterEqual(watcher.WATCH_LINKS * watcher.DEADLINE_SECONDS, 65 * 60)

    def test_the_jobs_it_ignores_are_ci_yamls_own(self) -> None:
        names = {job_["name"] for job_ in self.jobs.values()}
        self.assertTrue(watcher.NOT_CHECKS <= names, watcher.NOT_CHECKS - names)
        self.assertIn(watcher.BUILD_ARCHIVE_JOB, names)

    def test_contracts_and_standard_get_main_s_one_rerun_and_policy_does_not(self) -> None:
        # Contracts left Standard for its own job (infra#1534); as part of
        # Standard its first failure on main was rerun once, and still is.
        names = {job_["name"] for job_ in self.jobs.values()}
        for name in ("Contracts verification", "Standard verification"):
            self.assertIn(name, names)
            self.assertRegex(name, watcher.RETRYABLE_RE)
        for shard in ("Design fixtures verification (1/2)", "Design fixtures verification (2/2)"):
            self.assertRegex(shard, watcher.RETRYABLE_RE)
        self.assertNotRegex("Policy verification", watcher.RETRYABLE_RE)

    def test_no_job_cancels_its_own_run(self) -> None:
        # #3126: a failing job that cancels its own run is relabelled cancelled.
        watchers = {"fail-fast", *(f"fail-fast-{link}" for link in range(2, watcher.WATCH_LINKS + 1))}
        for name, job_ in self.jobs.items():
            if name in watchers:
                continue
            for step in job_.get("steps", []):
                self.assertNotIn("/cancel", step.get("run", ""), name)


if __name__ == "__main__":
    unittest.main(verbosity=1)

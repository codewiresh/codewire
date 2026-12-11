"""Browser and browser-session wrapper tests with generated messages."""
import unittest

from codewire.browser import (
    CREATE_SESSION_TIMEOUT_MS,
    START_TIMEOUT_MS,
    Browser,
    BrowserSessions,
    browser_session_to_dict,
    browser_to_dict,
)
from codewire.v1 import environment_browser_pb2 as pb

CDP_URL = "wss://cdp.example.test/connect?token=cwb_test"


def running_browser():
    browser = pb.EnvironmentBrowser(
        state=pb.ENVIRONMENT_BROWSER_STATE_RUNNING,
        running=pb.EnvironmentBrowserRunning(
            port=9222, headless=True, viewport_width=1280, viewport_height=720
        ),
    )
    browser.running.started_at.FromJsonString("2026-12-11T10:00:00Z")
    return browser


def running_session():
    session = pb.BrowserSession(
        session_id="env",
        org_id="org",
        status=pb.BROWSER_SESSION_STATUS_RUNNING,
        headless=True,
        viewport_width=1280,
        viewport_height=720,
        labels={"team": "qa"},
    )
    session.created_at.FromJsonString("2026-12-11T10:00:00Z")
    session.expires_at.FromJsonString("2026-12-11T10:15:00Z")
    return session


class FakeContext:
    def __init__(self):
        self.transport = self
        self.calls = []
        self.omit = False

    def client(self, _):
        return self

    def resolve_org_id(self):
        return "org"

    def close(self):
        pass

    def start_browser(self):
        pass

    def get_browser(self):
        pass

    def mint_browser_connect_url(self):
        pass

    def stop_browser(self):
        pass

    def create_browser_session(self):
        pass

    def get_browser_session(self):
        pass

    def list_browser_sessions(self):
        pass

    def destroy_browser_session(self):
        pass

    def get_browser_session_connect_url(self):
        pass

    def unary(self, call, request, *, timeout_ms=None):
        name = call.__name__
        self.calls.append((name, request, timeout_ms))
        if name == "start_browser":
            if self.omit:
                return pb.StartBrowserResponse()
            resp = pb.StartBrowserResponse(browser=running_browser(), connect_url=CDP_URL)
            resp.connect_url_expires_at.FromJsonString("2026-12-11T10:15:00Z")
            return resp
        if name == "get_browser":
            return pb.GetBrowserResponse(browser=running_browser())
        if name == "mint_browser_connect_url":
            resp = pb.MintBrowserConnectUrlResponse(connect_url=CDP_URL)
            resp.expires_at.FromJsonString("2026-12-11T10:15:00Z")
            return resp
        if name == "stop_browser":
            return pb.StopBrowserResponse(
                browser=pb.EnvironmentBrowser(state=pb.ENVIRONMENT_BROWSER_STATE_STOPPED)
            )
        if name == "create_browser_session":
            if self.omit:
                return pb.CreateBrowserSessionResponse()
            resp = pb.CreateBrowserSessionResponse(
                session=running_session(), connect_url=CDP_URL
            )
            resp.connect_url_expires_at.FromJsonString("2026-12-11T10:15:00Z")
            return resp
        if name == "get_browser_session":
            resp = pb.GetBrowserSessionResponse(
                session=running_session(),
                connect_url=CDP_URL if request.include_connect_url else "",
            )
            if request.include_connect_url:
                resp.connect_url_expires_at.FromJsonString("2026-12-11T10:15:00Z")
            return resp
        if name == "list_browser_sessions":
            return pb.ListBrowserSessionsResponse(sessions=[running_session()])
        if name == "destroy_browser_session":
            return pb.DestroyBrowserSessionResponse(
                session=pb.BrowserSession(
                    session_id="env",
                    org_id="org",
                    status=pb.BROWSER_SESSION_STATUS_COMPLETED,
                )
            )
        resp = pb.GetBrowserSessionConnectUrlResponse(connect_url=CDP_URL)
        resp.expires_at.FromJsonString("2026-12-11T10:15:00Z")
        return resp


class BrowserTest(unittest.TestCase):
    def test_environment_browser_lifecycle(self):
        ctx = FakeContext()
        browser = Browser(ctx, "env")
        started = browser.start(headless=False, viewport_width=1440, viewport_height=900)
        self.assertEqual(started["connect_url"], CDP_URL)
        self.assertEqual(started["connect_url_expires_at"], "2026-12-11T10:15:00Z")
        self.assertEqual(started["browser"]["state"], "running")
        self.assertEqual(started["browser"]["running"]["port"], 9222)
        self.assertEqual(ctx.calls[0][2], START_TIMEOUT_MS)

        self.assertEqual(browser.get()["state"], "running")
        self.assertEqual(browser.mint_connect_url()["connect_url"], CDP_URL)
        self.assertEqual(browser.stop(), {"state": "stopped"})

    def test_browser_sessions_lifecycle(self):
        ctx = FakeContext()
        sessions = BrowserSessions(ctx)
        created = sessions.create(timeout_seconds=600, labels={"team": "qa"})
        self.assertEqual(created["session"]["status"], "running")
        self.assertEqual(created["session"]["labels"], {"team": "qa"})
        self.assertEqual(created["connect_url"], CDP_URL)
        self.assertEqual(ctx.calls[0][2], CREATE_SESSION_TIMEOUT_MS)

        got = sessions.get("env", include_connect_url=True)
        self.assertEqual(got["connect_url"], CDP_URL)
        self.assertEqual(len(sessions.list()), 1)
        self.assertEqual(sessions.get_connect_url("env")["connect_url"], CDP_URL)
        self.assertEqual(sessions.destroy("env")["status"], "completed")

    def test_converters_cover_all_proto_fields_and_states(self):
        self.assertEqual(
            [f.name for f in pb.EnvironmentBrowser.DESCRIPTOR.fields],
            ["state", "unavailable_reason", "running"],
        )
        self.assertEqual(
            [f.name for f in pb.EnvironmentBrowserRunning.DESCRIPTOR.fields],
            ["port", "headless", "viewport_width", "viewport_height", "started_at"],
        )
        self.assertEqual(
            [f.name for f in pb.BrowserSession.DESCRIPTOR.fields],
            [
                "session_id",
                "org_id",
                "status",
                "headless",
                "viewport_width",
                "viewport_height",
                "created_at",
                "expires_at",
                "ended_at",
                "labels",
            ],
        )
        self.assertEqual(
            browser_to_dict(
                pb.EnvironmentBrowser(
                    state=pb.ENVIRONMENT_BROWSER_STATE_UNAVAILABLE,
                    unavailable_reason="no chromium",
                )
            ),
            {"state": "unavailable", "unavailable_reason": "no chromium"},
        )
        self.assertEqual(
            browser_session_to_dict(
                pb.BrowserSession(status=pb.BROWSER_SESSION_STATUS_TIMED_OUT)
            )["status"],
            "timed_out",
        )


if __name__ == "__main__":
    unittest.main()

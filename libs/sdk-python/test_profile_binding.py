"""One-call personal profile binding through the generated Connect codec."""

import unittest

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError

from codewire import Codewire
from codewire import _convert
from codewire.v1 import access_profile_pb2 as profile_pb
from codewire.v1 import environment_pb2 as env_pb
from codewire.v1.access_profile_connect import AccessProfileServiceWSGIApplication
from codewire.v1.environment_connect import EnvironmentServiceWSGIApplication


class _CombinedWSGI:
    def __init__(self, env_app, profile_app):
        self._env_app = env_app
        self._profile_app = profile_app

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path.startswith("/codewire.v1.AccessProfileService/"):
            return self._profile_app(environ, start_response)
        return self._env_app(environ, start_response)


class _ProfileFixture:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, "unused synthetic method")

        return unimplemented

    def get_access_profile(self, request, ctx):
        self.calls.append(("GetAccessProfile", ctx.request_headers.get("authorization"), request))
        return profile_pb.GetAccessProfileResponse(
            access_profile=profile_pb.AccessProfile(
                id="11111111-1111-1111-1111-111111111111",
                name="work",
                revision=11,
            )
        )

    def create_environment(self, request, ctx):
        self.calls.append(("CreateEnvironment", ctx.request_headers.get("authorization"), request))
        return env_pb.CreateEnvironmentResponse(
            environment=env_pb.Environment(
                id="env-bound",
                org_id="organization-one",
                source_selection=_convert.environment_source_selection_from_dict(
                    {
                        "credentials": {"profile": request.project_spec.credentials.profile},
                        "profile_revision": request.expected_profile_revision,
                    }
                ),
            )
        )


class ProfileBindingTestCase(unittest.TestCase):
    def setUp(self):
        self.fixture = _ProfileFixture()
        app = _CombinedWSGI(
            EnvironmentServiceWSGIApplication(self.fixture),
            AccessProfileServiceWSGIApplication(self.fixture),
        )
        self.http = httpx.Client(transport=httpx.WSGITransport(app=app))

    def tearDown(self):
        self.http.close()

    def test_refusals_happen_before_any_request(self):
        with Codewire(
            api_key="cw_synthetic",
            organization_id="organization-one",
            api_url="https://sdk.example.test",
            http_client=self.http,
        ) as api_client:
            with self.assertRaisesRegex(ValueError, "CODEWIRE_JWT_TOKEN.*cw auth token"):
                api_client.environments.create(
                    project_spec={"schema_version": 1, "working_directory": "/workspace"},
                    profile="work",
                    confirm_personal_credentials=True,
                )

        with Codewire(
            jwt_token="ut_synthetic",
            organization_id="organization-one",
            api_url="https://sdk.example.test",
            http_client=self.http,
        ) as token_client:
            with self.assertRaisesRegex(ValueError, "confirm_personal_credentials"):
                token_client.environments.create(
                    project_spec={"schema_version": 1, "working_directory": "/workspace"},
                    profile="work",
                )
            with self.assertRaisesRegex(ValueError, "local credential profiles"):
                token_client.environments.create(
                    project_spec={"schema_version": 1, "working_directory": "/workspace"},
                    profile="local:work",
                    confirm_personal_credentials=True,
                )
            with self.assertRaisesRegex(ValueError, "do not set project_spec.credentials"):
                token_client.environments.create(
                    project_spec={"schema_version": 1, "working_directory": "/workspace"},
                    profile="work",
                    expected_profile_revision=3,
                    confirm_personal_credentials=True,
                )

        self.assertEqual(self.fixture.calls, [])

    def test_user_token_binds_profile_by_name_and_id(self):
        with Codewire(
            jwt_token="ut_synthetic",
            organization_id="organization-one",
            api_url="https://sdk.example.test",
            http_client=self.http,
        ) as token_client:
            env = token_client.environments.create(
                name="bound-agent",
                project_spec={"schema_version": 1, "image": "workspace", "working_directory": "/workspace"},
                profile="work",
                confirm_personal_credentials=True,
            )
            self.assertEqual(env.id, "env-bound")
            self.assertEqual(len(self.fixture.calls), 2)
            method0, auth0, req0 = self.fixture.calls[0]
            self.assertEqual(method0, "GetAccessProfile")
            self.assertEqual(auth0, "Bearer ut_synthetic")
            self.assertEqual(req0.name, "work")
            method1, auth1, req1 = self.fixture.calls[1]
            self.assertEqual(method1, "CreateEnvironment")
            self.assertEqual(auth1, "Bearer ut_synthetic")
            self.assertEqual(
                req1.project_spec.credentials.profile,
                "platform:id:11111111-1111-1111-1111-111111111111",
            )
            self.assertEqual(req1.expected_profile_revision, 11)
            self.assertTrue(req1.confirm_personal_credentials)

            self.fixture.calls.clear()
            token_client.environments.create(
                project_spec={"schema_version": 1, "working_directory": "/workspace"},
                profile="id:11111111-1111-1111-1111-111111111111",
                confirm_personal_credentials=True,
            )
            self.assertEqual(self.fixture.calls[0][2].access_profile_id, "11111111-1111-1111-1111-111111111111")


if __name__ == "__main__":
    unittest.main()

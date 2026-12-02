"""Environment labels through the generated Connect codec (#5804)."""

import unittest

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError, ErrorDetail
from google.rpc.error_details_pb2 import BadRequest
from protobuf.wkt import Any

from codewire import Codewire, CodewireError
from codewire import _convert
from codewire.v1 import environment_pb2 as pb
from codewire.v1.environment_connect import EnvironmentServiceWSGIApplication


REFUSAL = "an environment has at most 64 labels; this would leave 65"


class LabelFixture:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, "unused synthetic method")
        return unimplemented

    def record(self, method, request, ctx):
        if ctx.request_headers.get("authorization") != "Bearer synthetic-labels-user":
            raise ConnectError(Code.UNAUTHENTICATED, "unauthorized")
        self.calls.append((method, request))

    @staticmethod
    def environment(env_id, labels):
        return pb.Environment(
            id=env_id, org_id="organization-one", labels=labels,
            source_selection=_convert.environment_source_selection_from_dict({}),
        )

    def create_environment(self, request, ctx):
        self.record("CreateEnvironment", request, ctx)
        return pb.CreateEnvironmentResponse(
            environment=self.environment("env-a", request.labels)
        )

    def list_environments(self, request, ctx):
        self.record("ListEnvironments", request, ctx)
        return pb.ListEnvironmentsResponse(environments=[
            self.environment("env-a", {"team": "search", "job": "nightly"}),
            self.environment("env-b", {}),
        ])

    def update_environment_labels(self, request, ctx):
        self.record("UpdateEnvironmentLabels", request, ctx)
        if request.environment_id == "refused":
            violation = BadRequest(field_violations=[
                BadRequest.FieldViolation(field="labels", description=REFUSAL)
            ])
            raise ConnectError(Code.INVALID_ARGUMENT, "validation failed", [
                ErrorDetail(Any(
                    type_url="type.googleapis.com/google.rpc.BadRequest",
                    value=violation.SerializeToString(),
                ))
            ])
        if request.replace:
            return pb.UpdateEnvironmentLabelsResponse(labels=request.set)
        return pb.UpdateEnvironmentLabelsResponse(labels={"team": "billing"})


class EnvironmentLabelsTestCase(unittest.TestCase):
    def setUp(self):
        self.fixture = LabelFixture()
        self.http = httpx.Client(transport=httpx.WSGITransport(
            app=EnvironmentServiceWSGIApplication(self.fixture)
        ))
        self.cw = Codewire(
            api_key="synthetic-labels-user", org_id="organization-one",
            base_url="https://sdk.example.test", http_client=self.http,
        )

    def tearDown(self):
        self.cw.close()
        self.http.close()

    def test_create_sends_labels_and_every_environment_returns_its_own(self):
        env = self.cw.environments.create(
            project_spec={"schema_version": 1, "working_directory": "/workspace"},
            labels={"team": "search", "job": "nightly"},
        )
        _, request = self.fixture.calls[-1]
        self.assertEqual(dict(request.labels), {"team": "search", "job": "nightly"})
        self.assertEqual(env.labels, {"team": "search", "job": "nightly"})

        listed = self.cw.environments.list()
        self.assertEqual(
            [environment.labels for environment in listed],
            [{"team": "search", "job": "nightly"}, {}],
        )

    def test_no_or_empty_filter_lists_everything_and_a_filter_is_sent_whole(self):
        self.cw.environments.list()
        self.cw.environments.list(labels={})
        self.cw.environments.list(labels={"team": "search", "job": "nightly"})
        filters = [dict(request.labels) for _, request in self.fixture.calls]
        self.assertEqual(filters, [{}, {}, {"team": "search", "job": "nightly"}])

    def test_update_labels_sends_the_change_and_returns_the_labels_it_leaves(self):
        replaced = self.cw.environments.update_labels(
            "env-b", set={"team": "search"}, replace=True
        )
        self.assertEqual(replaced, {"team": "search"})
        _, request = self.fixture.calls[-1]
        self.assertEqual(
            (request.environment_id, dict(request.set), list(request.remove), request.replace),
            ("env-b", {"team": "search"}, [], True),
        )
        changed = self.cw.environments.update_labels(
            "env-b", set={"team": "billing"}, remove=["owner"]
        )
        self.assertEqual(changed, {"team": "billing"})
        _, request = self.fixture.calls[-1]
        self.assertEqual(list(request.remove), ["owner"])
        self.assertFalse(request.replace)

    def test_a_refused_change_carries_the_servers_message(self):
        with self.assertRaises(CodewireError) as refused:
            self.cw.environments.update_labels("refused", set={"k65": "v"})
        self.assertEqual(refused.exception.status, 400)
        self.assertEqual(
            refused.exception.violations, [{"field": "labels", "description": REFUSAL}]
        )


if __name__ == "__main__":
    unittest.main()

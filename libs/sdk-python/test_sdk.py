"""Tests for the Codewire Python SDK using in-process Connect services."""

import io
import os
import sys
import threading
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from unittest.mock import patch
from test_access_profiles import AccessProfilesTestCase
from test_artifacts import ArtifactsTest
from test_network_policies import NetworkPoliciesTestCase
from test_sandbox_identity import SandboxIdentityTestCase
from test_audit import AuditTestCase
from test_credentials import CredentialsTestCase
from test_environment_sources import EnvironmentSourcesTestCase
from test_environment_labels import EnvironmentLabelsTestCase
from test_profile_binding import ProfileBindingTestCase
from test_sandbox import SandboxTestCase
from test_code_interpreter import CodeInterpreterTestCase
from test_settings import SettingsTestCase

import httpx
from connectrpc.code import Code
from connectrpc.errors import ConnectError, ErrorDetail
from google.protobuf.timestamp_pb2 import Timestamp
from google.rpc.error_details_pb2 import BadRequest, ErrorInfo
from protobuf.wkt import Any

from codewire import Codewire, CodewireError
from codewire.environment import Environment
from codewire.v1.api_key_connect import ApiKeyServiceWSGIApplication
from codewire.v1.api_key_pb2 import (
    ApiKey,
    CreateApiKeyResponse,
    DeleteApiKeyResponse,
    ListApiKeysResponse,
    UpdateApiKeyResponse,
)
from codewire.v1.common_pb2 import (
    ProjectSkillSource,
    ProjectStoragePlacement,
    ProjectSpec,
)
from codewire.v1.environment_connect import EnvironmentServiceWSGIApplication
from codewire.v1.environment_pb2 import (
    CreateEnvironmentResponse,
    DeleteEnvironmentResponse,
    DesiredState,
    Environment as ProtoEnvironment,
    EnvironmentResizeOperation,
    EnvironmentResizeExecutionMode,
    EnvironmentResizePlan,
    EnvironmentResizeOperationState,
    EnvironmentResources,
    EnvironmentState,
    GetEnvironmentResponse,
    GetEnvironmentResizeOperationResponse,
    PlanEnvironmentResizeResponse,
    ListEnvironmentsResponse,
    ResizeEnvironmentResponse,
    ResumeEnvironmentResponse,
    StartEnvironmentResponse,
    StopEnvironmentResponse,
    SuspendEnvironmentResponse,
    IsolationTier,
)
from codewire.v1.exec_connect import ExecServiceWSGIApplication
from codewire.v1.exec_pb2 import ExecResponse
from codewire.v1.file_connect import FileServiceWSGIApplication
from codewire.v1.file_pb2 import (
    DownloadFileResponse,
    FileEntry,
    ListFilesResponse,
    MkdirResponse,
    RemoveResponse,
    StatFileResponse,
    UploadFilePartResponse,
    UploadFileResponse,
    WriteFilesResponse,
)
from codewire.v1.port_connect import PortServiceWSGIApplication
from codewire.v1.port_pb2 import (
    CreatePortResponse,
    DeletePortResponse,
    ListPortsResponse,
    Port,
    PortAccess,
)
from codewire.v1.preset_connect import PresetServiceWSGIApplication
from codewire.v1.preset_pb2 import (
    CreatePresetResponse,
    DeletePresetResponse,
    GetPresetResponse,
    ListPresetsResponse,
    Preset,
    UpdatePresetResponse,
)
from codewire.v1.secret_connect import SecretServiceWSGIApplication
from codewire.v1.secret_pb2 import (
    CreateSecretProjectEnvironmentResponse,
    CreateSecretProjectResponse,
    DeleteProjectEnvironmentSecretResponse,
    DeleteProjectSecretResponse,
    DeleteSecretProjectEnvironmentResponse,
    DeleteSecretProjectResponse,
    DeleteSecretResponse,
    DeleteUserSecretResponse,
    ListProjectEnvironmentSecretsResponse,
    ListProjectSecretsResponse,
    ListSecretProjectEnvironmentsResponse,
    ListSecretProjectsResponse,
    ListSecretsResponse,
    ListUserSecretsResponse,
    PreviewWorkloadSecretResolutionRequest,
    PreviewWorkloadSecretResolutionResponse,
    RenameProjectEnvironmentSecretResponse,
    RenameProjectSecretResponse,
    RenameSecretProjectEnvironmentResponse,
    RenameSecretResponse,
    RenameUserSecretResponse,
    ResolvedWorkloadSecretMetadata,
    SecretBasicPresentation,
    SecretBinding,
    SecretMetadata,
    SecretProject,
    SecretProjectEnvironment,
    SelectedByEnvironment,
    SetProjectEnvironmentSecretResponse,
    SetProjectSecretResponse,
    SetSecretResponse,
    SetUserSecretResponse,
    WorkloadSecretSource,
)


ENV_JSON = {
    "id": "env_123",
    "org_id": "org_test",
    "state": "running",
    "desired_state": "running",
    "type": "sandbox",
    "created_by": "user_1",
    "preset_id": "preset_1",
    "recoverable": True,
    "state_changed_at": "2026-01-01T00:00:00Z",
    "cpu_millicores": 2000,
    "memory_mb": 4096,
    "disk_gb": 20,
    "total_running_seconds": 0,
    "created_at": "2026-01-01T00:00:00Z",
    "retry_count": 0,
    "isolation_tier": "confidential",
}

PRESET_JSON = {
    "id": "preset_1",
    "org_id": "org_test",
    "name": "Go",
    "build_status": "ready",
    "official": False,
    "created_at": "2026-01-01T00:00:00Z",
}


def _project_input(preset: str = "python") -> dict:
    return {
        "schema_version": 1,
        "preset": preset,
        "working_directory": "/workspace",
    }


def _timestamp(value: str) -> Timestamp:
    timestamp = Timestamp()
    timestamp.FromJsonString(value)
    return timestamp


def _connect_detail(message: BadRequest | ErrorInfo) -> ErrorDetail:
    return ErrorDetail(
        Any(
            type_url=f"type.googleapis.com/{message.DESCRIPTOR.full_name}",
            value=message.SerializeToString(),
        )
    )


def _api_key(*, disabled: bool = False) -> ApiKey:
    value = ApiKey(
        id="key_1",
        user_id="user_1",
        org_id="org_test",
        name="test",
        key_prefix="cw_abc",
        scopes=[],
        permissions=["write:environments", "delete:environments"],
        created_at=_timestamp("2026-01-01T00:00:00.987654321Z"),
    )
    if disabled:
        value.disabled_at.CopyFrom(_timestamp("2026-01-02T00:00:00Z"))
    return value


class ApiKeyServiceFixture:
    """In-process generated Connect app for the API-key transport fixture."""

    @staticmethod
    def _require_auth(ctx):
        if ctx.request_headers.get("authorization") != "Bearer test-key":
            raise ConnectError(Code.UNAUTHENTICATED, "unauthorized")

    def list_api_keys(self, request, ctx):
        self._require_auth(ctx)
        if request.org_id != "org_test":
            raise ConnectError(Code.NOT_FOUND, "organization not found")
        return ListApiKeysResponse(api_keys=[_api_key()])

    def create_api_key(self, request, ctx):
        self._require_auth(ctx)
        if request.name == "invalid":
            raise ConnectError(
                Code.INVALID_ARGUMENT,
                "invalid API key",
                [
                    _connect_detail(
                        BadRequest(
                            field_violations=[
                                BadRequest.FieldViolation(
                                    field="name", description="must not be blank"
                                )
                            ]
                        )
                    ),
                    _connect_detail(
                        ErrorInfo(metadata={"request_id": "req_api_key"})
                    ),
                ],
            )
        key = _api_key()
        # Unset stands for the role's default here; a set is echoed back.
        if request.HasField("permissions"):
            del key.permissions[:]
            key.permissions.extend(request.permissions.names)
        return CreateApiKeyResponse(api_key=key, key="cw_abc123")

    def update_api_key(self, request, ctx):
        self._require_auth(ctx)
        if not request.HasField("disabled"):
            raise ConnectError(Code.INVALID_ARGUMENT, "disabled is required")
        return UpdateApiKeyResponse(api_key=_api_key(disabled=request.disabled))

    def delete_api_key(self, request, ctx):
        self._require_auth(ctx)
        if request.key_id == "missing":
            raise ConnectError(Code.NOT_FOUND, "not found")
        return DeleteApiKeyResponse()


class RecordingHTTPTransport(httpx.BaseTransport):
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self._transport = httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._transport.handle_request(request)

    def close(self) -> None:
        self._transport.close()


def _environment(data: dict | None = None) -> ProtoEnvironment:
    value = data or ENV_JSON
    states = {
        "running": EnvironmentState.ENVIRONMENT_STATE_RUNNING,
        "provisioning": EnvironmentState.ENVIRONMENT_STATE_CREATING,
        "error": EnvironmentState.ENVIRONMENT_STATE_ERROR,
        "destroyed": EnvironmentState.ENVIRONMENT_STATE_DESTROYED,
    }
    return ProtoEnvironment(
        id=value["id"],
        org_id=value["org_id"],
        preset_id=value.get("preset_id", ""),
        type=value["type"],
        created_by=value["created_by"],
        state=states[value["state"]],
        desired_state=DesiredState.DESIRED_STATE_STARTED,
        error_reason=value.get("error_reason", ""),
        recoverable=value["recoverable"],
        state_changed_at=_timestamp(value["state_changed_at"]),
        cpu_millicores=value["cpu_millicores"],
        memory_mb=value["memory_mb"],
        disk_gb=value["disk_gb"],
        total_running_seconds=value["total_running_seconds"],
        created_at=_timestamp(value["created_at"]),
        retry_count=value["retry_count"],
        isolation_tier=IsolationTier.Value(
            f"ISOLATION_TIER_{value.get('isolation_tier', 'standard').upper()}"
        ),
    )


def _preset() -> Preset:
    return Preset(
        id=PRESET_JSON["id"],
        org_id=PRESET_JSON["org_id"],
        name=PRESET_JSON["name"],
        build_status=PRESET_JSON["build_status"],
        official=PRESET_JSON["official"],
        created_at=_timestamp(PRESET_JSON["created_at"]),
        project_spec=ProjectSpec(
            schema_version=1,
            working_directory="/workspace",
        ),
    )


class ControlPlaneFixture:
    """Generated Connect service doubles for the unchanged public drivers."""

    uploaded_files: dict[str, bytes] = {}
    write_calls: list[list[tuple[str, bytes]]] = []
    mkdir_calls: list[tuple[str, bool, int]] = []
    remove_calls: list[tuple[str, bool, bool]] = []
    part_uploads: dict[str, dict] = {}
    env_get_count = 0
    env_get_sequence: list[dict] | None = None
    last_create_isolation_tier = IsolationTier.ISOLATION_TIER_UNSPECIFIED
    last_create_project_spec: ProjectSpec | None = None
    last_create_preset_project_spec: ProjectSpec | None = None
    last_update_preset_project_spec: ProjectSpec | None = None
    last_preview_request: PreviewWorkloadSecretResolutionRequest | None = None
    secret_sets: list = []

    def __getattr__(self, name):
        def unimplemented(*args, **kwargs):
            raise ConnectError(Code.UNIMPLEMENTED, f"fixture method not used: {name}")

        return unimplemented

    @staticmethod
    def _require_auth(ctx) -> None:
        if ctx.request_headers.get("authorization") != "Bearer test-key":
            raise ConnectError(Code.UNAUTHENTICATED, "unauthorized")

    def list_api_keys(self, request, ctx):
        return ApiKeyServiceFixture().list_api_keys(request, ctx)

    def create_api_key(self, request, ctx):
        return ApiKeyServiceFixture().create_api_key(request, ctx)

    def update_api_key(self, request, ctx):
        return ApiKeyServiceFixture().update_api_key(request, ctx)

    def delete_api_key(self, request, ctx):
        return ApiKeyServiceFixture().delete_api_key(request, ctx)

    def list_environments(self, request, ctx):
        self._require_auth(ctx)
        return ListEnvironmentsResponse(environments=[_environment()])

    def create_environment(self, request, ctx):
        self._require_auth(ctx)
        type(self).last_create_isolation_tier = request.isolation_tier
        type(self).last_create_project_spec = ProjectSpec()
        if request.HasField("project_spec"):
            type(self).last_create_project_spec.CopyFrom(request.project_spec)
        return CreateEnvironmentResponse(environment=_environment())

    def get_environment(self, request, ctx):
        self._require_auth(ctx)
        if request.environment_id == "nonexistent-id":
            raise ConnectError(Code.NOT_FOUND, "not found")
        if self.env_get_sequence is not None:
            index = min(self.env_get_count, len(self.env_get_sequence) - 1)
            self.env_get_count += 1
            return GetEnvironmentResponse(environment=_environment(self.env_get_sequence[index]))
        return GetEnvironmentResponse(environment=_environment())

    def delete_environment(self, request, ctx):
        self._require_auth(ctx)
        return DeleteEnvironmentResponse()

    def stop_environment(self, request, ctx):
        self._require_auth(ctx)
        return StopEnvironmentResponse(status="stopped")

    def start_environment(self, request, ctx):
        self._require_auth(ctx)
        return StartEnvironmentResponse(status="started")

    def suspend_environment(self, request, ctx):
        self._require_auth(ctx)
        return SuspendEnvironmentResponse(status="suspended")

    def resume_environment(self, request, ctx):
        self._require_auth(ctx)
        return ResumeEnvironmentResponse(status="resumed")

    @staticmethod
    def _resize_operation(request_id: str = "req_resize") -> EnvironmentResizeOperation:
        return EnvironmentResizeOperation(
            id="resize_1",
            environment_id="env_123",
            request_id=request_id,
            previous_resources=EnvironmentResources(
                cpu_millicores=2000, memory_mb=4096, disk_gb=20
            ),
            desired_resources=EnvironmentResources(
                cpu_millicores=3000, memory_mb=6144, disk_gb=30
            ),
            last_applied_resources=EnvironmentResources(
                cpu_millicores=3000, memory_mb=6144, disk_gb=30
            ),
            state=EnvironmentResizeOperationState.ENVIRONMENT_RESIZE_OPERATION_STATE_COMPLETED,
            created_at=_timestamp("2026-01-02T00:00:00Z"),
            updated_at=_timestamp("2026-01-02T00:01:00Z"),
            completed_at=_timestamp("2026-01-02T00:01:00Z"),
        )

    def resize_environment(self, request, ctx):
        self._require_auth(ctx)
        return ResizeEnvironmentResponse(
            operation=self._resize_operation(request.request_id),
            environment=_environment(),
        )

    def plan_environment_resize(self, request, ctx):
        self._require_auth(ctx)
        return PlanEnvironmentResizeResponse(
            plan=EnvironmentResizePlan(
                previous_resources=EnvironmentResources(
                    cpu_millicores=2000, memory_mb=4096, disk_gb=20
                ),
                desired_resources=EnvironmentResources(
                    cpu_millicores=request.cpu_millicores,
                    memory_mb=request.memory_mb,
                    disk_gb=request.disk_gb,
                ),
                execution_mode=EnvironmentResizeExecutionMode.ENVIRONMENT_RESIZE_EXECUTION_MODE_IN_PLACE,
                reason="runtime supports live resize",
            ),
            environment=_environment(),
        )

    def get_environment_resize_operation(self, request, ctx):
        self._require_auth(ctx)
        return GetEnvironmentResizeOperationResponse(
            operation=self._resize_operation(),
            environment=_environment(),
        )

    def exec(self, request, ctx):
        self._require_auth(ctx)
        return ExecResponse(exit_code=0, stdout=b"hello\n", stderr=b"")

    def list_files(self, request, ctx):
        self._require_auth(ctx)
        return ListFilesResponse(
            entries=[
                FileEntry(
                    name="test.txt",
                    is_dir=False,
                    size=10,
                    mode=0o644,
                    mod_time=_timestamp("2026-01-01T00:00:00Z"),
                )
            ]
        )

    def stat_file(self, request, ctx):
        self._require_auth(ctx)
        if (request.org_id, request.environment_id) != ("org_test", "env_123"):
            raise ConnectError(Code.PERMISSION_DENIED, "access denied")
        if request.path == "/workspace/f.txt":
            return StatFileResponse(
                entry=FileEntry(
                    name="f.txt",
                    size=5,
                    mode=0o100644,
                    mod_time=_timestamp("2026-01-01T00:00:00Z"),
                )
            )
        if request.path == "/workspace/link":
            return StatFileResponse(
                entry=FileEntry(name="link", size=5, mode=0o120777)
            )
        if request.path == "/workspace/missing":
            raise ConnectError(
                Code.NOT_FOUND,
                "file not found",
                [_connect_detail(ErrorInfo(reason="FILE_NOT_FOUND"))],
            )
        if request.path == "/workspace/no-org":
            raise ConnectError(Code.NOT_FOUND, "organization not found")
        if request.path == "/workspace/other-reason":
            raise ConnectError(
                Code.NOT_FOUND,
                "environment not found",
                [_connect_detail(ErrorInfo(reason="ENVIRONMENT_NOT_FOUND"))],
            )
        raise ConnectError(Code.INVALID_ARGUMENT, "file path is invalid or denied")

    def write_files(self, request, ctx):
        self._require_auth(ctx)
        if (request.org_id, request.environment_id) != ("org_test", "env_123"):
            raise ConnectError(Code.PERMISSION_DENIED, "access denied")
        self.write_calls.append([(file.path, file.content) for file in request.files])
        if len(request.files) > 1000:
            raise ConnectError(Code.INVALID_ARGUMENT, "validation failed")
        return WriteFilesResponse(
            files=[
                UploadFileResponse(path=file.path, size=len(file.content))
                for file in request.files
            ]
        )

    def download_file(self, request, ctx):
        self._require_auth(ctx)
        yield DownloadFileResponse(chunk=self.uploaded_files.get(request.path, b""))

    def upload_file(self, request, ctx):
        self._require_auth(ctx)
        header = None
        chunks: list[bytes] = []
        for item in request:
            if item.WhichOneof("payload") == "header":
                header = item.header
            else:
                chunks.append(item.chunk)
        assert header is not None
        data = b"".join(chunks)
        self.uploaded_files[header.path] = data
        return UploadFileResponse(path=header.path, size=len(data))

    def upload_file_part(self, request, ctx):
        self._require_auth(ctx)
        header = None
        chunks: list[bytes] = []
        for item in request:
            if item.WhichOneof("payload") == "header":
                header = item.header
            else:
                chunks.append(item.chunk)
        assert header is not None
        part = self.part_uploads.setdefault(
            header.upload_id,
            {"path": header.path, "data": bytearray(), "parts": 0, "finished": False},
        )
        if len(part["data"]) != header.offset:
            raise ConnectError(
                Code.FAILED_PRECONDITION,
                f"the upload holds {len(part['data'])} bytes; send the part that starts there",
            )
        part["data"].extend(b"".join(chunks))
        part["parts"] += 1
        part["finished"] = header.finish
        if header.finish:
            self.uploaded_files[header.path] = bytes(part["data"])
        return UploadFilePartResponse(
            path=header.path,
            upload_id=header.upload_id,
            size=len(part["data"]),
            finished=header.finish,
        )

    def mkdir(self, request, ctx):
        self._require_auth(ctx)
        self.mkdir_calls.append((request.path, request.parents, request.mode))
        return MkdirResponse(path=request.path)

    def remove(self, request, ctx):
        self._require_auth(ctx)
        self.remove_calls.append((request.path, request.recursive, request.force))
        return RemoveResponse()

    def list_ports(self, request, ctx):
        self._require_auth(ctx)
        return ListPortsResponse(ports=[self._port()])

    def create_port(self, request, ctx):
        self._require_auth(ctx)
        return CreatePortResponse(port=self._port())

    def delete_port(self, request, ctx):
        self._require_auth(ctx)
        return DeletePortResponse()

    @staticmethod
    def _port() -> Port:
        return Port(
            id="port_1",
            environment_id="env_123",
            port=8080,
            label="web",
            access=PortAccess.PORT_ACCESS_PUBLIC,
            created_at=_timestamp("2026-01-01T00:00:00Z"),
        )

    def list_presets(self, request, ctx):
        self._require_auth(ctx)
        return ListPresetsResponse(presets=[_preset()])

    def create_preset(self, request, ctx):
        self._require_auth(ctx)
        type(self).last_create_preset_project_spec = ProjectSpec()
        type(self).last_create_preset_project_spec.CopyFrom(request.project_spec)
        return CreatePresetResponse(preset=_preset())

    def get_preset(self, request, ctx):
        self._require_auth(ctx)
        return GetPresetResponse(preset=_preset())

    def update_preset(self, request, ctx):
        self._require_auth(ctx)
        type(self).last_update_preset_project_spec = ProjectSpec()
        if request.HasField("project_spec"):
            type(self).last_update_preset_project_spec.CopyFrom(request.project_spec)
        return UpdatePresetResponse(preset=_preset())

    def delete_preset(self, request, ctx):
        self._require_auth(ctx)
        return DeletePresetResponse()

    def list_secrets(self, request, ctx):
        self._require_auth(ctx)
        return ListSecretsResponse(secrets=[SecretMetadata(key="DB_URL")])

    def set_secret(self, request, ctx):
        self._require_auth(ctx)
        ControlPlaneFixture.secret_sets.append(request)
        return SetSecretResponse()

    def delete_secret(self, request, ctx):
        self._require_auth(ctx)
        return DeleteSecretResponse()

    def rename_secret(self, request, ctx):
        self._require_auth(ctx)
        return RenameSecretResponse()

    def list_user_secrets(self, request, ctx):
        self._require_auth(ctx)
        return ListUserSecretsResponse(
            secrets=[
                SecretMetadata(
                    key="TOKEN",
                    binding=SecretBinding(
                        hosts=["git.example.com"],
                        basic=SecretBasicPresentation(username="x-access-token"),
                        binding_generation=2,
                    ),
                )
            ]
        )

    def set_user_secret(self, request, ctx):
        self._require_auth(ctx)
        ControlPlaneFixture.secret_sets.append(request)
        return SetUserSecretResponse()

    def delete_user_secret(self, request, ctx):
        self._require_auth(ctx)
        return DeleteUserSecretResponse()

    def rename_user_secret(self, request, ctx):
        self._require_auth(ctx)
        return RenameUserSecretResponse()

    def list_secret_projects(self, request, ctx):
        self._require_auth(ctx)
        return ListSecretProjectsResponse(secret_projects=[self._project()])

    def create_secret_project(self, request, ctx):
        self._require_auth(ctx)
        return CreateSecretProjectResponse(secret_project=self._project())

    def delete_secret_project(self, request, ctx):
        self._require_auth(ctx)
        return DeleteSecretProjectResponse()

    def list_project_secrets(self, request, ctx):
        self._require_auth(ctx)
        return ListProjectSecretsResponse(secrets=[SecretMetadata(key="PROJECT_TOKEN")])

    def set_project_secret(self, request, ctx):
        self._require_auth(ctx)
        ControlPlaneFixture.secret_sets.append(request)
        return SetProjectSecretResponse()

    def delete_project_secret(self, request, ctx):
        self._require_auth(ctx)
        return DeleteProjectSecretResponse()

    def rename_project_secret(self, request, ctx):
        self._require_auth(ctx)
        return RenameProjectSecretResponse()

    def _project_env(self, name="prod"):
        return SecretProjectEnvironment(
            id="spe_1",
            secret_project_id="proj_1",
            org_id="org_test",
            name=name,
            secret_count=1,
            selected_by=[SelectedByEnvironment(id="env_1", name="api-1")],
        )

    def list_secret_project_environments(self, request, ctx):
        self._require_auth(ctx)
        return ListSecretProjectEnvironmentsResponse(environments=[self._project_env()])

    def create_secret_project_environment(self, request, ctx):
        self._require_auth(ctx)
        return CreateSecretProjectEnvironmentResponse(environment=self._project_env(request.name))

    def rename_secret_project_environment(self, request, ctx):
        self._require_auth(ctx)
        return RenameSecretProjectEnvironmentResponse(environment=self._project_env(request.new_name))

    def delete_secret_project_environment(self, request, ctx):
        self._require_auth(ctx)
        ControlPlaneFixture.secret_sets.append(request)
        return DeleteSecretProjectEnvironmentResponse()

    def list_project_environment_secrets(self, request, ctx):
        self._require_auth(ctx)
        return ListProjectEnvironmentSecretsResponse(secrets=[SecretMetadata(key="ENV_DB_URL")])

    def set_project_environment_secret(self, request, ctx):
        self._require_auth(ctx)
        ControlPlaneFixture.secret_sets.append(request)
        return SetProjectEnvironmentSecretResponse()

    def delete_project_environment_secret(self, request, ctx):
        self._require_auth(ctx)
        return DeleteProjectEnvironmentSecretResponse()

    def rename_project_environment_secret(self, request, ctx):
        self._require_auth(ctx)
        return RenameProjectEnvironmentSecretResponse()

    def preview_workload_secret_resolution(self, request, ctx):
        self._require_auth(ctx)
        type(self).last_preview_request = request
        if request.org_id != "org_test":
            raise ConnectError(Code.NOT_FOUND, "organization not found")
        return PreviewWorkloadSecretResolutionResponse(
            secrets=[
                ResolvedWorkloadSecretMetadata(
                    key="TOKEN",
                    source=WorkloadSecretSource.WORKLOAD_SECRET_SOURCE_USER,
                    overridden_sources=[
                        WorkloadSecretSource.WORKLOAD_SECRET_SOURCE_ORGANIZATION
                    ],
                )
            ]
        )

    @staticmethod
    def _project() -> SecretProject:
        return SecretProject(
            id="proj_1",
            org_id="org_test",
            name="myapp",
            created_at=_timestamp("2026-01-01T00:00:00Z"),
        )

FIXTURE = ControlPlaneFixture()
CONNECT_APPS = {
    "/codewire.v1.ApiKeyService/": ApiKeyServiceWSGIApplication(FIXTURE),
    "/codewire.v1.EnvironmentService/": EnvironmentServiceWSGIApplication(FIXTURE),
    "/codewire.v1.ExecService/": ExecServiceWSGIApplication(FIXTURE),
    "/codewire.v1.FileService/": FileServiceWSGIApplication(FIXTURE),
    "/codewire.v1.PortService/": PortServiceWSGIApplication(FIXTURE),
    "/codewire.v1.PresetService/": PresetServiceWSGIApplication(FIXTURE),
    "/codewire.v1.SecretService/": SecretServiceWSGIApplication(FIXTURE),
}


class MockHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length", 0)))
        chunks: list[bytes] = []
        while True:
            size = int(self.rfile.readline().split(b";", 1)[0], 16)
            if size == 0:
                self.rfile.readline()
                return b"".join(chunks)
            chunks.append(self.rfile.read(size))
            self.rfile.read(2)

    def _serve_connect(self):
        path, _, query = self.path.partition("?")
        app = next((app for prefix, app in CONNECT_APPS.items() if path.startswith(prefix)), None)
        if app is None:
            self.send_error(404)
            return
        environ = {
            "REQUEST_METHOD": self.command,
            "SCRIPT_NAME": "",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "SERVER_NAME": self.server.server_address[0],
            "SERVER_PORT": str(self.server.server_address[1]),
            "SERVER_PROTOCOL": self.request_version,
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(self._read_body()),
            "wsgi.errors": sys.stderr,
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
        }
        for name, value in self.headers.items():
            key = name.upper().replace("-", "_")
            environ[key if key in {"CONTENT_LENGTH", "CONTENT_TYPE"} else f"HTTP_{key}"] = value
        response: dict[str, object] = {}

        def start_response(status, headers, exc_info=None):
            response["status"] = status
            response["headers"] = headers

        chunks = app(environ, start_response)
        try:
            body = b"".join(chunks)
        finally:
            close = getattr(chunks, "close", None)
            if close is not None:
                close()
        self.send_response(int(str(response["status"]).split(" ", 1)[0]))
        for name, value in response["headers"]:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    do_GET = _serve_connect
    do_POST = _serve_connect
    do_PUT = _serve_connect
    do_PATCH = _serve_connect
    do_DELETE = _serve_connect


class SDKTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.daemon = True
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.cw = Codewire(
            api_key="test-key",
            org_id="org_test",
            base_url=cls.base_url,
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.cw.close()

    def test_environment_create(self):
        env = self.cw.environments.create(
            project_spec=_project_input(), isolation_tier="confidential"
        )
        self.assertIsInstance(env, Environment)
        self.assertEqual(env.id, "env_123")
        self.assertEqual(env.state, "running")
        self.assertEqual(env.isolation_tier, "confidential")
        self.assertEqual(
            ControlPlaneFixture.last_create_isolation_tier,
            IsolationTier.ISOLATION_TIER_CONFIDENTIAL,
        )

    def test_environment_create_gvisor(self):
        self.cw.environments.create(
            project_spec=_project_input(), isolation_tier="gvisor"
        )
        self.assertEqual(
            ControlPlaneFixture.last_create_isolation_tier,
            IsolationTier.ISOLATION_TIER_GVISOR,
        )

    def test_environment_create_rejects_unknown_isolation_tier(self):
        with self.assertRaisesRegex(ValueError, "isolation_tier"):
            self.cw.environments.create(
                project_spec=_project_input(), isolation_tier="container"
            )

    def test_environment_create_carries_portable_project_spec(self):
        self.cw.environments.create(
            project_spec={
                "schema_version": 1,
                "preset": "python",
                "working_directory": "/workspace/app",
                "repositories": [{
                    "source": "https://example.test/org/app.git",
                    "revision": "deadbeef",
                    "destination": "/workspace/app",
                }],
                "skills": [{
                    "source": "user",
                    "reference": "personal",
                    "agents": ["codex"],
                }],
                "resources": {"cpu_millicores": 2000, "memory_mib": 16384},
                "secrets": {"project": "platform:development", "user": "platform"},
                "credentials": {"profile": "platform:work"},
            },
            expected_profile_revision=1,
            confirm_personal_credentials=True,
            confirm_personal_secrets=True,
        )
        project = ControlPlaneFixture.last_create_project_spec
        self.assertIsNotNone(project)
        self.assertEqual(
            project.skills[0].source,
            ProjectSkillSource.PROJECT_SKILL_SOURCE_USER,
        )
        self.assertEqual(project.repositories[0].revision, "deadbeef")
        self.assertEqual(project.secrets.project, "platform:development")
        self.assertEqual(project.secrets.user, ProjectStoragePlacement.PROJECT_STORAGE_PLACEMENT_PLATFORM)
        self.assertEqual(project.credentials.profile, "platform:work")

    def test_environment_get(self):
        env = self.cw.environments.get("env_123")
        self.assertEqual(env.id, "env_123")

    def test_environment_list(self):
        envs = self.cw.environments.list()
        self.assertEqual(len(envs), 1)
        self.assertIsInstance(envs[0], Environment)

    def test_environment_exec(self):
        env = self.cw.environments.create(project_spec=_project_input())
        result = env.exec(command=["echo", "hello"])
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout"], "hello\n")

    def test_environment_stop(self):
        env = self.cw.environments.create(project_spec=_project_input())
        env.stop()  # should not raise

    def test_environment_resize(self):
        plan = self.cw.environments.plan_resize(
            "env_123", cpu_millicores=3000, memory_mb=6144, disk_gb=30
        )
        self.assertEqual(plan["execution_mode"], "in_place")
        operation = self.cw.environments.resize(
            "env_123",
            cpu_millicores=3000,
            memory_mb=6144,
            disk_gb=30,
            request_id="req_direct",
            force=True,
        )
        self.assertEqual(operation["id"], "resize_1")
        self.assertEqual(operation["request_id"], "req_direct")
        self.assertEqual(operation["state"], "completed")
        self.assertEqual(operation["last_applied_resources"]["disk_gb"], 30)

        fetched = self.cw.environments.get_resize_operation("env_123", "resize_1")
        self.assertEqual(fetched["request_id"], "req_resize")

    def test_environment_wrapper_resize(self):
        env = self.cw.environments.create(project_spec=_project_input())
        self.assertEqual(
            env.plan_resize(cpu_millicores=3000, memory_mb=6144, disk_gb=30)[
                "execution_mode"
            ],
            "in_place",
        )
        operation = env.resize(
            cpu_millicores=3000,
            memory_mb=6144,
            disk_gb=30,
            request_id="req_wrapper",
        )
        self.assertEqual(operation["request_id"], "req_wrapper")
        self.assertEqual(env.get_resize_operation("resize_1")["state"], "completed")

    def test_environment_remove(self):
        env = self.cw.environments.create(project_spec=_project_input())
        env.remove()  # should not raise

    def test_environment_list_files(self):
        env = self.cw.environments.create(project_spec=_project_input())
        files = env.files.list("/workspace")
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["name"], "test.txt")

    def test_environment_file_stat_and_exists(self):
        env = self.cw.environments.create(project_spec=_project_input())
        self.assertEqual(
            env.files.stat("/workspace/f.txt"),
            {
                "name": "f.txt",
                "size": 5,
                "is_dir": False,
                "is_symlink": False,
                "mode": "0644",
                "mod_time": "2026-01-01T00:00:00Z",
            },
        )
        link = env.files.stat("/workspace/link")
        self.assertTrue(link["is_symlink"])
        self.assertEqual(link["mode"], "0777")
        with self.assertRaises(CodewireError) as missing:
            env.files.stat("/workspace/missing")
        self.assertEqual(missing.exception.status, 404)
        self.assertEqual(missing.exception.reason, "FILE_NOT_FOUND")
        self.assertTrue(env.files.exists("/workspace/f.txt"))
        self.assertTrue(env.files.exists("/workspace/link"))
        self.assertFalse(env.files.exists("/workspace/missing"))
        for path, status in [
            ("/etc/passwd", 400),
            ("/workspace/no-org", 404),
            ("/workspace/other-reason", 404),
        ]:
            with self.assertRaises(CodewireError, msg=path) as refused:
                env.files.exists(path)
            self.assertEqual(refused.exception.status, status)

    def test_environment_file_write_many(self):
        env = self.cw.environments.create(project_spec=_project_input())
        files = [
            ("/workspace/proj/a.txt", b"alpha"),
            ("/workspace/proj/src/b.txt", b"bravo!"),
            ("/workspace/f.txt", b""),
        ]
        expected = [
            {"path": "/workspace/proj/a.txt", "size": 5},
            {"path": "/workspace/proj/src/b.txt", "size": 6},
            {"path": "/workspace/f.txt", "size": 0},
        ]
        FIXTURE.write_calls.clear()
        self.assertEqual(env.files.write_many(files), expected)
        self.assertEqual(env.files.write_many(dict(files)), expected)
        self.assertEqual(FIXTURE.write_calls, [files, files])
        # The SDK sends a batch the server refuses as it is.
        with self.assertRaises(CodewireError) as refused:
            env.files.write_many({f"/workspace/{i}.txt": b"" for i in range(1001)})
        self.assertEqual(refused.exception.status, 400)
        self.assertEqual([len(call) for call in FIXTURE.write_calls], [3, 3, 1001])

    def test_environment_file_mkdir_remove_and_multipart_upload(self):
        import io
        from codewire.files import UPLOAD_PART_BYTES, Files

        self.assertEqual(UPLOAD_PART_BYTES, 64 * 1024 * 1024)
        env = self.cw.environments.create(project_spec=_project_input())

        FIXTURE.mkdir_calls.clear()
        self.assertEqual(env.files.mkdir("/tmp/nested/dir", mode=0o750), "/tmp/nested/dir")
        env.files.mkdir("/tmp/leaf", parents=False)
        self.assertEqual(
            FIXTURE.mkdir_calls,
            [("/tmp/nested/dir", True, 0o750), ("/tmp/leaf", False, 0)],
        )

        FIXTURE.remove_calls.clear()
        env.files.remove("/tmp/nested", recursive=True, force=True)
        env.files.remove("/tmp/leaf")
        self.assertEqual(
            FIXTURE.remove_calls,
            [("/tmp/nested", True, True), ("/tmp/leaf", False, False)],
        )

        FIXTURE.part_uploads.clear()
        FIXTURE.uploaded_files.clear()
        small_part_files = Files(self.cw._context, env.id, part_bytes=1024)
        payload = bytes((i * 19 + 3) & 0xFF for i in range(2600))
        small_part_files.upload(payload, "/tmp/big-bytes.bin")
        self.assertEqual(FIXTURE.uploaded_files["/tmp/big-bytes.bin"], payload)
        self.assertEqual(len(FIXTURE.part_uploads), 1)
        upload_rec = next(iter(FIXTURE.part_uploads.values()))
        self.assertEqual(upload_rec["parts"], 3)
        self.assertTrue(upload_rec["finished"])

        FIXTURE.part_uploads.clear()
        small_part_files.upload(io.BytesIO(payload), "/tmp/big-stream.bin")
        self.assertEqual(FIXTURE.uploaded_files["/tmp/big-stream.bin"], payload)
        stream_rec = next(iter(FIXTURE.part_uploads.values()))
        self.assertEqual(stream_rec["parts"], 3)
        self.assertTrue(stream_rec["finished"])

    def test_environment_list_ports(self):
        env = self.cw.environments.create(project_spec=_project_input())
        ports = env.list_ports()
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]["port"], 8080)

    def test_presets_crud(self):
        preset = self.cw.presets.create(
            name="Go",
            project_spec={
                "schema_version": 1,
                "image": "golang:1.25",
                "working_directory": "/workspace",
            },
        )
        self.assertEqual(preset["name"], "Go")
        self.assertEqual(
            ControlPlaneFixture.last_create_preset_project_spec.image, "golang:1.25"
        )

        fetched = self.cw.presets.get("preset_1")
        self.assertEqual(fetched["id"], "preset_1")

        presets = self.cw.presets.list()
        self.assertEqual(len(presets), 1)
        updated = self.cw.presets.update(
            "preset_1",
            name="Golang",
            project_spec={
                "schema_version": 1,
                "working_directory": "/workspace/app",
                "resources": {"cpu_millicores": 4000},
            },
        )
        self.assertEqual(updated["name"], "Go")  # mock returns same
        self.assertEqual(
            ControlPlaneFixture.last_update_preset_project_spec.resources.cpu_millicores,
            4000,
        )

        self.cw.presets.delete("preset_1")

    def test_api_keys(self):
        key = self.cw.api_keys.create(name="test")
        self.assertEqual(key["key"], "cw_abc123")
        self.assertEqual(
            key["permissions"], ["write:environments", "delete:environments"]
        )
        key = self.cw.api_keys.create(name="test", permissions=[])
        self.assertEqual(key["permissions"], [])
        key = self.cw.api_keys.create(name="test", permissions=["write:environments"])
        self.assertEqual(key["permissions"], ["write:environments"])

        keys = self.cw.api_keys.list()
        self.assertEqual(len(keys), 1)
        self.assertEqual(
            keys[0]["permissions"], ["write:environments", "delete:environments"]
        )

        self.cw.api_keys.delete("key_1")

    def test_api_key_connect_validation_error(self):
        with self.assertRaises(CodewireError) as raised:
            self.cw.api_keys.create(name="invalid")

        self.assertEqual(raised.exception.status, 400)
        self.assertEqual(raised.exception.request_id, "req_api_key")
        self.assertEqual(
            raised.exception.violations,
            [{"field": "name", "description": "must not be blank"}],
        )

    def test_secrets(self):
        secrets = self.cw.secrets.list()
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0]["key"], "DB_URL")

        self.assertNotIn("binding", secrets[0])

        ControlPlaneFixture.secret_sets.clear()
        self.cw.secrets.set("DB_URL", "postgres://...")
        self.cw.secrets.set(
            "API_TOKEN",
            "",
            binding={
                "hosts": ["api.example.com"],
                "header": {"headers": ["X-Api-Key"], "scheme": "none"},
                "prefix": "sk_",
            },
        )
        plain, bound = ControlPlaneFixture.secret_sets
        self.assertFalse(plain.HasField("binding"))
        self.assertFalse(plain.plain)
        self.assertEqual(bound.value, "")
        self.assertEqual(list(bound.binding.hosts), ["api.example.com"])
        self.assertEqual(bound.binding.WhichOneof("presentation"), "header")
        self.assertEqual(list(bound.binding.header.headers), ["X-Api-Key"])
        self.assertEqual(bound.binding.header.scheme, "none")
        self.assertEqual(bound.binding.prefix, "sk_")
        with self.assertRaises(ValueError):
            self.cw.secrets.set(
                "API_TOKEN", "value", binding={"hosts": ["api.example.com"]}, plain=True
            )
        self.assertEqual(len(ControlPlaneFixture.secret_sets), 2, "nothing was sent")
        self.cw.secrets.delete("DB_URL")

    def test_user_secrets(self):
        secrets = self.cw.secrets.list_user()
        self.assertEqual(len(secrets), 1)
        self.assertEqual(
            secrets[0]["binding"],
            {
                "hosts": ["git.example.com"],
                "basic": {"username": "x-access-token"},
                "prefix": "",
                "preset": "",
                "binding_generation": 2,
            },
        )

        ControlPlaneFixture.secret_sets.clear()
        self.cw.secrets.set_user("TOKEN", "abc", plain=True)
        self.cw.secrets.set_user("GIT_TOKEN", "abc", binding=secrets[0]["binding"])
        plain, bound = ControlPlaneFixture.secret_sets
        self.assertTrue(plain.plain)
        self.assertFalse(plain.HasField("binding"))
        self.assertEqual(bound.binding.basic.username, "x-access-token")
        self.assertEqual(list(bound.binding.hosts), ["git.example.com"])
        self.cw.secrets.delete_user("TOKEN")

    def test_secret_preview_is_metadata_only(self):
        preview = self.cw.secrets.preview(
            organization=True,
            secret_project_id="proj_1",
            user=True,
            explicit_environment_keys=["EXPLICIT"],
        )
        self.assertEqual(
            preview,
            [
                {
                    "key": "TOKEN",
                    "source": "user",
                    "overridden_sources": ["organization"],
                }
            ],
        )
        self.assertNotIn("value", preview[0])
        request = ControlPlaneFixture.last_preview_request
        self.assertIsNotNone(request)
        self.assertEqual(request.org_id, "org_test")
        self.assertTrue(request.organization)
        self.assertEqual(request.secret_project_id, "proj_1")
        self.assertTrue(request.user)
        self.assertEqual(list(request.explicit_environment_keys), ["EXPLICIT"])

    def test_secret_projects(self):
        proj = self.cw.secret_projects.create("myapp")
        self.assertEqual(proj["name"], "myapp")

        projects = self.cw.secret_projects.list()
        self.assertEqual(len(projects), 1)

        self.cw.secret_projects.delete("proj_1")

        ControlPlaneFixture.secret_sets.clear()
        self.cw.secret_projects.set_secret(
            "proj_1",
            "PAY_KEY",
            "synthetic",
            binding={"hosts": ["api.pay.example.com"], "basic_user": {}, "preset": "payments"},
        )
        (request,) = ControlPlaneFixture.secret_sets
        self.assertEqual(request.secret_project_id, "proj_1")
        self.assertEqual(request.binding.WhichOneof("presentation"), "basic_user")
        self.assertEqual(request.binding.preset, "payments")

    def test_secret_project_environments(self):
        env = self.cw.secret_projects.create_environment("proj_1", "prod")
        self.assertEqual(env["name"], "prod")
        envs = self.cw.secret_projects.list_environments("proj_1")
        self.assertEqual(len(envs), 1)
        self.assertEqual(envs[0]["selected_by"], [{"id": "env_1", "name": "api-1"}])
        renamed = self.cw.secret_projects.rename_environment("proj_1", "spe_1", "production")
        self.assertEqual(renamed["name"], "production")
        ControlPlaneFixture.secret_sets.clear()
        self.cw.secret_projects.set_environment_secret("proj_1", "spe_1", "ENV_DB_URL", "postgres://prod")
        self.assertEqual(ControlPlaneFixture.secret_sets[-1].environment_id, "spe_1")
        env_secrets = self.cw.secret_projects.list_environment_secrets("proj_1", "spe_1")
        self.assertEqual(env_secrets[0]["key"], "ENV_DB_URL")
        self.cw.secret_projects.rename_environment_secret("proj_1", "spe_1", "ENV_DB_URL", "PROD_DB_URL")
        self.cw.secret_projects.delete_environment_secret("proj_1", "spe_1", "ENV_DB_URL")
        self.cw.secret_projects.delete_environment("proj_1", "spe_1", force=True)
        self.assertTrue(ControlPlaneFixture.secret_sets[-1].force)

    def test_error_handling(self):
        bad_cw = Codewire(
            api_key="wrong-key",
            org_id="org_test",
            base_url=self.base_url,
        )
        with self.assertRaises(CodewireError) as cm:
            bad_cw.environments.list()
        self.assertEqual(cm.exception.status, 401)
        bad_cw.close()

    def test_missing_org_id(self):
        no_org = Codewire(api_key="test-key", base_url=self.base_url)
        with self.assertRaises(ValueError) as cm:
            no_org.environments.list()
        self.assertIn("organization_id is required", str(cm.exception))
        self.assertIn("CODEWIRE_ORGANIZATION_ID", str(cm.exception))
        no_org.close()

    def test_environment_repr(self):
        env = self.cw.environments.create(project_spec=_project_input())
        r = repr(env)
        self.assertIn("env_123", r)
        self.assertIn("running", r)

    def test_file_upload_download(self):
        ControlPlaneFixture.uploaded_files.clear()
        env = self.cw.environments.create(project_spec=_project_input())
        env.files.upload(b"hello world", "/workspace/test.txt")
        data = env.files.download("/workspace/test.txt")
        self.assertEqual(data, b"hello world")

    def test_port_create_delete(self):
        env = self.cw.environments.create(project_spec=_project_input())
        port = env.create_port(port=8080, label="web")
        self.assertEqual(port["id"], "port_1")
        self.assertEqual(port["port"], 8080)
        self.assertEqual(port["label"], "web")
        self.assertEqual(port["access"], "public")
        env.delete_port("port_1")  # should not raise

    def test_error_404(self):
        with self.assertRaises(CodewireError) as cm:
            self.cw.environments.get("nonexistent-id")
        self.assertEqual(cm.exception.status, 404)

    def test_wait_ready(self):
        provisioning_env = dict(ENV_JSON, state="provisioning")
        running_env = dict(ENV_JSON, state="running")
        ControlPlaneFixture.env_get_sequence = [provisioning_env, running_env]
        ControlPlaneFixture.env_get_count = 0
        try:
            env = Environment(
                dict(ENV_JSON, state="provisioning"), self.cw._context
            )
            env.wait_ready(timeout=10, interval=0.1)
            self.assertEqual(env.state, "running")
        finally:
            ControlPlaneFixture.env_get_sequence = None
            ControlPlaneFixture.env_get_count = 0

    def test_wait_ready_error(self):
        error_env = dict(ENV_JSON, state="error", error_reason="out of resources")
        ControlPlaneFixture.env_get_sequence = [error_env]
        ControlPlaneFixture.env_get_count = 0
        try:
            env = Environment(
                dict(ENV_JSON, state="provisioning"), self.cw._context
            )
            with self.assertRaises(CodewireError) as cm:
                env.wait_ready(timeout=10, interval=0.1)
            self.assertIn("error", str(cm.exception).lower())
        finally:
            ControlPlaneFixture.env_get_sequence = None
            ControlPlaneFixture.env_get_count = 0

    def test_create_with_wait(self):
        provisioning_env = dict(ENV_JSON, state="provisioning")
        running_env = dict(ENV_JSON, state="running")
        ControlPlaneFixture.env_get_sequence = [provisioning_env, running_env]
        ControlPlaneFixture.env_get_count = 0
        try:
            env = self.cw.environments.create(
                project_spec=_project_input(), wait=True, wait_timeout=10
            )
            self.assertEqual(env.state, "running")
        finally:
            ControlPlaneFixture.env_get_sequence = None
            ControlPlaneFixture.env_get_count = 0

    def test_api_key_update(self):
        result = self.cw.api_keys.update("key-1", disabled=True)
        self.assertEqual(result["id"], "key_1")
        self.assertEqual(result["disabled_at"], "2026-01-02T00:00:00Z")

    def test_injected_http_client_remains_available_to_connect_services(self):
        transport = RecordingHTTPTransport()
        with httpx.Client(base_url=self.base_url, transport=transport) as http_client:
            client = Codewire(
                api_key="test-key",
                org_id="org_test",
                base_url=self.base_url,
                http_client=http_client,
            )
            try:
                self.assertEqual(len(client.api_keys.list()), 1)
                self.assertEqual(client.environments.get("env_123").id, "env_123")
            finally:
                client.close()
            self.assertFalse(http_client.is_closed)
        self.assertEqual(
            [request.url.path for request in transport.requests],
            [
                "/codewire.v1.ApiKeyService/ListApiKeys",
                "/codewire.v1.EnvironmentService/GetEnvironment",
            ],
        )
        self.assertEqual(
            transport.requests[0].headers["authorization"], "Bearer test-key"
        )

    def test_injected_http_client_handles_connect_streaming(self):
        ControlPlaneFixture.uploaded_files.clear()
        transport = RecordingHTTPTransport()
        with httpx.Client(base_url=self.base_url, transport=transport) as http_client:
            with Codewire(
                api_key="test-key",
                org_id="org_test",
                base_url=self.base_url,
                http_client=http_client,
            ) as client:
                environment = client.environments.get("env_123")
                environment.files.upload(b"injected transport", "/workspace/injected.txt")
                self.assertEqual(
                    environment.files.download("/workspace/injected.txt"),
                    b"injected transport",
                )
            self.assertFalse(http_client.is_closed)

        self.assertEqual(
            [request.url.path for request in transport.requests],
            [
                "/codewire.v1.EnvironmentService/GetEnvironment",
                "/codewire.v1.FileService/UploadFile",
                "/codewire.v1.FileService/DownloadFile",
            ],
        )

    def test_write_many_sends_identity_encoding_with_content_length(self):
        ControlPlaneFixture.write_calls.clear()
        transport = RecordingHTTPTransport()
        with httpx.Client(base_url=self.base_url, transport=transport) as http_client:
            with Codewire(
                api_key="test-key",
                org_id="org_test",
                base_url=self.base_url,
                http_client=http_client,
            ) as client:
                environment = client.environments.get("env_123")
                environment.files.write_many({"/tmp/a.txt": b"hello"})

        write_requests = [
            req
            for req in transport.requests
            if req.url.path == "/codewire.v1.FileService/WriteFiles"
        ]
        self.assertEqual(len(write_requests), 1)
        headers = write_requests[0].headers
        self.assertEqual(headers.get("content-encoding", "identity").lower(), "identity")
        self.assertNotIn("connect-content-encoding", headers)
        self.assertGreater(int(headers["content-length"]), 0)

    def test_timeout_constructor(self):
        cw = Codewire(
            api_key="cw_test",
            org_id="test",
            base_url=self.base_url,
            timeout=60,
        )
        self.assertIsNotNone(cw)
        cw.close()

    def test_environment_base_url_override_targets_connect_origin(self):
        with patch.dict(os.environ, {"CODEWIRE_BASE_URL": self.base_url}):
            with Codewire(api_key="test-key", org_id="org_test") as client:
                self.assertEqual(client.environments.get("env_123").id, "env_123")

    def test_typed_params(self):
        env = self.cw.environments.create(project_spec=_project_input())
        self.assertIsInstance(env, Environment)

if __name__ == "__main__":
    unittest.main()

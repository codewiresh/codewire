from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
from typing import Any, BinaryIO

from google.protobuf.duration_pb2 import Duration

from codewire._context import ConnectContext
from codewire._convert import (
    assert_environment_converter_coverage,
    environment_resize_operation_to_dict,
    environment_resize_plan_to_dict,
    environment_source_selection_from_dict,
    environment_sources_update_to_dict,
    startup_script_update_to_dict,
    environment_to_dict,
    explicit_bool,
    port_to_dict,
    positive_uint64,
    project_spec_from_dict,
)
from codewire.environment import Environment
from codewire.environment_ops import exec_environment, list_environment_ports
from codewire.errors import CodewireError
from codewire.files import Files
from codewire.v1 import access_profile_pb2 as profile_pb
from codewire.v1.access_profile_connect import AccessProfileServiceClientSync
from codewire.v1.environment_connect import EnvironmentServiceClientSync
from codewire.v1.environment_pb2 import (
    CreateAndExecCommand,
    CreateAndExecRequest,
    CreateEnvironmentRequest,
    DeleteEnvironmentRequest,
    EnvironmentState,
    EnvironmentResizeDisruptionPolicy,
    GetEnvironmentRequest,
    GetEnvironmentResizeOperationRequest,
    PlanEnvironmentResizeRequest,
    ListEnvironmentsRequest,
    ResizeEnvironmentRequest,
    ResumeEnvironmentRequest,
    SetEnvironmentStartupScriptRequest,
    StartEnvironmentRequest,
    StopEnvironmentRequest,
    SuspendEnvironmentRequest,
    UpdateEnvironmentLabelsRequest,
    UpdateEnvironmentSourcesRequest,
    EnvironmentVisibility,
    IsolationTier,
)
from codewire.v1.port_connect import PortServiceClientSync
from codewire.v1.port_pb2 import (
    CreatePortRequest,
    DeletePortRequest,
    PortAccess,
)


def _environment_state(value: str | None) -> int:
    if not value:
        return EnvironmentState.ENVIRONMENT_STATE_UNSPECIFIED
    try:
        return EnvironmentState.Value(f"ENVIRONMENT_STATE_{value.upper()}")
    except ValueError:
        return -1


def _port_access(value: str | None) -> int:
    if not value:
        return PortAccess.PORT_ACCESS_UNSPECIFIED
    try:
        return PortAccess.Value(f"PORT_ACCESS_{value.upper()}")
    except ValueError:
        return -1


def _isolation_tier(value: str | None) -> int:
    if value is None or value == "" or value == "standard":
        return IsolationTier.ISOLATION_TIER_STANDARD
    if value == "confidential":
        return IsolationTier.ISOLATION_TIER_CONFIDENTIAL
    if value == "gvisor":
        return IsolationTier.ISOLATION_TIER_GVISOR
    raise ValueError("codewire: isolation_tier must be standard, gvisor, or confidential")


def _environment_visibility(value: str | None) -> int:
    if value is None or value == "":
        return EnvironmentVisibility.ENVIRONMENT_VISIBILITY_UNSPECIFIED
    if value == "private":
        return EnvironmentVisibility.ENVIRONMENT_VISIBILITY_PRIVATE
    if value == "organization":
        return EnvironmentVisibility.ENVIRONMENT_VISIBILITY_ORGANIZATION
    raise ValueError("codewire: visibility must be private or organization")


def _parse_profile_selector(raw: str) -> profile_pb.GetAccessProfileRequest:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("codewire: profile must be a nonempty string")
    trimmed = raw.strip()
    if trimmed.startswith("local:"):
        raise ValueError("codewire: cloud environments cannot use local credential profiles")
    selector = trimmed.removeprefix("platform:")
    if selector.startswith("id:"):
        profile_id = selector.removeprefix("id:")
        if not profile_id or "/" in profile_id or any(ch.isspace() for ch in profile_id):
            raise ValueError("codewire: invalid credential profile ID selector")
        return profile_pb.GetAccessProfileRequest(access_profile_id=profile_id)
    name = selector.removeprefix("user/")
    if not name:
        raise ValueError("codewire: credential profile name must not be empty")
    if "/" in name:
        raise ValueError(
            "codewire: organization credential profile resolution is not supported yet"
        )
    return profile_pb.GetAccessProfileRequest(name=name)


_DEFAULT_CREATE_AND_EXEC_COMMAND_TIMEOUT_SECONDS = 600.0
_CREATE_AND_EXEC_TIMEOUT_BUFFER_MS = 5_000


class Environments:
    def __init__(self, context: ConnectContext):
        self._context = context
        self._client = context.transport.client(EnvironmentServiceClientSync)
        self._ports = context.transport.client(PortServiceClientSync)
        self._profiles = context.transport.client(AccessProfileServiceClientSync)

    def _build_create_request(
        self,
        *,
        project_spec: dict[str, Any],
        preset_id: str | None = None,
        name: str | None = None,
        ttl_seconds: int | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        expected_profile_revision: int | None = None,
        confirm_personal_credentials: bool = False,
        confirm_personal_secrets: bool = False,
        omit_application_previews: bool = False,
        network: str | None = None,
        source_snapshot_id: str | None = None,
        network_policy: str | None = None,
        labels: dict[str, str] | None = None,
    ) -> CreateEnvironmentRequest:
        assert_environment_converter_coverage()
        confirmed_credentials = explicit_bool(
            confirm_personal_credentials, "confirm_personal_credentials"
        )
        if profile is not None:
            if not isinstance(profile, str) or not profile.strip():
                raise ValueError("codewire: profile must be a nonempty string")
            if (
                isinstance(project_spec, dict) and project_spec.get("credentials") is not None
            ) or expected_profile_revision is not None:
                raise ValueError(
                    "codewire: do not set project_spec.credentials or "
                    "expected_profile_revision when passing profile"
                )
            if self._context.credential == "api key":
                raise ValueError(
                    "codewire: an API key cannot bind a personal credential profile; "
                    "use a user token (CODEWIRE_JWT_TOKEN from `cw auth token`)"
                )
            if not confirmed_credentials:
                raise ValueError(
                    "codewire: confirm_personal_credentials must be True to bind "
                    "a personal credential profile"
                )
            org_id = self._context.resolve_org_id()
            selector_req = _parse_profile_selector(profile)
            profile_resp = self._context.unary(
                self._profiles.get_access_profile, selector_req
            )
            if not profile_resp.HasField("access_profile"):
                raise RuntimeError("access profile response omitted access_profile")
            resolved = profile_resp.access_profile
            if not resolved.id or resolved.revision <= 0:
                raise RuntimeError("access profile response omitted id or revision")
            project_spec = {
                **project_spec,
                "credentials": {"profile": f"platform:id:{resolved.id}"},
            }
            expected_profile_revision = resolved.revision
        else:
            org_id = self._context.resolve_org_id()

        request = CreateEnvironmentRequest(
            org_id=org_id,
            isolation_tier=_isolation_tier(isolation_tier),
            visibility=_environment_visibility(visibility),
            confirm_personal_credentials=confirmed_credentials,
            confirm_personal_secrets=explicit_bool(
                confirm_personal_secrets, "confirm_personal_secrets"
            ),
            omit_application_previews=explicit_bool(
                omit_application_previews, "omit_application_previews"
            ),
        )
        if expected_profile_revision is not None:
            request.expected_profile_revision = positive_uint64(
                expected_profile_revision, "expected profile revision"
            )
        if preset_id is not None:
            request.preset_id = preset_id
        if name is not None:
            request.name = name
        if ttl_seconds is not None:
            request.ttl_seconds = ttl_seconds
        if source_snapshot_id is not None:
            # A hosted disk snapshot the caller created in the organization.
            if not isinstance(source_snapshot_id, str) or not source_snapshot_id:
                raise ValueError("codewire: source_snapshot_id must be a non-empty string")
            request.source_snapshot_id = source_snapshot_id
        if network is not None:
            # A hosted Codewire Mesh network, by name, in the organization.
            if not isinstance(network, str) or not network:
                raise ValueError("codewire: network must be a nonempty Mesh network name")
            request.network = network
        if network_policy is not None:
            # An organization network policy; none is `open`, the default.
            if not isinstance(network_policy, str) or not network_policy:
                raise ValueError("codewire: network_policy must be a nonempty policy reference")
            request.network_policy = network_policy
        if labels is not None:
            request.labels.update(labels)
        request.project_spec.CopyFrom(project_spec_from_dict(project_spec))
        if request.project_spec.HasField("credentials") != request.HasField("expected_profile_revision"):
            raise ValueError("codewire: credential profile selection requires its exact revision")
        return request

    def create(
        self,
        *,
        project_spec: dict[str, Any],
        preset_id: str | None = None,
        name: str | None = None,
        ttl_seconds: int | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        expected_profile_revision: int | None = None,
        confirm_personal_credentials: bool = False,
        confirm_personal_secrets: bool = False,
        omit_application_previews: bool = False,
        network: str | None = None,
        source_snapshot_id: str | None = None,
        network_policy: str | None = None,
        labels: dict[str, str] | None = None,
        wait: bool = False,
        wait_timeout: float = 300,
    ) -> Environment:
        """Create a new environment through EnvironmentService."""
        request = self._build_create_request(
            project_spec=project_spec,
            preset_id=preset_id,
            name=name,
            ttl_seconds=ttl_seconds,
            isolation_tier=isolation_tier,
            visibility=visibility,
            profile=profile,
            expected_profile_revision=expected_profile_revision,
            confirm_personal_credentials=confirm_personal_credentials,
            confirm_personal_secrets=confirm_personal_secrets,
            omit_application_previews=omit_application_previews,
            network=network,
            source_snapshot_id=source_snapshot_id,
            network_policy=network_policy,
            labels=labels,
        )
        response = self._context.unary(self._client.create_environment, request)
        if not response.HasField("environment"):
            raise RuntimeError("environment response omitted environment")
        environment = self._wrap(environment_to_dict(response.environment))
        if wait and environment.state != "running":
            environment.wait_ready(timeout=wait_timeout)
        return environment

    def create_and_exec(
        self,
        *,
        project_spec: dict[str, Any],
        command: Sequence[str],
        working_dir: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        user: str | None = None,
        preset_id: str | None = None,
        name: str | None = None,
        ttl_seconds: int | None = None,
        isolation_tier: str | None = None,
        visibility: str | None = None,
        profile: str | None = None,
        expected_profile_revision: int | None = None,
        confirm_personal_credentials: bool = False,
        confirm_personal_secrets: bool = False,
        omit_application_previews: bool = False,
        network: str | None = None,
        source_snapshot_id: str | None = None,
        network_policy: str | None = None,
        labels: dict[str, str] | None = None,
        wait_timeout: float = 300,
    ) -> tuple[Environment, dict[str, Any]]:
        """Create a standard cloud environment and execute an initial command in one RPC.

        Falls back to ``create(wait=True)`` + ``exec()`` only when an older
        server returns ``UNIMPLEMENTED`` (status 501).
        """
        if isinstance(command, (str, bytes, bytearray)):
            raise TypeError("codewire: command must be a sequence of strings")
        argv = list(command)
        if not argv or not isinstance(argv[0], str) or not argv[0]:
            raise ValueError("codewire: command must be a non-empty sequence of strings")
        if not all(isinstance(part, str) for part in argv):
            raise ValueError("codewire: command arguments must be strings")

        if (
            isinstance(wait_timeout, bool)
            or not isinstance(wait_timeout, (int, float))
            or not math.isfinite(wait_timeout)
            or wait_timeout <= 0
        ):
            raise ValueError("codewire: wait_timeout must be a positive number of seconds")

        timeout_duration: Duration | None = None
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("codewire: timeout must be a positive number of seconds")
            whole_seconds = int(timeout)
            nanos = round((timeout - whole_seconds) * 1_000_000_000)
            timeout_duration = Duration(seconds=whole_seconds, nanos=nanos)
        effective_command_timeout = (
            timeout
            if timeout is not None
            else _DEFAULT_CREATE_AND_EXEC_COMMAND_TIMEOUT_SECONDS
        )
        timeout_ms = (
            math.ceil((wait_timeout + effective_command_timeout) * 1000)
            + _CREATE_AND_EXEC_TIMEOUT_BUFFER_MS
        )

        create_req = self._build_create_request(
            project_spec=project_spec,
            preset_id=preset_id,
            name=name,
            ttl_seconds=ttl_seconds,
            isolation_tier=isolation_tier,
            visibility=visibility,
            profile=profile,
            expected_profile_revision=expected_profile_revision,
            confirm_personal_credentials=confirm_personal_credentials,
            confirm_personal_secrets=confirm_personal_secrets,
            omit_application_previews=omit_application_previews,
            network=network,
            source_snapshot_id=source_snapshot_id,
            network_policy=network_policy,
            labels=labels,
        )
        initial_cmd = CreateAndExecCommand(
            command=argv,
            working_dir=working_dir or "",
            user=user or "",
        )
        if env is not None:
            initial_cmd.env.update(env)
        if timeout_duration is not None:
            initial_cmd.timeout.CopyFrom(timeout_duration)

        request = CreateAndExecRequest(create=create_req, initial_command=initial_cmd)
        try:
            response = self._context.unary(
                self._client.create_and_exec,
                request,
                timeout_ms=timeout_ms,
            )
        except CodewireError as error:
            if error.status != 501:
                raise
            create_resp = self._context.unary(
                self._client.create_environment, create_req
            )
            if not create_resp.HasField("environment"):
                raise RuntimeError("environment response omitted environment")
            environment = self._wrap(environment_to_dict(create_resp.environment))
            if environment.state != "running":
                environment.wait_ready(timeout=wait_timeout)
            exec_result = self.exec(
                environment.id,
                command=argv,
                working_dir=working_dir,
                env=dict(env) if env is not None else None,
                timeout=math.ceil(timeout) if timeout is not None else None,
                user=user,
            )
            return environment, exec_result

        if not response.HasField("create") or not response.create.HasField("environment"):
            raise RuntimeError("create_and_exec response omitted environment")
        if not response.HasField("exec"):
            raise RuntimeError("create_and_exec response omitted exec result")
        environment = self._wrap(environment_to_dict(response.create.environment))
        exec_result = {
            "exit_code": response.exec.exit_code,
            "stdout": bytes(response.exec.stdout).decode("utf-8", errors="replace"),
            "stderr": bytes(response.exec.stderr).decode("utf-8", errors="replace"),
        }
        return environment, exec_result

    def update_sources(
        self,
        env_id: str,
        *,
        expected_operation_generation: int,
        expected: dict[str, Any],
        replacement: dict[str, Any],
        allow_restart: bool = False,
        confirm_personal_credentials: bool = False,
        confirm_personal_secrets: bool = False,
    ) -> dict[str, Any]:
        """Replace exactly the caller-observed selection; never fetch or retry CAS.

        An empty replacement clears sources. Restart and personal-source consent
        default to denied. The returned outcome is not a readiness assertion.
        """
        request = UpdateEnvironmentSourcesRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=env_id,
            expected_operation_generation=positive_uint64(
                expected_operation_generation, "expected operation generation"
            ),
            expected=environment_source_selection_from_dict(expected),
            replacement=environment_source_selection_from_dict(replacement),
            allow_restart=explicit_bool(allow_restart, "allow_restart"),
            confirm_personal_credentials=explicit_bool(
                confirm_personal_credentials, "confirm_personal_credentials"
            ),
            confirm_personal_secrets=explicit_bool(
                confirm_personal_secrets, "confirm_personal_secrets"
            ),
        )
        response = self._context.unary(self._client.update_environment_sources, request)
        if response.environment_id != env_id:
            raise RuntimeError("source update response changed environment identity")
        return environment_sources_update_to_dict(response)

    def set_startup_script(self, env_id: str, startup_script: str) -> dict[str, Any]:
        """Save the script every start of the environment runs; an empty one
        removes it.

        Only the environment's creator may, while it is running or stopped. A
        running environment keeps running and runs the new script at its next
        start. Returns ``{"changed": bool, "state": "running" | "stopped"}``.
        """
        if not isinstance(startup_script, str):
            raise TypeError("codewire: startup_script must be a string")
        request = SetEnvironmentStartupScriptRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=env_id,
            startup_script=startup_script,
        )
        response = self._context.unary(
            self._client.set_environment_startup_script, request
        )
        return startup_script_update_to_dict(response)

    def list(
        self,
        *,
        type: str | None = None,
        state: str | None = None,
        labels: dict[str, str] | None = None,
    ) -> list[Environment]:
        """List environments, optionally filtered by type, state or labels.

        With ``labels``, an environment is listed only when it has every given
        key with the given value.
        """
        request = ListEnvironmentsRequest(org_id=self._context.resolve_org_id())
        if type is not None:
            request.type = type
        if state is not None:
            request.state = _environment_state(state)
        if labels is not None:
            request.labels.update(labels)
        environments: list[Environment] = []
        page_token = ""
        while True:
            request.page_token = page_token
            response = self._context.unary(self._client.list_environments, request)
            interval = _poll_interval(response.poll_interval)
            environments.extend(
                self._wrap(environment_to_dict(value), interval)
                for value in response.environments
            )
            page_token = response.next_page_token
            if not page_token:
                return environments

    def update_labels(
        self,
        env_id: str,
        set: dict[str, str] | None = None,
        remove: list[str] | None = None,
        replace: bool = False,
    ) -> dict[str, str]:
        """Set and remove the environment's labels in one change.

        With ``replace``, ``set`` becomes the whole set and ``remove`` must be
        empty; a key both set and removed is refused. Returns the labels the
        change leaves. A change over a limit is refused whole.
        """
        assert_environment_converter_coverage()
        request = UpdateEnvironmentLabelsRequest(
            org_id=self._context.resolve_org_id(),
            environment_id=env_id,
            replace=explicit_bool(replace, "replace"),
        )
        if set is not None:
            request.set.update(set)
        if remove is not None:
            request.remove.extend(remove)
        response = self._context.unary(self._client.update_environment_labels, request)
        return dict(response.labels)

    def get(self, env_id: str) -> Environment:
        """Fetch a single environment by ID."""
        response = self._context.unary(
            self._client.get_environment,
            GetEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )
        if not response.HasField("environment"):
            raise RuntimeError("environment response omitted environment")
        return self._wrap(
            environment_to_dict(response.environment), _poll_interval(response.poll_interval)
        )

    def resize(
        self,
        env_id: str,
        *,
        cpu_millicores: int,
        memory_mb: int,
        disk_gb: int,
        request_id: str,
        force: bool = False,
        allow_restart: bool = False,
    ) -> dict:
        """Start an idempotent platform environment resize."""
        response = self._context.unary(
            self._client.resize_environment,
            ResizeEnvironmentRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=env_id,
                cpu_millicores=cpu_millicores,
                memory_mb=memory_mb,
                disk_gb=disk_gb,
                request_id=request_id,
                force=force,
                disruption_policy=(
                    EnvironmentResizeDisruptionPolicy.ENVIRONMENT_RESIZE_DISRUPTION_POLICY_ALLOW_RESTART
                    if allow_restart
                    else EnvironmentResizeDisruptionPolicy.ENVIRONMENT_RESIZE_DISRUPTION_POLICY_LIVE_ONLY
                ),
            ),
        )
        if not response.HasField("operation"):
            raise RuntimeError("resize response omitted operation")
        return environment_resize_operation_to_dict(response.operation)

    def plan_resize(
        self,
        env_id: str,
        *,
        cpu_millicores: int,
        memory_mb: int,
        disk_gb: int,
    ) -> dict:
        """Return the platform's authoritative live/restart resize plan."""
        response = self._context.unary(
            self._client.plan_environment_resize,
            PlanEnvironmentResizeRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=env_id,
                cpu_millicores=cpu_millicores,
                memory_mb=memory_mb,
                disk_gb=disk_gb,
            ),
        )
        if not response.HasField("plan"):
            raise RuntimeError("resize plan response omitted plan")
        return environment_resize_plan_to_dict(response.plan)

    def get_resize_operation(self, env_id: str, operation_id: str) -> dict:
        """Read a durable platform environment resize operation."""
        response = self._context.unary(
            self._client.get_environment_resize_operation,
            GetEnvironmentResizeOperationRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=env_id,
                operation_id=operation_id,
            ),
        )
        if not response.HasField("operation"):
            raise RuntimeError("resize response omitted operation")
        return environment_resize_operation_to_dict(response.operation)

    def delete(self, env_id: str) -> None:
        self._context.unary(
            self._client.delete_environment,
            DeleteEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )

    def stop(self, env_id: str) -> None:
        self._context.unary(
            self._client.stop_environment,
            StopEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )

    def start(self, env_id: str) -> None:
        self._context.unary(
            self._client.start_environment,
            StartEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )

    def suspend(self, env_id: str) -> None:
        self._context.unary(
            self._client.suspend_environment,
            SuspendEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )

    def resume(self, env_id: str) -> None:
        self._context.unary(
            self._client.resume_environment,
            ResumeEnvironmentRequest(
                org_id=self._context.resolve_org_id(), environment_id=env_id
            ),
        )

    def exec(
        self,
        env_id: str,
        *,
        command: list[str],
        working_dir: str | None = None,
        env: dict[str, str] | None = None,
        timeout: int | None = None,
        user: str | None = None,
    ) -> dict:
        return exec_environment(
            self._context,
            env_id,
            command=command,
            working_dir=working_dir,
            env=env,
            timeout=timeout,
            user=user,
        )

    def list_files(self, env_id: str, path: str | None = None) -> list[dict]:
        return Files(self._context, env_id).list(path or "/")

    def upload_file(self, env_id: str, src: bytes | BinaryIO, remote_path: str) -> None:
        Files(self._context, env_id).upload(src, remote_path)

    def download_file(self, env_id: str, remote_path: str) -> bytes:
        return Files(self._context, env_id).download(remote_path)

    def list_ports(self, env_id: str) -> list[dict]:
        return list_environment_ports(self._context, env_id)

    def create_port(
        self, env_id: str, *, port: int, label: str, access: str | None = None
    ) -> dict:
        response = self._context.unary(
            self._ports.create_port,
            CreatePortRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=env_id,
                port=port,
                label=label,
                access=_port_access(access),
            ),
        )
        if not response.HasField("port"):
            raise RuntimeError("port response omitted port")
        return port_to_dict(response.port)

    def delete_port(self, env_id: str, port_id: str) -> None:
        self._context.unary(
            self._ports.delete_port,
            DeletePortRequest(
                org_id=self._context.resolve_org_id(),
                environment_id=env_id,
                port_id=port_id,
            ),
        )

    def _wrap(self, data: dict, poll_interval: float = 2) -> Environment:
        return Environment(data, self._context, poll_interval=poll_interval)


def _poll_interval(value: Duration) -> float:
    seconds = value.seconds + value.nanos / 1_000_000_000
    return seconds if seconds > 0 else 2

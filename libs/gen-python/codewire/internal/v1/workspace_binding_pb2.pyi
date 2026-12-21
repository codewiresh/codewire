from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MeshAttachmentReport(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MESH_ATTACHMENT_REPORT_UNSPECIFIED: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_ATTACHED: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_MESH_UNREACHABLE: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_NETWORK_NOT_FOUND: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_NOT_A_MEMBER: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_NODE_NAME_TAKEN: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_REVOKED: _ClassVar[MeshAttachmentReport]
    MESH_ATTACHMENT_REPORT_REFUSED: _ClassVar[MeshAttachmentReport]
MESH_ATTACHMENT_REPORT_UNSPECIFIED: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_ATTACHED: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_MESH_UNREACHABLE: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_NETWORK_NOT_FOUND: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_NOT_A_MEMBER: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_NODE_NAME_TAKEN: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_REVOKED: MeshAttachmentReport
MESH_ATTACHMENT_REPORT_REFUSED: MeshAttachmentReport

class BindWorkspaceRequest(_message.Message):
    __slots__ = ("wait_seconds", "public_key_openssh", "guest_carried_self_check", "daemon_restarted")
    WAIT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    PUBLIC_KEY_OPENSSH_FIELD_NUMBER: _ClassVar[int]
    GUEST_CARRIED_SELF_CHECK_FIELD_NUMBER: _ClassVar[int]
    DAEMON_RESTARTED_FIELD_NUMBER: _ClassVar[int]
    wait_seconds: int
    public_key_openssh: str
    guest_carried_self_check: GuestCarriedSelfCheck
    daemon_restarted: bool
    def __init__(self, wait_seconds: _Optional[int] = ..., public_key_openssh: _Optional[str] = ..., guest_carried_self_check: _Optional[_Union[GuestCarriedSelfCheck, _Mapping]] = ..., daemon_restarted: bool = ...) -> None: ...

class BindWorkspaceResponse(_message.Message):
    __slots__ = ("environment_id", "pod_uid", "operation_generation", "daemon_credential", "projection_selection_sha256", "managed_credential_clients", "access", "working_directory", "defaults", "server_url", "interception", "host_key_recorded", "build_cache")
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    POD_UID_FIELD_NUMBER: _ClassVar[int]
    OPERATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    DAEMON_CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    PROJECTION_SELECTION_SHA256_FIELD_NUMBER: _ClassVar[int]
    MANAGED_CREDENTIAL_CLIENTS_FIELD_NUMBER: _ClassVar[int]
    ACCESS_FIELD_NUMBER: _ClassVar[int]
    WORKING_DIRECTORY_FIELD_NUMBER: _ClassVar[int]
    DEFAULTS_FIELD_NUMBER: _ClassVar[int]
    SERVER_URL_FIELD_NUMBER: _ClassVar[int]
    INTERCEPTION_FIELD_NUMBER: _ClassVar[int]
    HOST_KEY_RECORDED_FIELD_NUMBER: _ClassVar[int]
    BUILD_CACHE_FIELD_NUMBER: _ClassVar[int]
    environment_id: str
    pod_uid: str
    operation_generation: int
    daemon_credential: str
    projection_selection_sha256: str
    managed_credential_clients: str
    access: WorkspaceAccess
    working_directory: str
    defaults: WorkspaceDefaults
    server_url: str
    interception: bool
    host_key_recorded: bool
    build_cache: BuildCacheAttachment
    def __init__(self, environment_id: _Optional[str] = ..., pod_uid: _Optional[str] = ..., operation_generation: _Optional[int] = ..., daemon_credential: _Optional[str] = ..., projection_selection_sha256: _Optional[str] = ..., managed_credential_clients: _Optional[str] = ..., access: _Optional[_Union[WorkspaceAccess, _Mapping]] = ..., working_directory: _Optional[str] = ..., defaults: _Optional[_Union[WorkspaceDefaults, _Mapping]] = ..., server_url: _Optional[str] = ..., interception: bool = ..., host_key_recorded: bool = ..., build_cache: _Optional[_Union[BuildCacheAttachment, _Mapping]] = ...) -> None: ...

class BuildCacheAttachment(_message.Message):
    __slots__ = ("cache_origin", "org_id", "read_only", "cache_endpoint", "write_scope", "read_scopes")
    CACHE_ORIGIN_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    CACHE_ENDPOINT_FIELD_NUMBER: _ClassVar[int]
    WRITE_SCOPE_FIELD_NUMBER: _ClassVar[int]
    READ_SCOPES_FIELD_NUMBER: _ClassVar[int]
    cache_origin: str
    org_id: str
    read_only: bool
    cache_endpoint: str
    write_scope: str
    read_scopes: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, cache_origin: _Optional[str] = ..., org_id: _Optional[str] = ..., read_only: bool = ..., cache_endpoint: _Optional[str] = ..., write_scope: _Optional[str] = ..., read_scopes: _Optional[_Iterable[str]] = ...) -> None: ...

class WorkspaceDefaults(_message.Message):
    __slots__ = ("environment", "git")
    class EnvironmentEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ENVIRONMENT_FIELD_NUMBER: _ClassVar[int]
    GIT_FIELD_NUMBER: _ClassVar[int]
    environment: _containers.ScalarMap[str, str]
    git: GitIdentity
    def __init__(self, environment: _Optional[_Mapping[str, str]] = ..., git: _Optional[_Union[GitIdentity, _Mapping]] = ...) -> None: ...

class GitIdentity(_message.Message):
    __slots__ = ("email", "name")
    EMAIL_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    email: str
    name: str
    def __init__(self, email: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class WorkspaceAccess(_message.Message):
    __slots__ = ("peer_token", "peer_token_expires_at", "operation_generation", "coordinator_url", "direct_udp_endpoints", "peer_relay_endpoints", "app_ports", "mesh", "identity_files", "tailscale")
    PEER_TOKEN_FIELD_NUMBER: _ClassVar[int]
    PEER_TOKEN_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    OPERATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    COORDINATOR_URL_FIELD_NUMBER: _ClassVar[int]
    DIRECT_UDP_ENDPOINTS_FIELD_NUMBER: _ClassVar[int]
    PEER_RELAY_ENDPOINTS_FIELD_NUMBER: _ClassVar[int]
    APP_PORTS_FIELD_NUMBER: _ClassVar[int]
    MESH_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FILES_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_FIELD_NUMBER: _ClassVar[int]
    peer_token: str
    peer_token_expires_at: int
    operation_generation: int
    coordinator_url: str
    direct_udp_endpoints: _containers.RepeatedScalarFieldContainer[str]
    peer_relay_endpoints: _containers.RepeatedScalarFieldContainer[str]
    app_ports: _containers.RepeatedScalarFieldContainer[int]
    mesh: WorkspaceMeshAttachment
    identity_files: WorkspaceIdentityFiles
    tailscale: WorkspaceTailscaleConfig
    def __init__(self, peer_token: _Optional[str] = ..., peer_token_expires_at: _Optional[int] = ..., operation_generation: _Optional[int] = ..., coordinator_url: _Optional[str] = ..., direct_udp_endpoints: _Optional[_Iterable[str]] = ..., peer_relay_endpoints: _Optional[_Iterable[str]] = ..., app_ports: _Optional[_Iterable[int]] = ..., mesh: _Optional[_Union[WorkspaceMeshAttachment, _Mapping]] = ..., identity_files: _Optional[_Union[WorkspaceIdentityFiles, _Mapping]] = ..., tailscale: _Optional[_Union[WorkspaceTailscaleConfig, _Mapping]] = ...) -> None: ...

class WorkspaceTailscaleConfig(_message.Message):
    __slots__ = ("desired_state", "generation", "provider", "control_url", "auth_mode", "client_id", "audience", "tag", "accept_routes", "hostname")
    DESIRED_STATE_FIELD_NUMBER: _ClassVar[int]
    GENERATION_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    CONTROL_URL_FIELD_NUMBER: _ClassVar[int]
    AUTH_MODE_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ID_FIELD_NUMBER: _ClassVar[int]
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    ACCEPT_ROUTES_FIELD_NUMBER: _ClassVar[int]
    HOSTNAME_FIELD_NUMBER: _ClassVar[int]
    desired_state: str
    generation: int
    provider: str
    control_url: str
    auth_mode: str
    client_id: str
    audience: str
    tag: str
    accept_routes: bool
    hostname: str
    def __init__(self, desired_state: _Optional[str] = ..., generation: _Optional[int] = ..., provider: _Optional[str] = ..., control_url: _Optional[str] = ..., auth_mode: _Optional[str] = ..., client_id: _Optional[str] = ..., audience: _Optional[str] = ..., tag: _Optional[str] = ..., accept_routes: bool = ..., hostname: _Optional[str] = ...) -> None: ...

class WorkspaceIdentityFiles(_message.Message):
    __slots__ = ("files",)
    FILES_FIELD_NUMBER: _ClassVar[int]
    files: _containers.RepeatedCompositeFieldContainer[WorkspaceIdentityFile]
    def __init__(self, files: _Optional[_Iterable[_Union[WorkspaceIdentityFile, _Mapping]]] = ...) -> None: ...

class WorkspaceIdentityFile(_message.Message):
    __slots__ = ("audience", "file_name")
    AUDIENCE_FIELD_NUMBER: _ClassVar[int]
    FILE_NAME_FIELD_NUMBER: _ClassVar[int]
    audience: str
    file_name: str
    def __init__(self, audience: _Optional[str] = ..., file_name: _Optional[str] = ...) -> None: ...

class WorkspaceMeshAttachment(_message.Message):
    __slots__ = ("mesh_url", "org_id", "network_id", "node_name")
    MESH_URL_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_NAME_FIELD_NUMBER: _ClassVar[int]
    mesh_url: str
    org_id: str
    network_id: str
    node_name: str
    def __init__(self, mesh_url: _Optional[str] = ..., org_id: _Optional[str] = ..., network_id: _Optional[str] = ..., node_name: _Optional[str] = ...) -> None: ...

class RefreshAccessRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class RefreshAccessResponse(_message.Message):
    __slots__ = ("access",)
    ACCESS_FIELD_NUMBER: _ClassVar[int]
    access: WorkspaceAccess
    def __init__(self, access: _Optional[_Union[WorkspaceAccess, _Mapping]] = ...) -> None: ...

class RecordHostKeyRequest(_message.Message):
    __slots__ = ("public_key_openssh", "guest_carried_self_check")
    PUBLIC_KEY_OPENSSH_FIELD_NUMBER: _ClassVar[int]
    GUEST_CARRIED_SELF_CHECK_FIELD_NUMBER: _ClassVar[int]
    public_key_openssh: str
    guest_carried_self_check: GuestCarriedSelfCheck
    def __init__(self, public_key_openssh: _Optional[str] = ..., guest_carried_self_check: _Optional[_Union[GuestCarriedSelfCheck, _Mapping]] = ...) -> None: ...

class GuestCarriedSelfCheck(_message.Message):
    __slots__ = ("probes",)
    PROBES_FIELD_NUMBER: _ClassVar[int]
    probes: _containers.RepeatedCompositeFieldContainer[SelfCheckProbe]
    def __init__(self, probes: _Optional[_Iterable[_Union[SelfCheckProbe, _Mapping]]] = ...) -> None: ...

class SelfCheckProbe(_message.Message):
    __slots__ = ("name", "target", "refused")
    NAME_FIELD_NUMBER: _ClassVar[int]
    TARGET_FIELD_NUMBER: _ClassVar[int]
    REFUSED_FIELD_NUMBER: _ClassVar[int]
    name: str
    target: str
    refused: bool
    def __init__(self, name: _Optional[str] = ..., target: _Optional[str] = ..., refused: bool = ...) -> None: ...

class RecordHostKeyResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class AllocatePeerRelayRequest(_message.Message):
    __slots__ = ("disco_keys", "relay_generation")
    DISCO_KEYS_FIELD_NUMBER: _ClassVar[int]
    RELAY_GENERATION_FIELD_NUMBER: _ClassVar[int]
    disco_keys: _containers.RepeatedScalarFieldContainer[str]
    relay_generation: int
    def __init__(self, disco_keys: _Optional[_Iterable[str]] = ..., relay_generation: _Optional[int] = ...) -> None: ...

class AllocatePeerRelayResponse(_message.Message):
    __slots__ = ("relay_generation", "server_disco_key", "disco_keys", "lamport_id", "vni", "bind_lifetime_ns", "steady_state_lifetime_ns", "addr_ports")
    RELAY_GENERATION_FIELD_NUMBER: _ClassVar[int]
    SERVER_DISCO_KEY_FIELD_NUMBER: _ClassVar[int]
    DISCO_KEYS_FIELD_NUMBER: _ClassVar[int]
    LAMPORT_ID_FIELD_NUMBER: _ClassVar[int]
    VNI_FIELD_NUMBER: _ClassVar[int]
    BIND_LIFETIME_NS_FIELD_NUMBER: _ClassVar[int]
    STEADY_STATE_LIFETIME_NS_FIELD_NUMBER: _ClassVar[int]
    ADDR_PORTS_FIELD_NUMBER: _ClassVar[int]
    relay_generation: int
    server_disco_key: str
    disco_keys: _containers.RepeatedScalarFieldContainer[str]
    lamport_id: int
    vni: int
    bind_lifetime_ns: int
    steady_state_lifetime_ns: int
    addr_ports: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, relay_generation: _Optional[int] = ..., server_disco_key: _Optional[str] = ..., disco_keys: _Optional[_Iterable[str]] = ..., lamport_id: _Optional[int] = ..., vni: _Optional[int] = ..., bind_lifetime_ns: _Optional[int] = ..., steady_state_lifetime_ns: _Optional[int] = ..., addr_ports: _Optional[_Iterable[str]] = ...) -> None: ...

class IssueMeshEnrollmentRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class IssueMeshEnrollmentResponse(_message.Message):
    __slots__ = ("enrollment_code", "expires_at", "attachment")
    ENROLLMENT_CODE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    ATTACHMENT_FIELD_NUMBER: _ClassVar[int]
    enrollment_code: str
    expires_at: int
    attachment: WorkspaceMeshAttachment
    def __init__(self, enrollment_code: _Optional[str] = ..., expires_at: _Optional[int] = ..., attachment: _Optional[_Union[WorkspaceMeshAttachment, _Mapping]] = ...) -> None: ...

class ReportMeshAttachmentRequest(_message.Message):
    __slots__ = ("report",)
    REPORT_FIELD_NUMBER: _ClassVar[int]
    report: MeshAttachmentReport
    def __init__(self, report: _Optional[_Union[MeshAttachmentReport, str]] = ...) -> None: ...

class ReportMeshAttachmentResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ReportWakeRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ReportWakeResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class IssueIdentityTokenRequest(_message.Message):
    __slots__ = ("resource",)
    RESOURCE_FIELD_NUMBER: _ClassVar[int]
    resource: str
    def __init__(self, resource: _Optional[str] = ...) -> None: ...

class IssueIdentityTokenResponse(_message.Message):
    __slots__ = ("token", "expires_at")
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    token: str
    expires_at: int
    def __init__(self, token: _Optional[str] = ..., expires_at: _Optional[int] = ...) -> None: ...

class ReportTailscaleStatusRequest(_message.Message):
    __slots__ = ("generation", "status", "tailnet_name", "tailscale_ip", "magic_dns", "auth_url", "transport", "error_code", "error_message")
    GENERATION_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    TAILNET_NAME_FIELD_NUMBER: _ClassVar[int]
    TAILSCALE_IP_FIELD_NUMBER: _ClassVar[int]
    MAGIC_DNS_FIELD_NUMBER: _ClassVar[int]
    AUTH_URL_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    ERROR_CODE_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    generation: int
    status: str
    tailnet_name: str
    tailscale_ip: str
    magic_dns: str
    auth_url: str
    transport: str
    error_code: str
    error_message: str
    def __init__(self, generation: _Optional[int] = ..., status: _Optional[str] = ..., tailnet_name: _Optional[str] = ..., tailscale_ip: _Optional[str] = ..., magic_dns: _Optional[str] = ..., auth_url: _Optional[str] = ..., transport: _Optional[str] = ..., error_code: _Optional[str] = ..., error_message: _Optional[str] = ...) -> None: ...

class ReportTailscaleStatusResponse(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class IssueSandboxApiTokenRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class IssueSandboxApiTokenResponse(_message.Message):
    __slots__ = ("token", "expires_at", "environment_id", "org_id", "server_url", "capabilities")
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    ENVIRONMENT_ID_FIELD_NUMBER: _ClassVar[int]
    ORG_ID_FIELD_NUMBER: _ClassVar[int]
    SERVER_URL_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    token: str
    expires_at: int
    environment_id: str
    org_id: str
    server_url: str
    capabilities: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, token: _Optional[str] = ..., expires_at: _Optional[int] = ..., environment_id: _Optional[str] = ..., org_id: _Optional[str] = ..., server_url: _Optional[str] = ..., capabilities: _Optional[_Iterable[str]] = ...) -> None: ...

class DeliverMeshReplyRequest(_message.Message):
    __slots__ = ("message_id", "terminal_state", "reply_text", "error_reason")
    MESSAGE_ID_FIELD_NUMBER: _ClassVar[int]
    TERMINAL_STATE_FIELD_NUMBER: _ClassVar[int]
    REPLY_TEXT_FIELD_NUMBER: _ClassVar[int]
    ERROR_REASON_FIELD_NUMBER: _ClassVar[int]
    message_id: str
    terminal_state: str
    reply_text: str
    error_reason: str
    def __init__(self, message_id: _Optional[str] = ..., terminal_state: _Optional[str] = ..., reply_text: _Optional[str] = ..., error_reason: _Optional[str] = ...) -> None: ...

class DeliverMeshReplyResponse(_message.Message):
    __slots__ = ("delivered",)
    DELIVERED_FIELD_NUMBER: _ClassVar[int]
    delivered: bool
    def __init__(self, delivered: bool = ...) -> None: ...

class SnpReportMetadata(_message.Message):
    __slots__ = ("report_version", "vmpl", "guest_svn", "sig_algo", "policy", "plat_info", "cpuid_family", "cpuid_model", "cpuid_stepping", "firmware_current", "firmware_committed", "reported_tcb", "current_tcb", "committed_tcb")
    REPORT_VERSION_FIELD_NUMBER: _ClassVar[int]
    VMPL_FIELD_NUMBER: _ClassVar[int]
    GUEST_SVN_FIELD_NUMBER: _ClassVar[int]
    SIG_ALGO_FIELD_NUMBER: _ClassVar[int]
    POLICY_FIELD_NUMBER: _ClassVar[int]
    PLAT_INFO_FIELD_NUMBER: _ClassVar[int]
    CPUID_FAMILY_FIELD_NUMBER: _ClassVar[int]
    CPUID_MODEL_FIELD_NUMBER: _ClassVar[int]
    CPUID_STEPPING_FIELD_NUMBER: _ClassVar[int]
    FIRMWARE_CURRENT_FIELD_NUMBER: _ClassVar[int]
    FIRMWARE_COMMITTED_FIELD_NUMBER: _ClassVar[int]
    REPORTED_TCB_FIELD_NUMBER: _ClassVar[int]
    CURRENT_TCB_FIELD_NUMBER: _ClassVar[int]
    COMMITTED_TCB_FIELD_NUMBER: _ClassVar[int]
    report_version: int
    vmpl: int
    guest_svn: int
    sig_algo: int
    policy: int
    plat_info: int
    cpuid_family: int
    cpuid_model: int
    cpuid_stepping: int
    firmware_current: str
    firmware_committed: str
    reported_tcb: SnpTcbVersion
    current_tcb: SnpTcbVersion
    committed_tcb: SnpTcbVersion
    def __init__(self, report_version: _Optional[int] = ..., vmpl: _Optional[int] = ..., guest_svn: _Optional[int] = ..., sig_algo: _Optional[int] = ..., policy: _Optional[int] = ..., plat_info: _Optional[int] = ..., cpuid_family: _Optional[int] = ..., cpuid_model: _Optional[int] = ..., cpuid_stepping: _Optional[int] = ..., firmware_current: _Optional[str] = ..., firmware_committed: _Optional[str] = ..., reported_tcb: _Optional[_Union[SnpTcbVersion, _Mapping]] = ..., current_tcb: _Optional[_Union[SnpTcbVersion, _Mapping]] = ..., committed_tcb: _Optional[_Union[SnpTcbVersion, _Mapping]] = ...) -> None: ...

class SnpTcbVersion(_message.Message):
    __slots__ = ("fmc", "bootloader", "tee", "snp", "microcode")
    FMC_FIELD_NUMBER: _ClassVar[int]
    BOOTLOADER_FIELD_NUMBER: _ClassVar[int]
    TEE_FIELD_NUMBER: _ClassVar[int]
    SNP_FIELD_NUMBER: _ClassVar[int]
    MICROCODE_FIELD_NUMBER: _ClassVar[int]
    fmc: int
    bootloader: int
    tee: int
    snp: int
    microcode: int
    def __init__(self, fmc: _Optional[int] = ..., bootloader: _Optional[int] = ..., tee: _Optional[int] = ..., snp: _Optional[int] = ..., microcode: _Optional[int] = ...) -> None: ...

class RecordConfidentialAttestationRequest(_message.Message):
    __slots__ = ("ear_token", "report_metadata")
    EAR_TOKEN_FIELD_NUMBER: _ClassVar[int]
    REPORT_METADATA_FIELD_NUMBER: _ClassVar[int]
    ear_token: str
    report_metadata: SnpReportMetadata
    def __init__(self, ear_token: _Optional[str] = ..., report_metadata: _Optional[_Union[SnpReportMetadata, _Mapping]] = ...) -> None: ...

class RecordConfidentialAttestationResponse(_message.Message):
    __slots__ = ("recorded",)
    RECORDED_FIELD_NUMBER: _ClassVar[int]
    recorded: bool
    def __init__(self, recorded: bool = ...) -> None: ...

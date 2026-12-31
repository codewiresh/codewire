from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CredentialAuthenticationKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CREDENTIAL_AUTHENTICATION_KIND_UNSPECIFIED: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_OAUTH: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_API_KEY: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_ACCESS_TOKEN: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_GITHUB_APP: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_SSH_KEY: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_CLAUDE_SIGN_IN: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_AWS_ACCESS_KEY: _ClassVar[CredentialAuthenticationKind]
    CREDENTIAL_AUTHENTICATION_KIND_AWS_WEB_IDENTITY: _ClassVar[CredentialAuthenticationKind]

class CredentialStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CREDENTIAL_STATUS_UNSPECIFIED: _ClassVar[CredentialStatus]
    CREDENTIAL_STATUS_ACTIVE: _ClassVar[CredentialStatus]
    CREDENTIAL_STATUS_REVOKED: _ClassVar[CredentialStatus]
    CREDENTIAL_STATUS_EXPIRED: _ClassVar[CredentialStatus]
    CREDENTIAL_STATUS_REFRESH_FAILED: _ClassVar[CredentialStatus]

class GithubAppAccountKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    GITHUB_APP_ACCOUNT_KIND_UNSPECIFIED: _ClassVar[GithubAppAccountKind]
    GITHUB_APP_ACCOUNT_KIND_USER: _ClassVar[GithubAppAccountKind]
    GITHUB_APP_ACCOUNT_KIND_ORGANIZATION: _ClassVar[GithubAppAccountKind]
    GITHUB_APP_ACCOUNT_KIND_ENTERPRISE: _ClassVar[GithubAppAccountKind]

class ProviderRevocationOutcome(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PROVIDER_REVOCATION_OUTCOME_UNSPECIFIED: _ClassVar[ProviderRevocationOutcome]
    PROVIDER_REVOCATION_OUTCOME_CONFIRMED: _ClassVar[ProviderRevocationOutcome]
    PROVIDER_REVOCATION_OUTCOME_NOT_AVAILABLE: _ClassVar[ProviderRevocationOutcome]
    PROVIDER_REVOCATION_OUTCOME_FAILED: _ClassVar[ProviderRevocationOutcome]

class ProviderRevocationFailure(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PROVIDER_REVOCATION_FAILURE_UNSPECIFIED: _ClassVar[ProviderRevocationFailure]
    PROVIDER_REVOCATION_FAILURE_UNAVAILABLE: _ClassVar[ProviderRevocationFailure]
    PROVIDER_REVOCATION_FAILURE_REFUSED: _ClassVar[ProviderRevocationFailure]
    PROVIDER_REVOCATION_FAILURE_UNREADABLE: _ClassVar[ProviderRevocationFailure]
    PROVIDER_REVOCATION_FAILURE_EXPIRED: _ClassVar[ProviderRevocationFailure]
    PROVIDER_REVOCATION_FAILURE_NOT_READ: _ClassVar[ProviderRevocationFailure]
CREDENTIAL_AUTHENTICATION_KIND_UNSPECIFIED: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_OAUTH: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_API_KEY: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_ACCESS_TOKEN: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_GITHUB_APP: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_SSH_KEY: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_CLAUDE_SIGN_IN: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_AWS_ACCESS_KEY: CredentialAuthenticationKind
CREDENTIAL_AUTHENTICATION_KIND_AWS_WEB_IDENTITY: CredentialAuthenticationKind
CREDENTIAL_STATUS_UNSPECIFIED: CredentialStatus
CREDENTIAL_STATUS_ACTIVE: CredentialStatus
CREDENTIAL_STATUS_REVOKED: CredentialStatus
CREDENTIAL_STATUS_EXPIRED: CredentialStatus
CREDENTIAL_STATUS_REFRESH_FAILED: CredentialStatus
GITHUB_APP_ACCOUNT_KIND_UNSPECIFIED: GithubAppAccountKind
GITHUB_APP_ACCOUNT_KIND_USER: GithubAppAccountKind
GITHUB_APP_ACCOUNT_KIND_ORGANIZATION: GithubAppAccountKind
GITHUB_APP_ACCOUNT_KIND_ENTERPRISE: GithubAppAccountKind
PROVIDER_REVOCATION_OUTCOME_UNSPECIFIED: ProviderRevocationOutcome
PROVIDER_REVOCATION_OUTCOME_CONFIRMED: ProviderRevocationOutcome
PROVIDER_REVOCATION_OUTCOME_NOT_AVAILABLE: ProviderRevocationOutcome
PROVIDER_REVOCATION_OUTCOME_FAILED: ProviderRevocationOutcome
PROVIDER_REVOCATION_FAILURE_UNSPECIFIED: ProviderRevocationFailure
PROVIDER_REVOCATION_FAILURE_UNAVAILABLE: ProviderRevocationFailure
PROVIDER_REVOCATION_FAILURE_REFUSED: ProviderRevocationFailure
PROVIDER_REVOCATION_FAILURE_UNREADABLE: ProviderRevocationFailure
PROVIDER_REVOCATION_FAILURE_EXPIRED: ProviderRevocationFailure
PROVIDER_REVOCATION_FAILURE_NOT_READ: ProviderRevocationFailure

class ReadGithubRepositoryProjectYamlRequest(_message.Message):
    __slots__ = ("repository_full_name", "git_ref")
    REPOSITORY_FULL_NAME_FIELD_NUMBER: _ClassVar[int]
    GIT_REF_FIELD_NUMBER: _ClassVar[int]
    repository_full_name: str
    git_ref: str
    def __init__(self, repository_full_name: _Optional[str] = ..., git_ref: _Optional[str] = ...) -> None: ...

class ReadGithubRepositoryProjectYamlResponse(_message.Message):
    __slots__ = ("found", "yaml_bytes")
    FOUND_FIELD_NUMBER: _ClassVar[int]
    YAML_BYTES_FIELD_NUMBER: _ClassVar[int]
    found: bool
    yaml_bytes: bytes
    def __init__(self, found: bool = ..., yaml_bytes: _Optional[bytes] = ...) -> None: ...

class ListGithubPendingPermissionsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListGithubPendingPermissionsResponse(_message.Message):
    __slots__ = ("pending_permissions",)
    PENDING_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    pending_permissions: _containers.RepeatedCompositeFieldContainer[GithubAppPendingPermissions]
    def __init__(self, pending_permissions: _Optional[_Iterable[_Union[GithubAppPendingPermissions, _Mapping]]] = ...) -> None: ...

class ListGithubRepositoriesRequest(_message.Message):
    __slots__ = ("page_size", "page_token")
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    page_size: int
    page_token: str
    def __init__(self, page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class GithubRepository(_message.Message):
    __slots__ = ("repository_id", "full_name", "default_branch", "clone_url", "is_private", "archived", "disabled")
    REPOSITORY_ID_FIELD_NUMBER: _ClassVar[int]
    FULL_NAME_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_BRANCH_FIELD_NUMBER: _ClassVar[int]
    CLONE_URL_FIELD_NUMBER: _ClassVar[int]
    IS_PRIVATE_FIELD_NUMBER: _ClassVar[int]
    ARCHIVED_FIELD_NUMBER: _ClassVar[int]
    DISABLED_FIELD_NUMBER: _ClassVar[int]
    repository_id: str
    full_name: str
    default_branch: str
    clone_url: str
    is_private: bool
    archived: bool
    disabled: bool
    def __init__(self, repository_id: _Optional[str] = ..., full_name: _Optional[str] = ..., default_branch: _Optional[str] = ..., clone_url: _Optional[str] = ..., is_private: bool = ..., archived: bool = ..., disabled: bool = ...) -> None: ...

class ListGithubRepositoriesResponse(_message.Message):
    __slots__ = ("repositories", "next_page_token")
    REPOSITORIES_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    repositories: _containers.RepeatedCompositeFieldContainer[GithubRepository]
    next_page_token: str
    def __init__(self, repositories: _Optional[_Iterable[_Union[GithubRepository, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class Credential(_message.Message):
    __slots__ = ("id", "name", "provider", "authentication_kind", "account_hint", "status", "expires_at_unix", "revocation_generation", "ssh_public_key", "registry_binding", "bound_binding")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    AUTHENTICATION_KIND_FIELD_NUMBER: _ClassVar[int]
    ACCOUNT_HINT_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    SSH_PUBLIC_KEY_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_BINDING_FIELD_NUMBER: _ClassVar[int]
    BOUND_BINDING_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    provider: str
    authentication_kind: CredentialAuthenticationKind
    account_hint: str
    status: CredentialStatus
    expires_at_unix: int
    revocation_generation: int
    ssh_public_key: SshPublicKey
    registry_binding: RegistryBinding
    bound_binding: BoundCredentialBinding
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., provider: _Optional[str] = ..., authentication_kind: _Optional[_Union[CredentialAuthenticationKind, str]] = ..., account_hint: _Optional[str] = ..., status: _Optional[_Union[CredentialStatus, str]] = ..., expires_at_unix: _Optional[int] = ..., revocation_generation: _Optional[int] = ..., ssh_public_key: _Optional[_Union[SshPublicKey, _Mapping]] = ..., registry_binding: _Optional[_Union[RegistryBinding, _Mapping]] = ..., bound_binding: _Optional[_Union[BoundCredentialBinding, _Mapping]] = ...) -> None: ...

class BoundCredentialBinding(_message.Message):
    __slots__ = ("hosts", "presentation", "headers", "scheme", "prefix", "username", "env_var")
    HOSTS_FIELD_NUMBER: _ClassVar[int]
    PRESENTATION_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    SCHEME_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    ENV_VAR_FIELD_NUMBER: _ClassVar[int]
    hosts: _containers.RepeatedScalarFieldContainer[str]
    presentation: str
    headers: _containers.RepeatedScalarFieldContainer[str]
    scheme: str
    prefix: str
    username: str
    env_var: str
    def __init__(self, hosts: _Optional[_Iterable[str]] = ..., presentation: _Optional[str] = ..., headers: _Optional[_Iterable[str]] = ..., scheme: _Optional[str] = ..., prefix: _Optional[str] = ..., username: _Optional[str] = ..., env_var: _Optional[str] = ...) -> None: ...

class RegistryBinding(_message.Message):
    __slots__ = ("registry_hosts", "username", "token_endpoint", "preset")
    REGISTRY_HOSTS_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    TOKEN_ENDPOINT_FIELD_NUMBER: _ClassVar[int]
    PRESET_FIELD_NUMBER: _ClassVar[int]
    registry_hosts: _containers.RepeatedScalarFieldContainer[str]
    username: str
    token_endpoint: str
    preset: str
    def __init__(self, registry_hosts: _Optional[_Iterable[str]] = ..., username: _Optional[str] = ..., token_endpoint: _Optional[str] = ..., preset: _Optional[str] = ...) -> None: ...

class SshPublicKey(_message.Message):
    __slots__ = ("openssh", "fingerprint")
    OPENSSH_FIELD_NUMBER: _ClassVar[int]
    FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    openssh: str
    fingerprint: str
    def __init__(self, openssh: _Optional[str] = ..., fingerprint: _Optional[str] = ...) -> None: ...

class GenerateSshCredentialRequest(_message.Message):
    __slots__ = ("name", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class GenerateSshCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddSshCredentialRequest(_message.Message):
    __slots__ = ("name", "private_key", "passphrase", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    PRIVATE_KEY_FIELD_NUMBER: _ClassVar[int]
    PASSPHRASE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    private_key: bytes
    passphrase: bytes
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., private_key: _Optional[bytes] = ..., passphrase: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddSshCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class ListCredentialsRequest(_message.Message):
    __slots__ = ("page_size", "page_token")
    PAGE_SIZE_FIELD_NUMBER: _ClassVar[int]
    PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    page_size: int
    page_token: str
    def __init__(self, page_size: _Optional[int] = ..., page_token: _Optional[str] = ...) -> None: ...

class ListCredentialsResponse(_message.Message):
    __slots__ = ("credentials", "next_page_token")
    CREDENTIALS_FIELD_NUMBER: _ClassVar[int]
    NEXT_PAGE_TOKEN_FIELD_NUMBER: _ClassVar[int]
    credentials: _containers.RepeatedCompositeFieldContainer[Credential]
    next_page_token: str
    def __init__(self, credentials: _Optional[_Iterable[_Union[Credential, _Mapping]]] = ..., next_page_token: _Optional[str] = ...) -> None: ...

class GetCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "name", "provider")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    name: str
    provider: str
    def __init__(self, credential_id: _Optional[str] = ..., name: _Optional[str] = ..., provider: _Optional[str] = ...) -> None: ...

class GetCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class EnrollCodexRequest(_message.Message):
    __slots__ = ("name", "credential_id", "expected_revocation_generation", "accepts_heartbeats")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    ACCEPTS_HEARTBEATS_FIELD_NUMBER: _ClassVar[int]
    name: str
    credential_id: str
    expected_revocation_generation: int
    accepts_heartbeats: bool
    def __init__(self, name: _Optional[str] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., accepts_heartbeats: bool = ...) -> None: ...

class EnrollGithubRequest(_message.Message):
    __slots__ = ("name", "credential_id", "expected_revocation_generation", "accepts_heartbeats")
    NAME_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    ACCEPTS_HEARTBEATS_FIELD_NUMBER: _ClassVar[int]
    name: str
    credential_id: str
    expected_revocation_generation: int
    accepts_heartbeats: bool
    def __init__(self, name: _Optional[str] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., accepts_heartbeats: bool = ...) -> None: ...

class EnrollmentHeartbeat(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class AddApiKeyCredentialRequest(_message.Message):
    __slots__ = ("provider", "name", "value", "expires_at_unix")
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    provider: str
    name: str
    value: bytes
    expires_at_unix: int
    def __init__(self, provider: _Optional[str] = ..., name: _Optional[str] = ..., value: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddApiKeyCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddBedrockCredentialRequest(_message.Message):
    __slots__ = ("name", "region", "access_key_id", "secret_access_key", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    REGION_FIELD_NUMBER: _ClassVar[int]
    ACCESS_KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SECRET_ACCESS_KEY_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    region: str
    access_key_id: str
    secret_access_key: bytes
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., region: _Optional[str] = ..., access_key_id: _Optional[str] = ..., secret_access_key: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddBedrockCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddBedrockOidcCredentialRequest(_message.Message):
    __slots__ = ("name", "region", "role_arn", "session_duration_seconds", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    REGION_FIELD_NUMBER: _ClassVar[int]
    ROLE_ARN_FIELD_NUMBER: _ClassVar[int]
    SESSION_DURATION_SECONDS_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    region: str
    role_arn: str
    session_duration_seconds: int
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., region: _Optional[str] = ..., role_arn: _Optional[str] = ..., session_duration_seconds: _Optional[int] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddBedrockOidcCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddClaudeSubscriptionTokenCredentialRequest(_message.Message):
    __slots__ = ("name", "token", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    token: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., token: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class AddClaudeSubscriptionTokenCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class StartClaudeSignInRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class StartClaudeSignInResponse(_message.Message):
    __slots__ = ("authorize_url", "sign_in", "expires_at_unix")
    AUTHORIZE_URL_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    authorize_url: str
    sign_in: str
    expires_at_unix: int
    def __init__(self, authorize_url: _Optional[str] = ..., sign_in: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteClaudeSignInRequest(_message.Message):
    __slots__ = ("name", "sign_in", "authorization_code", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    sign_in: str
    authorization_code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., sign_in: _Optional[str] = ..., authorization_code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteClaudeSignInResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class StartAntigravitySignInRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class StartAntigravitySignInResponse(_message.Message):
    __slots__ = ("authorize_url", "sign_in", "expires_at_unix")
    AUTHORIZE_URL_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    authorize_url: str
    sign_in: str
    expires_at_unix: int
    def __init__(self, authorize_url: _Optional[str] = ..., sign_in: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteAntigravitySignInRequest(_message.Message):
    __slots__ = ("name", "sign_in", "authorization_code", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    sign_in: str
    authorization_code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., sign_in: _Optional[str] = ..., authorization_code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteAntigravitySignInResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class StartGmailSignInRequest(_message.Message):
    __slots__ = ("access_mode", "calendar_enabled", "drive_enabled")
    ACCESS_MODE_FIELD_NUMBER: _ClassVar[int]
    CALENDAR_ENABLED_FIELD_NUMBER: _ClassVar[int]
    DRIVE_ENABLED_FIELD_NUMBER: _ClassVar[int]
    access_mode: str
    calendar_enabled: bool
    drive_enabled: bool
    def __init__(self, access_mode: _Optional[str] = ..., calendar_enabled: bool = ..., drive_enabled: bool = ...) -> None: ...

class StartGmailSignInResponse(_message.Message):
    __slots__ = ("authorize_url", "sign_in", "expires_at_unix")
    AUTHORIZE_URL_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    authorize_url: str
    sign_in: str
    expires_at_unix: int
    def __init__(self, authorize_url: _Optional[str] = ..., sign_in: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteGmailSignInRequest(_message.Message):
    __slots__ = ("name", "sign_in", "authorization_code", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    sign_in: str
    authorization_code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., sign_in: _Optional[str] = ..., authorization_code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteGmailSignInResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class StartSlackSignInRequest(_message.Message):
    __slots__ = ("identity_mode",)
    IDENTITY_MODE_FIELD_NUMBER: _ClassVar[int]
    identity_mode: str
    def __init__(self, identity_mode: _Optional[str] = ...) -> None: ...

class StartSlackSignInResponse(_message.Message):
    __slots__ = ("authorize_url", "sign_in", "expires_at_unix")
    AUTHORIZE_URL_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    authorize_url: str
    sign_in: str
    expires_at_unix: int
    def __init__(self, authorize_url: _Optional[str] = ..., sign_in: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteSlackSignInRequest(_message.Message):
    __slots__ = ("name", "sign_in", "authorization_code", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    sign_in: str
    authorization_code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., sign_in: _Optional[str] = ..., authorization_code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteSlackSignInResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class StartNotionSignInRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class StartNotionSignInResponse(_message.Message):
    __slots__ = ("authorize_url", "sign_in", "expires_at_unix")
    AUTHORIZE_URL_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    authorize_url: str
    sign_in: str
    expires_at_unix: int
    def __init__(self, authorize_url: _Optional[str] = ..., sign_in: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class CompleteNotionSignInRequest(_message.Message):
    __slots__ = ("name", "sign_in", "authorization_code", "credential_id", "expected_revocation_generation")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SIGN_IN_FIELD_NUMBER: _ClassVar[int]
    AUTHORIZATION_CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    name: str
    sign_in: str
    authorization_code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, name: _Optional[str] = ..., sign_in: _Optional[str] = ..., authorization_code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteNotionSignInResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddMessagingCredentialRequest(_message.Message):
    __slots__ = ("provider", "name", "api_key", "allowed_recipients", "expires_at_unix")
    PROVIDER_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    API_KEY_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_RECIPIENTS_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    provider: str
    name: str
    api_key: bytes
    allowed_recipients: _containers.RepeatedScalarFieldContainer[str]
    expires_at_unix: int
    def __init__(self, provider: _Optional[str] = ..., name: _Optional[str] = ..., api_key: _Optional[bytes] = ..., allowed_recipients: _Optional[_Iterable[str]] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddMessagingCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class VerifySendblueContactRequest(_message.Message):
    __slots__ = ("phone_number",)
    PHONE_NUMBER_FIELD_NUMBER: _ClassVar[int]
    phone_number: str
    def __init__(self, phone_number: _Optional[str] = ...) -> None: ...

class VerifySendblueContactResponse(_message.Message):
    __slots__ = ("accepted",)
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    accepted: bool
    def __init__(self, accepted: bool = ...) -> None: ...

class AddRegistryCredentialRequest(_message.Message):
    __slots__ = ("name", "registry_hosts", "username", "token_endpoint", "preset", "password", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    REGISTRY_HOSTS_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    TOKEN_ENDPOINT_FIELD_NUMBER: _ClassVar[int]
    PRESET_FIELD_NUMBER: _ClassVar[int]
    PASSWORD_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    registry_hosts: _containers.RepeatedScalarFieldContainer[str]
    username: str
    token_endpoint: str
    preset: str
    password: bytes
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., registry_hosts: _Optional[_Iterable[str]] = ..., username: _Optional[str] = ..., token_endpoint: _Optional[str] = ..., preset: _Optional[str] = ..., password: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddRegistryCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class AddBoundCredentialRequest(_message.Message):
    __slots__ = ("name", "hosts", "presentation", "headers", "scheme", "prefix", "username", "env_var", "token", "expires_at_unix")
    NAME_FIELD_NUMBER: _ClassVar[int]
    HOSTS_FIELD_NUMBER: _ClassVar[int]
    PRESENTATION_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    SCHEME_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    ENV_VAR_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    name: str
    hosts: _containers.RepeatedScalarFieldContainer[str]
    presentation: str
    headers: _containers.RepeatedScalarFieldContainer[str]
    scheme: str
    prefix: str
    username: str
    env_var: str
    token: bytes
    expires_at_unix: int
    def __init__(self, name: _Optional[str] = ..., hosts: _Optional[_Iterable[str]] = ..., presentation: _Optional[str] = ..., headers: _Optional[_Iterable[str]] = ..., scheme: _Optional[str] = ..., prefix: _Optional[str] = ..., username: _Optional[str] = ..., env_var: _Optional[str] = ..., token: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class AddBoundCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class UpdateBoundCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "expected_revocation_generation", "name", "hosts", "presentation", "headers", "scheme", "prefix", "username", "env_var", "token", "expires_at_unix", "update_expires_at")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    HOSTS_FIELD_NUMBER: _ClassVar[int]
    PRESENTATION_FIELD_NUMBER: _ClassVar[int]
    HEADERS_FIELD_NUMBER: _ClassVar[int]
    SCHEME_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    USERNAME_FIELD_NUMBER: _ClassVar[int]
    ENV_VAR_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    UPDATE_EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    expected_revocation_generation: int
    name: str
    hosts: _containers.RepeatedScalarFieldContainer[str]
    presentation: str
    headers: _containers.RepeatedScalarFieldContainer[str]
    scheme: str
    prefix: str
    username: str
    env_var: str
    token: bytes
    expires_at_unix: int
    update_expires_at: bool
    def __init__(self, credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., name: _Optional[str] = ..., hosts: _Optional[_Iterable[str]] = ..., presentation: _Optional[str] = ..., headers: _Optional[_Iterable[str]] = ..., scheme: _Optional[str] = ..., prefix: _Optional[str] = ..., username: _Optional[str] = ..., env_var: _Optional[str] = ..., token: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ..., update_expires_at: bool = ...) -> None: ...

class UpdateBoundCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class RenameCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "expected_revocation_generation", "expected_name", "name")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_NAME_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    expected_revocation_generation: int
    expected_name: str
    name: str
    def __init__(self, credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., expected_name: _Optional[str] = ..., name: _Optional[str] = ...) -> None: ...

class RenameCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class RotateApiKeyCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "expected_revocation_generation", "value", "expires_at_unix")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    expected_revocation_generation: int
    value: bytes
    expires_at_unix: int
    def __init__(self, credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., value: _Optional[bytes] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class RotateApiKeyCredentialResponse(_message.Message):
    __slots__ = ("credential",)
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ...) -> None: ...

class CodexDeviceChallenge(_message.Message):
    __slots__ = ("verification_url", "user_code", "expires_at_unix")
    VERIFICATION_URL_FIELD_NUMBER: _ClassVar[int]
    USER_CODE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    verification_url: str
    user_code: str
    expires_at_unix: int
    def __init__(self, verification_url: _Optional[str] = ..., user_code: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class EnrollCodexResponse(_message.Message):
    __slots__ = ("challenge", "credential", "heartbeat")
    CHALLENGE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    challenge: CodexDeviceChallenge
    credential: Credential
    heartbeat: EnrollmentHeartbeat
    def __init__(self, challenge: _Optional[_Union[CodexDeviceChallenge, _Mapping]] = ..., credential: _Optional[_Union[Credential, _Mapping]] = ..., heartbeat: _Optional[_Union[EnrollmentHeartbeat, _Mapping]] = ...) -> None: ...

class GithubDeviceChallenge(_message.Message):
    __slots__ = ("verification_url", "user_code", "expires_at_unix")
    VERIFICATION_URL_FIELD_NUMBER: _ClassVar[int]
    USER_CODE_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_UNIX_FIELD_NUMBER: _ClassVar[int]
    verification_url: str
    user_code: str
    expires_at_unix: int
    def __init__(self, verification_url: _Optional[str] = ..., user_code: _Optional[str] = ..., expires_at_unix: _Optional[int] = ...) -> None: ...

class EnrollGithubResponse(_message.Message):
    __slots__ = ("challenge", "credential", "heartbeat", "pending_permissions")
    CHALLENGE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    PENDING_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    challenge: GithubDeviceChallenge
    credential: Credential
    heartbeat: EnrollmentHeartbeat
    pending_permissions: _containers.RepeatedCompositeFieldContainer[GithubAppPendingPermissions]
    def __init__(self, challenge: _Optional[_Union[GithubDeviceChallenge, _Mapping]] = ..., credential: _Optional[_Union[Credential, _Mapping]] = ..., heartbeat: _Optional[_Union[EnrollmentHeartbeat, _Mapping]] = ..., pending_permissions: _Optional[_Iterable[_Union[GithubAppPendingPermissions, _Mapping]]] = ...) -> None: ...

class GithubAppPendingPermissions(_message.Message):
    __slots__ = ("account", "installation_id", "account_kind")
    ACCOUNT_FIELD_NUMBER: _ClassVar[int]
    INSTALLATION_ID_FIELD_NUMBER: _ClassVar[int]
    ACCOUNT_KIND_FIELD_NUMBER: _ClassVar[int]
    account: str
    installation_id: int
    account_kind: GithubAppAccountKind
    def __init__(self, account: _Optional[str] = ..., installation_id: _Optional[int] = ..., account_kind: _Optional[_Union[GithubAppAccountKind, str]] = ...) -> None: ...

class CompleteGithubAppAuthorizationRequest(_message.Message):
    __slots__ = ("code", "credential_id", "expected_revocation_generation")
    CODE_FIELD_NUMBER: _ClassVar[int]
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    code: bytes
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, code: _Optional[bytes] = ..., credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class CompleteGithubAppAuthorizationResponse(_message.Message):
    __slots__ = ("credential", "pending_permissions")
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    PENDING_PERMISSIONS_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    pending_permissions: _containers.RepeatedCompositeFieldContainer[GithubAppPendingPermissions]
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ..., pending_permissions: _Optional[_Iterable[_Union[GithubAppPendingPermissions, _Mapping]]] = ...) -> None: ...

class RevokeCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "expected_revocation_generation")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    expected_revocation_generation: int
    def __init__(self, credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ...) -> None: ...

class RevokeCredentialResponse(_message.Message):
    __slots__ = ("credential", "provider_revocation")
    CREDENTIAL_FIELD_NUMBER: _ClassVar[int]
    PROVIDER_REVOCATION_FIELD_NUMBER: _ClassVar[int]
    credential: Credential
    provider_revocation: ProviderRevocation
    def __init__(self, credential: _Optional[_Union[Credential, _Mapping]] = ..., provider_revocation: _Optional[_Union[ProviderRevocation, _Mapping]] = ...) -> None: ...

class ProviderRevocation(_message.Message):
    __slots__ = ("outcome", "failure", "http_status")
    OUTCOME_FIELD_NUMBER: _ClassVar[int]
    FAILURE_FIELD_NUMBER: _ClassVar[int]
    HTTP_STATUS_FIELD_NUMBER: _ClassVar[int]
    outcome: ProviderRevocationOutcome
    failure: ProviderRevocationFailure
    http_status: int
    def __init__(self, outcome: _Optional[_Union[ProviderRevocationOutcome, str]] = ..., failure: _Optional[_Union[ProviderRevocationFailure, str]] = ..., http_status: _Optional[int] = ...) -> None: ...

class DeleteCredentialRequest(_message.Message):
    __slots__ = ("credential_id", "expected_revocation_generation", "revoke_first")
    CREDENTIAL_ID_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_REVOCATION_GENERATION_FIELD_NUMBER: _ClassVar[int]
    REVOKE_FIRST_FIELD_NUMBER: _ClassVar[int]
    credential_id: str
    expected_revocation_generation: int
    revoke_first: bool
    def __init__(self, credential_id: _Optional[str] = ..., expected_revocation_generation: _Optional[int] = ..., revoke_first: bool = ...) -> None: ...

class DeleteCredentialResponse(_message.Message):
    __slots__ = ("provider_revocation",)
    PROVIDER_REVOCATION_FIELD_NUMBER: _ClassVar[int]
    provider_revocation: ProviderRevocation
    def __init__(self, provider_revocation: _Optional[_Union[ProviderRevocation, _Mapping]] = ...) -> None: ...

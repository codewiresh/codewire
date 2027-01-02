import { Environments } from "./environments.js";
import { Sandboxes } from "./sandbox.js";
import { BrowserSessions } from "./browser.js";
import { Presets } from "./presets.js";
import { APIKeys } from "./api-keys.js";
import { Artifacts } from "./artifacts.js";
import { Secrets } from "./secrets.js";
import { SecretProjects } from "./secret-projects.js";
import { AccessProfiles } from "./access-profiles.js";
import { NetworkPolicies } from "./network-policies.js";
import { SandboxIdentity } from "./sandbox-identity.js";
import { Audit } from "./audit.js";
import { Credentials } from "./credentials.js";
import { Organizations } from "./organizations.js";
import { Snapshots } from "./snapshots.js";
import { Volumes } from "./volumes.js";
import { createCodewireClients } from "./transport.js";
import { reportOnce, resolveSettings } from "./settings.js";
import type { ClientOptions } from "./types.js";

export class Codewire {
  /** Primary ergonomic camelCase Sandbox API (`create`, `get`, `list`, streaming commands, files, ports, terminal, snapshots). */
  readonly sandboxes: Sandboxes;
  /** Single-call ephemeral browser sessions (`create`, `get`, `list`, `destroy`, `getConnectUrl`). */
  readonly browsers: BrowserSessions;
  /** Low-level / legacy snake_case environment API kept for backwards compatibility and advanced environment controls. */
  readonly environments: Environments;
  readonly presets: Presets;
  readonly apiKeys: APIKeys;
  /** Native Artifacts API (`list`, `get`, `upload`, `download`, `downloadStream`, `updateVisibility`, `sendToSandbox`, `delete`). */
  readonly artifacts: Artifacts;
  readonly secrets: Secrets;
  readonly secretProjects: SecretProjects;
  readonly accessProfiles: AccessProfiles;
  readonly networkPolicies: NetworkPolicies;
  readonly sandboxIdentity: SandboxIdentity;
  readonly audit: Audit;
  readonly credentials: Credentials;
  readonly organizations: Organizations;
  readonly snapshots: Snapshots;
  readonly volumes: Volumes;
  private readonly closeClients: () => void;

  /**
   * Each setting comes from `opts`, then the process environment, then
   * `.env.local` and `.env` in the working directory, then its default; the
   * server is never read from a `.env` file. Throws before any request when
   * there is neither `CODEWIRE_API_KEY` nor `CODEWIRE_JWT_TOKEN`, or a user
   * token has no organization.
   */
  constructor(opts: ClientOptions = {}) {
    const settings = resolveSettings(opts, { env: process.env, cwd: process.cwd() });
    reportOnce(settings.warnings);
    const orgId = settings.organizationId;
    const clients = createCodewireClients({
      bearer: settings.bearer,
      baseUrl: settings.apiUrl,
      fetch: opts.fetch,
      timeout: opts.timeout,
    });
    this.environments = new Environments(clients, orgId, settings.credential);
    this.sandboxes = new Sandboxes(clients, orgId, this.environments);
    this.browsers = new BrowserSessions(clients.browserSessions, orgId);
    this.presets = new Presets(clients.presets, orgId);
    this.apiKeys = new APIKeys(clients.apiKeys, orgId);
    this.artifacts = new Artifacts(clients.artifacts, orgId);
    this.secrets = new Secrets(clients.secrets, orgId);
    this.secretProjects = new SecretProjects(clients.secrets, orgId);
    this.accessProfiles = new AccessProfiles(clients.accessProfiles);
    this.networkPolicies = new NetworkPolicies(clients.networkPolicies, orgId);
    this.sandboxIdentity = new SandboxIdentity(clients.sandboxIdentity, orgId);
    this.audit = new Audit(clients.audit, orgId);
    this.credentials = new Credentials(clients.credentials, clients.credentialMutations, clients.githubRepositories);
    this.organizations = new Organizations(clients.organizations);
    this.snapshots = new Snapshots(clients.snapshots, orgId);
    this.volumes = new Volumes(clients.volumes, orgId);
    this.closeClients = clients.close;
  }

  /** Close any pooled HTTP/2 sessions opened by this client. */
  close(): void {
    this.closeClients();
  }
}

export { Codewire as default };
export {
  CodewireError,
  NotFoundError,
  PermissionDeniedError,
  TimeoutError,
  CommandExitError,
} from "./types.js";
export {
  Sandbox,
  Sandboxes,
  SandboxCommands,
  CommandHandle,
  SandboxSessions,
  SessionHandle,
  ManagedSession,
  SessionAttachment,
  SandboxFiles,
  SandboxPorts,
  SandboxTerminal,
  TerminalSession,
} from "./sandbox.js";
export {
  CodeContext,
  normalizeCodeLanguage,
} from "./code-interpreter.js";
export type {
  CodeLanguage,
  NormalizedCodeLanguage,
  ExecutionResult,
  ExecutionError,
  ExecutionLogs,
  CodeExecution,
  CodeContextOptions,
  RunCodeOptions,
} from "./code-interpreter.js";
export type {
  SandboxClientLike,
  SandboxClientOptions,
  SandboxResources,
  SandboxCreateOptions,
  SandboxCreateAndExecOptions,
  SandboxCreateAndExecResult,
  SandboxListOptions,
  CommandResult,
  CommandRunOptions,
  CommandWaitOptions,
  SandboxSessionState,
  SandboxSession,
  SessionProgramStatusState,
  SessionProgramStatus,
  SessionOutputStreamName,
  SessionOutputChunk,
  SessionOutputPage,
  SessionOutputGap,
  SessionLaunchOptions,
  SessionRunOptions,
  SessionRestartOptions,
  SessionReadOutputOptions,
  SessionWaitOptions,
  SessionAttachEvent,
  SessionAttachOptions,
  SessionAttachInputOptions,
  SandboxSnapshotState,
  SandboxSnapshotLiveCheckpoint,
  SandboxSnapshot,
  PersistentVolumeState,
  PersistentVolume,
  CreateVolumeOptions,
  ListVolumesOptions,
  SandboxVolumeMount,
  TerminalOpenOptions,
  FileReadOptions,
  FileRemoveOptions,
  PortUrlOptions,
} from "./sandbox.js";
export { Environment } from "./environment.js";
export type { CreateAndExecResult } from "./environments.js";
export { Files } from "./files.js";
export { Organizations } from "./organizations.js";
export type { OrganizationSummary } from "./organizations.js";
export { Snapshots } from "./snapshots.js";
export { Volumes } from "./volumes.js";
export { Artifacts } from "./artifacts.js";
export type {
  ArtifactDownload,
  ArtifactDownloadOptions,
  ArtifactDownloadStream,
  ArtifactGetOptions,
  ArtifactListOptions,
  ArtifactRenderKind,
  ArtifactSummary,
  ArtifactUploadOptions,
  ArtifactUploadResult,
  ArtifactVersion,
  ArtifactVersionDetail,
  ArtifactVisibility,
  ArtifactWritableVisibility,
  SendArtifactToSandboxOptions,
  SendArtifactToSandboxResult,
} from "./artifacts.js";
export { CwRuntime, CwRuntimeOutcomeUnknownError } from "./cw-runtime.js";
export { Desktop } from "./desktop.js";
export type {
  EnvironmentDesktop, EnvironmentDesktopRunning, EnvironmentDesktopState,
} from "./desktop.js";
export {
  Browser,
  BrowserSessions,
} from "./browser.js";
export type {
  BrowserConnectUrl,
  BrowserSession,
  BrowserSessionStatus,
  BrowserSessionWithConnectUrl,
  BrowserStartOptions,
  CreateBrowserSessionOptions,
  EnvironmentBrowser,
  EnvironmentBrowserRunning,
  EnvironmentBrowserState,
  GetBrowserSessionOptions,
  GetBrowserSessionResult,
  ListBrowserSessionsOptions,
  StartBrowserResult,
} from "./browser.js";
export { PlatformAgents, PlatformAgentOutcomeUnknownError } from "./platform-agents.js";
export type {
  EnvironmentAgentScope, EnvironmentAgentSupport, EnvironmentAgentOperation,
  EnvironmentAgentLaunch, EnvironmentAgentControl, MutateEnvironmentAgentRequest,
  ListEnvironmentAgentsRequest, ReadEnvironmentAgentRequest,
} from "./platform-agents.js";
export type {
  EnvironmentCwRuntimeIdentity, EnvironmentCwRuntimeIncarnation, EnvironmentCwRuntimeExpectation,
  EnvironmentCwRuntimeOperation, EnvironmentCwRuntimeSelection,
  UpdateEnvironmentCwRuntimeHeader, RollbackEnvironmentCwRuntimeRequest,
} from "./cw-runtime.js";
export { AccessProfiles } from "./access-profiles.js";
export { NetworkPolicies } from "./network-policies.js";
export type {
  EnvironmentNetworkPolicy,
  NetworkPolicy,
  NetworkPolicyEnforcementState,
  NetworkPolicyProtocol,
  NetworkPolicyRule,
  NetworkPolicySelector,
} from "./network-policies.js";
export { SandboxIdentity } from "./sandbox-identity.js";
export type {
  EnvironmentIdentityGroupGrant,
  EnvironmentIdentityGroups,
  GrantEnvironmentIdentityGroupResult,
  IdentityAudience,
  IdentityAuditLogEntry,
  IdentityGroupUser,
  IdentityGroupUserReasonName,
  ListIdentityAuditLogsOptions,
  RegisterIdentityAudienceOptions,
  RevokeEnvironmentIdentityGroupResult,
  SetEnvironmentIdentityGroupsResult,
} from "./sandbox-identity.js";
export { Audit } from "./audit.js";
export type {
  AuditAccess,
  AuditActor,
  AuditApiKey,
  AuditCredentials,
  AuditEnvironment,
  AuditEvent,
  AuditEventKindName,
  AuditEventPage,
  AuditLifecycle,
  AuditPolicyChange,
  AuditPolicyRevision,
  AuditRefusal,
  AuditRefusalOverflow,
  AuditSize,
  AuditUser,
  ListAuditEventsOptions,
} from "./audit.js";
export { Credentials, EnrollmentOutcomeUnknownError } from "./credentials.js";
export type {
  BoundCredentialBinding,
  Credential,
  CredentialProvider,
  RegistryBinding,
  SshPublicKey,
  GithubRepository,
  GithubRepositoryPage,
  CodexDeviceChallenge,
  CodexEnrollmentEvent,
  CodexEnrollmentOptions,
} from "./credentials.js";
export type {
  AccessProfile,
  AccessProfileEntry,
  EnvironmentAccessProfile,
  EnvironmentAccessProfileBinding,
} from "./access-profiles.js";
export {
  MeshClient,
  MeshGroupsService,
  MeshKVService,
  MeshNetworksService,
  MeshNodesService,
} from "./mesh.js";
export type {
  MeshClientOptions,
  MeshEnrollment,
  MeshGroup,
  MeshGroupMember,
  MeshGroupDebugPolicy,
  MeshGroupMessagesPolicy,
  MeshGroupPolicy,
  MeshKVEntry,
  MeshNetwork,
  MeshNode,
  MeshNodeRegistration,
  MeshTTL,
} from "./mesh.js";
export type {
  ClientOptions,
  FieldViolation,
  CreateEnvironmentRequest,
  ApplicationPort,
  RepositorySpec,
  ProjectAgents,
  ProjectSkillSelection,
  ProjectResources,
  ProjectStoragePlacement,
  ProjectSecretBindings,
  ProjectCredentialBinding,
  ProjectNetworkBinding,
  ProjectSpec,
  EnvironmentData,
  EnvironmentSourceSelection,
  EnvironmentSourcesUpdate,
  EnvironmentSourcesUpdateOutcome,
  StartupScriptUpdate,
  UpdateEnvironmentLabelsRequest,
  UpdateEnvironmentSourcesRequest,
  IsolationTier,
  EnvironmentVisibility,
  EnvironmentResources,
  EnvironmentResizeFailure,
  EnvironmentResizeOperation,
  EnvironmentResizePlan,
  ResizeEnvironmentRequest,
  PresetData,
  CreatePresetRequest,
  UpdatePresetRequest,
  APIKeyData,
  CreateAPIKeyRequest,
  CreateAPIKeyResponse,
  CreateAndExecCommand,
  ExecRequest,
  ExecResult,
  FileEntry,
  WrittenFile,
  MkdirOptions,
  RemoveOptions,
  EnvironmentPort,
  CreatePortRequest,
  SecretMetadata,
  SecretBinding,
  SecretBindingChange,
  SecretPresentation,
  WorkloadSecretSource,
  WorkloadSecretPreviewInput,
  ResolvedWorkloadSecretMetadata,
  SecretProject,
  SecretProjectEnvironment,
  SelectedByEnvironment,
  CreateSecretProjectRequest,
  SetSecretRequest,
  SetUserSecretRequest,
  SetProjectSecretRequest,
  ListEnvironmentsParams,
  StatusResponse,
} from "./types.js";

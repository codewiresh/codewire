import { Code, ConnectError } from "@connectrpc/connect";
import { BadRequestSchema, ErrorInfoSchema } from "@codewire/proto-ts";
import type { EnvironmentNetworkPolicy } from "./network-policies.js";

/** SDK-owned public value types for the canonical Connect API. */

export interface ApplicationPort {
  access?: string;
  label: string;
  port: number;
}

export interface RepositorySpec {
  branch?: string;
  destination?: string;
  known_hosts?: string[];
  revision?: string;
  source: string;
}

export interface ProjectAgents {
  install?: boolean;
  tools?: string[];
}

export interface ProjectSkillSelection {
  source: "repository" | "user";
  reference: string;
  agents?: string[];
}

export interface ProjectResources {
  cpu_millicores?: number;
  memory_mib?: bigint;
  disk_gib?: bigint;
}

export type ProjectStoragePlacement = "local" | "platform";

export interface ProjectSecretBindings {
  project?: string;
  environment?: string;
  organization?: boolean;
  /** Presence selects personal values from one explicit storage origin. */
  user?: ProjectStoragePlacement;
}

export interface ProjectCredentialBinding {
  profile: string;
}

/** Selects one named network policy by reference. It names a policy and never
 * defines rules. */
export interface ProjectNetworkBinding {
  policy: string;
}

export interface ProjectSpec {
  schema_version: number;
  preset?: string;
  image?: string;
  repositories?: RepositorySpec[];
  working_directory: string;
  install_command?: string;
  startup_script?: string;
  environment?: { [key: string]: string };
  agents?: ProjectAgents;
  skills?: ProjectSkillSelection[];
  application_ports?: ApplicationPort[];
  resources?: ProjectResources;
  secrets?: ProjectSecretBindings;
  credentials?: ProjectCredentialBinding;
  network?: ProjectNetworkBinding;
  cache_scope?: string;
  vmm?: string;
}

/** Exact source selection. An empty object means no application-secret source
 * and no provider-credential profile. */
export interface EnvironmentSourceSelection {
  secrets?: ProjectSecretBindings;
  credentials?: ProjectCredentialBinding;
  /** Required exactly when credentials is present. */
  profile_revision?: bigint;
}

export interface EnvironmentPort {
  access: string;
  created_at: string;
  environment_id: string;
  id: string;
  label: string;
  port: number;
  preview_url?: string;
}

export type IsolationTier = "standard" | "gvisor" | "confidential";

export type EnvironmentVisibility = "private" | "organization";

export interface EnvironmentVolumeMount {
  volume_id: string;
  mount_path: string;
  read_only?: boolean;
}

export interface EnvironmentData {
  cpu_millicores: number;
  created_at: string;
  created_by: string;
  volumes?: EnvironmentVolumeMount[];
  deletion_grace_until?: string | null;
  deletion_requested_at?: string | null;
  desired_state: string;
  destroyed_at?: string | null;
  disk_gb: number;
  /** A failure a program can act on: `no_capacity` when no node had room. */
  error_code?: string | null;
  /** Live provisioning stage while `pending`, `creating`, or `starting`. */
  wait_stage?: string | null;
  /** Short user-facing explanation paired with `wait_stage`. */
  wait_reason?: string | null;
  /** Why a stopped environment stopped: `user`, `credit` or `idle` (#3384). */
  stop_reason?: string | null;
  error_reason?: string | null;
  id: string;
  /** Seconds with no activity after which it stops itself; 0 is off (#3384). */
  idle_stop_seconds?: number | null;
  /** Whether the server stops idle environments; when false the timeout is kept, not enforced. */
  idle_stop_enforced?: boolean;
  /** When an idle running environment is due to stop if no activity arrives, set once it enters its pre-stop warning window. */
  idle_stop_at?: string | null;
  /** Seconds with no activity after which a `standard` environment's VM pauses inside its Pod; 0 is off. */
  idle_suspend_seconds?: number | null;
  /** When its daemon acknowledged a suspend; absent while not suspended. Its state stays `running`. */
  suspended_at?: string | null;
  /** Seconds with no activity after which a `standard` environment hibernates to its encrypted volume; 0 is off. */
  idle_hibernate_seconds?: number | null;
  /** When a `standard` environment finished hibernating; absent while not hibernated. Its stored state is `stopped`. */
  hibernated_at?: string | null;
  /** Why it hibernated: `idle` or `user`. */
  hibernate_reason?: string | null;
  /** Set when a start of a hibernated environment had to fall back to a cold disk boot. */
  hibernate_fallback_reason?: string | null;
  isolation_tier: IsolationTier;
  /** Who in the organization can use this Sandbox: `private` or `organization`. */
  visibility: EnvironmentVisibility;
  memory_mb: number;
  name?: string | null;
  network?: string | null;
  /** Present when `network` is set: how far joining it has come. */
  network_state?: NetworkAttachmentState;
  /** Why joining `network` failed, with `network_state` "failed". */
  network_failure?: NetworkAttachmentFailure;
  org_id: string;
  ports?: EnvironmentPort[];
  preset_id?: string;
  preset_name?: string | null;
  protected: boolean;
  recoverable: boolean;
  /** When a running Sandbox was running again after a restart nobody asked for (#5997); cleared by the next start or stop. */
  restarted_at?: string | null;
  /** Why, with `restarted_at`: `pod_failed`, `runtime_replaced`, `node_lost` or `configuration_changed`. */
  restart_cause?: string | null;
  /** The enrolled host it runs on; absent when the platform runs it. Hosts are a preview. */
  host?: EnvironmentHost | null;
  /** Immutable cloud execution region (for example `eu` or `us`). */
  region?: string | null;
  retry_count: number;
  setup_complete: boolean;
  setup_error?: string | null;
  setup_phase: number;
  shutdown_at?: string | null;
  started_at?: string | null;
  state: string;
  state_changed_at: string;
  stopped_at?: string | null;
  total_running_seconds: number;
  ttl_seconds?: number | null;
  type: string;
  /** Lossless concurrency coordinate for environment mutations. */
  operation_generation: bigint;
  source_selection?: EnvironmentSourceSelection;
  /** The network policy it selects, and what enforces it; absent while the
   * deployment's platform network policies are off. */
  network_policy?: EnvironmentNetworkPolicy;
  /** Keys and values its users set to find and group it; empty when none. */
  labels?: Record<string, string>;
}

export interface EnvironmentResources {
  cpu_millicores: number;
  memory_mb: number;
  disk_gb: number;
}

export interface ResizeEnvironmentRequest extends EnvironmentResources {
  request_id: string;
  force?: boolean;
  allow_restart?: boolean;
}

export interface EnvironmentResizePlan {
  previous_resources?: EnvironmentResources;
  desired_resources?: EnvironmentResources;
  execution_mode: string;
  active_session_count: number;
  active_sessions_will_be_terminated: boolean;
  reason: string;
  warnings: string[];
}

export interface EnvironmentResizeFailure {
  code: string;
  message: string;
}

export interface EnvironmentResizeOperation {
  id: string;
  environment_id: string;
  request_id: string;
  previous_resources?: EnvironmentResources;
  desired_resources?: EnvironmentResources;
  last_applied_resources?: EnvironmentResources;
  state: string;
  disruption_policy: string;
  planned_mode: string;
  applied_mode: string;
  pod_replaced: boolean;
  failure?: EnvironmentResizeFailure;
  created_at?: string;
  updated_at?: string;
  completed_at?: string;
}

export interface PresetData {
  build_error?: string | null;
  build_status: string;
  created_at: string;
  default_ttl_seconds?: number | null;
  description?: string | null;
  id: string;
  language?: string | null;
  name: string;
  official: boolean;
  org_id?: string | null;
  slug?: string | null;
  project_spec: ProjectSpec;
}

export interface APIKeyData {
  created_at: string;
  created_by_email?: string;
  created_by_name?: string;
  disabled_at?: string | null;
  expires_at?: string | null;
  id: string;
  key_prefix: string;
  last_used_at?: string | null;
  name: string;
  org_id: string;
  /** What the key may change, such as `write:environments`. A key made
   * before permissions existed lists every one. */
  permissions: string[];
  scopes: string[];
  user_id: string;
}

export interface CreateEnvironmentRequest {
  name?: string | null;
  preset_id?: string | null;
  ttl_seconds?: number | null;
  isolation_tier?: IsolationTier;
  visibility?: EnvironmentVisibility;
  project_spec: ProjectSpec;
  /** Personal credential profile name or `id:<uuid>` to bind in one call.
   * Requires a user token (`CODEWIRE_JWT_TOKEN`) and `confirm_personal_credentials: true`. */
  profile?: string | null;
  expected_profile_revision?: bigint;
  confirm_personal_credentials?: boolean;
  confirm_personal_secrets?: boolean;
  /** Suppress inherited preview defaults during creation, not network access. */
  omit_application_previews?: boolean;
  /** Join this hosted Codewire Mesh network, by name, in the organization. */
  network?: string | null;
  /** Start from this hosted disk snapshot, which the caller created in the organization. */
  source_snapshot_id?: string | null;
  /** The organization network policy to select; none is `open`, the default. */
  network_policy?: string | null;
  /** Its labels: up to 64; a key is 1 to 63 letters, digits, `-`, `_`, `.`
   * or `/`, starting with a letter or digit; a value is up to 256 characters
   * with no control characters. */
  labels?: Record<string, string>;
  /** Optional persistent volumes to attach as extra virtio-blk mounts. */
  volumes?: EnvironmentVolumeMount[];
}

/** A change to an environment's labels, applied in one transaction: `set`
 * adds or changes keys and `remove` removes them, and a key in both is
 * refused. With `replace`, `set` becomes the whole set and `remove` must be
 * empty. */
export interface UpdateEnvironmentLabelsRequest {
  set?: Record<string, string>;
  remove?: string[];
  replace?: boolean;
}

export type NetworkAttachmentState = "pending" | "attached" | "failed" | "revoked" | "unknown";

export type NetworkAttachmentFailure =
  | "mesh_unreachable"
  | "network_not_found"
  | "not_a_member"
  | "node_name_taken"
  | "refused"
  | "unknown";

export interface UpdateEnvironmentSourcesRequest {
  expected_operation_generation: bigint;
  expected: EnvironmentSourceSelection;
  replacement: EnvironmentSourceSelection;
  allow_restart?: boolean;
  confirm_personal_credentials?: boolean;
  confirm_personal_secrets?: boolean;
}

export type EnvironmentSourcesUpdateOutcome =
  | "unchanged"
  | "stored"
  | "restart_required";

export interface EnvironmentSourcesUpdate {
  environment_id: string;
  operation_generation: bigint;
  selection: EnvironmentSourceSelection;
  outcome: EnvironmentSourcesUpdateOutcome;
}

/** The result of saving an environment's startup script. */
export interface StartupScriptUpdate {
  /** False when the saved script was already this one. */
  changed: boolean;
  /** The state it was saved in. A running environment runs the new script
   * at its next start. */
  state: "running" | "stopped";
}

export interface CreatePresetRequest {
  name: string;
  slug?: string;
  description?: string | null;
  default_ttl_seconds?: number | null;
  project_spec: ProjectSpec;
}

export interface UpdatePresetRequest {
  name?: string | null;
  description?: string | null;
  slug?: string | null;
  default_ttl_seconds?: number | null;
  project_spec?: ProjectSpec;
}

export interface CreateAPIKeyRequest {
  expires_in_days?: number | null;
  name?: string;
  /** The permissions the key is made with. Unset means every permission
   * your role allows, and `[]` means none. Every key can run commands, use
   * files and run agents in the environments you can reach. */
  permissions?: string[] | null;
  scopes?: string[] | null;
}

export interface CreateAPIKeyResponse {
  created_at: string;
  created_by_email?: string;
  created_by_name?: string;
  disabled_at?: string | null;
  expires_at?: string | null;
  id: string;
  key: string;
  key_prefix: string;
  last_used_at?: string | null;
  name: string;
  org_id: string;
  permissions: string[];
  scopes: string[];
  user_id: string;
}

export interface ExecRequest {
  command?: string[];
  env?: { [key: string]: string };
  timeout?: number;
  user?: string;
  working_dir?: string;
}

/** Non-interactive command executed immediately after CreateAndExec provisions a standard Sandbox. */
export interface CreateAndExecCommand {
  command: string[];
  working_dir?: string;
  env?: { [key: string]: string };
  /** Command timeout in seconds (must be positive and at most 3600). */
  timeout?: number;
  /** Optional OS user to run the command as (e.g. `"root"`). Empty defaults to workspace user. */
  user?: string;
}

export interface ExecResult {
  exit_code: number;
  stderr: string;
  stdout: string;
}

export interface FileEntry {
  is_dir: boolean;
  is_symlink: boolean;
  mod_time: string;
  mode: string;
  name: string;
  size: number;
}

/** A file `files.writeMany` put in place. */
export interface WrittenFile {
  path: string;
  size: number;
}

/** Options for `files.mkdir`. */
export interface MkdirOptions {
  /** Create missing parent directories and succeed if path already exists as a directory. Defaults to `true`. */
  parents?: boolean;
  /** POSIX permission bits (e.g. `0o755`). Defaults to `0o755` when omitted or 0. */
  mode?: number;
}

/** Options for `files.remove`. */
export interface RemoveOptions {
  /** Remove directories and their contents recursively without following symlinks. */
  recursive?: boolean;
  /** Succeed when path does not exist instead of throwing 404. */
  force?: boolean;
}

export interface CreatePortRequest {
  access?: string;
  label: string;
  port: number;
}

/**
 * How a bound secret is presented on its hosts. `header` sends
 * `<scheme> <value>` (`Authorization` and `Bearer` when omitted; scheme
 * `none` sends the value alone), `basic` sends HTTP Basic with the value as
 * the password (`x-access-token` as the user when omitted), and `basic_user`
 * sends it as the user name with an empty password.
 */
export type SecretPresentation =
  | { kind: "header"; headers?: string[]; scheme?: string }
  | { kind: "basic"; username?: string }
  | { kind: "basic_user" };

/**
 * The hosts a secret is sent to and how it is presented there. The
 * environment holds a placeholder, and Codewire sends the value only on a
 * request to one of these hosts.
 */
export interface SecretBinding {
  /** 1 to 16 exact public DNS names, port 443 only. */
  hosts: string[];
  /** `header` when omitted. */
  presentation?: SecretPresentation;
  /** Put before the placeholder, for a client that checks a key's shape. */
  prefix?: string;
  /** The preset that filled the binding, for display. */
  preset?: string;
  /** Read only: moves with every change but to the hosts or the value. */
  binding_generation?: number;
}

/**
 * What a set does to a secret's binding. `binding` binds or rebinds it and
 * `plain` removes every host; neither keeps the binding it has. A set may
 * leave the value empty only to remove some hosts or change the prefix of a
 * bound secret; every other change needs the value again.
 */
export interface SecretBindingChange {
  binding?: SecretBinding;
  plain?: boolean;
}

export interface SecretMetadata {
  /** Absent for a plain secret. */
  binding?: SecretBinding;
  created_at?: string;
  key: string;
  updated_at?: string;
}

export type WorkloadSecretSource =
  | "organization"
  | "project"
  | "project_environment"
  | "user"
  | "explicit_environment";

export interface WorkloadSecretPreviewInput {
  organization?: boolean;
  secret_project_id?: string;
  secret_project_environment_id?: string;
  user?: boolean;
  explicit_environment_keys?: string[];
}

export interface ResolvedWorkloadSecretMetadata {
  key: string;
  source: WorkloadSecretSource;
  overridden_sources: WorkloadSecretSource[];
}

export interface SecretProject {
  created_at: string;
  id: string;
  name: string;
  org_id: string;
  secret_count?: number;
  environment_count?: number;
}

export interface SelectedByEnvironment {
  id: string;
  name: string;
}

export interface SecretProjectEnvironment {
  id: string;
  secret_project_id: string;
  org_id: string;
  name: string;
  secret_count: number;
  selected_by: SelectedByEnvironment[];
  created_at: string;
  updated_at: string;
}

export interface CreateSecretProjectRequest {
  name: string;
}

export interface SetSecretRequest extends SecretBindingChange {
  key: string;
  org_id: string;
  value: string;
}

export interface SetUserSecretRequest extends SecretBindingChange {
  key: string;
  value: string;
}

export interface SetProjectSecretRequest extends SecretBindingChange {
  key: string;
  value: string;
}

export interface StatusResponse {
  status: string;
}

export interface ClientOptions {
  /** An API key; otherwise `CODEWIRE_API_KEY`. A key or token here replaces any elsewhere. */
  apiKey?: string;
  /** A user token; otherwise `CODEWIRE_JWT_TOKEN`. Needs an organization. */
  jwtToken?: string;
  /** Otherwise `CODEWIRE_ORGANIZATION_ID`, or `CODEWIRE_ORG_ID`. */
  organizationId?: string;
  /** Otherwise `CODEWIRE_API_URL`, or `CODEWIRE_SERVER_URL`; default `https://codewire.sh`. */
  apiUrl?: string;
  /** @deprecated Use `organizationId`. */
  orgId?: string;
  /** @deprecated Use `apiUrl`. */
  baseUrl?: string;
  timeout?: number;
  /** Override the fetch implementation. Defaults to the global `fetch`.
   * Mirrors Go's `WithHTTPClient`; useful for custom proxies, tracing, or
   * test doubles. */
  fetch?: typeof fetch;
}

export interface ListEnvironmentsParams {
  type?: string;
  state?: string;
  /** List only environments that have every one of these labels. */
  labels?: Record<string, string>;
}

export interface FieldViolation {
  field: string;
  description: string;
}

export class CodewireError extends Error {
  constructor(
    public status: number,
    public detail: string,
    public requestId?: string,
    public violations?: FieldViolation[],
    /** The google.rpc.ErrorInfo reason the server named, such as FILE_NOT_FOUND; empty when it named none. */
    public reason = "",
  ) {
    let msg = `Codewire API error ${status}: ${detail}`;
    if (requestId) msg += ` (request_id: ${requestId})`;
    super(msg);
    this.name = "CodewireError";
  }
}

/** Raised when a requested resource (such as a sandbox, file, or session) does not exist. */
export class NotFoundError extends CodewireError {
  constructor(
    detail: string,
    requestId?: string,
    violations?: FieldViolation[],
    reason = "",
  ) {
    super(404, detail, requestId, violations, reason);
    this.name = "NotFoundError";
  }
}

/** Raised when the caller lacks permission for an operation. */
export class PermissionDeniedError extends CodewireError {
  constructor(
    detail: string,
    requestId?: string,
    violations?: FieldViolation[],
    reason = "",
  ) {
    super(403, detail, requestId, violations, reason);
    this.name = "PermissionDeniedError";
  }
}

/** Raised when a request, readiness wait, or command times out. */
export class TimeoutError extends CodewireError {
  constructor(
    detail: string,
    requestId?: string,
    violations?: FieldViolation[],
    reason = "",
  ) {
    super(504, detail, requestId, violations, reason);
    this.name = "TimeoutError";
  }
}

/** Raised when a command exits with a non-zero exit code and non-zero checking is enabled. */
export class CommandExitError extends CodewireError {
  constructor(
    public readonly exitCode: number,
    public readonly stdout: string,
    public readonly stderr: string,
    public readonly command: string | readonly string[],
  ) {
    const summary = stderr.trim() || stdout.trim();
    const detail = summary
      ? `command exited with status ${exitCode}: ${summary}`
      : `command exited with status ${exitCode}`;
    super(0, detail, undefined, undefined, "COMMAND_EXIT_NON_ZERO");
    this.name = "CommandExitError";
  }
}

function connectStatus(code: Code): number {
  switch (code) {
    case Code.Canceled:
      return 499;
    case Code.InvalidArgument:
    case Code.FailedPrecondition:
    case Code.OutOfRange:
      return 400;
    case Code.DeadlineExceeded:
      return 504;
    case Code.NotFound:
      return 404;
    case Code.AlreadyExists:
    case Code.Aborted:
      return 409;
    case Code.PermissionDenied:
      return 403;
    case Code.ResourceExhausted:
      return 429;
    case Code.Unimplemented:
      return 501;
    case Code.Unavailable:
      return 503;
    case Code.Unauthenticated:
      return 401;
    case Code.Unknown:
    case Code.Internal:
    case Code.DataLoss:
      return 500;
  }
}

export function mapConnectError(error: unknown): unknown {
  if (!(error instanceof ConnectError)) return error;

  const violations = error.findDetails(BadRequestSchema).flatMap((detail) =>
    detail.fieldViolations.map(({ field, description }) => ({
      field,
      description,
    })),
  );
  const errorInfo = error.findDetails(ErrorInfoSchema)[0];
  const requestId =
    errorInfo?.metadata.request_id ??
    error.metadata.get("x-request-id") ??
    undefined;
  const fieldViolations = violations.length === 0 ? undefined : violations;
  const reason = errorInfo?.reason ?? "";

  if (error.code === Code.NotFound) {
    return new NotFoundError(error.rawMessage, requestId, fieldViolations, reason);
  }
  if (error.code === Code.PermissionDenied) {
    return new PermissionDeniedError(error.rawMessage, requestId, fieldViolations, reason);
  }
  if (error.code === Code.DeadlineExceeded) {
    return new TimeoutError(error.rawMessage, requestId, fieldViolations, reason);
  }

  return new CodewireError(
    connectStatus(error.code),
    error.rawMessage,
    requestId,
    fieldViolations,
    reason,
  );
}

/** The host an environment runs on. */
export interface EnvironmentHost {
  id: string;
  name: string;
}

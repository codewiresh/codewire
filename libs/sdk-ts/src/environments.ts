import { Code, ConnectError } from "@connectrpc/connect";
import { Environment } from "./environment.js";
import { execEnvironment, SERVER_TIMEOUT_BUFFER_MS } from "./exec.js";
import { Files } from "./files.js";
import { EnvironmentResizeDisruptionPolicy } from "@codewire/proto-ts/gen/codewire/v1/environment_pb";
import {
  createEnvironmentSourceSelection,
  environmentSourceSelectionAcknowledges,
  fromProtoEnvironment,
  fromProtoEnvironmentSourcesUpdate,
  fromProtoExecResult,
  fromProtoStartupScriptUpdate,
  fromProtoEnvironmentResizeOperation,
  fromProtoEnvironmentResizePlan,
  fromProtoEnvironmentPort,
  pollIntervalMs,
  toProtoCreateAndExecRequest,
  toProtoCreateEnvironmentRequest,
  toProtoCreatePortRequest,
  toProtoListEnvironmentsRequest,
  toProtoUpdateEnvironmentSourcesRequest,
} from "./convert.js";
import type { CodewireClients } from "./transport.js";
import { mapConnectError } from "./types.js";
import type {
  CreateAndExecCommand,
  CreateEnvironmentRequest,
  CreatePortRequest,
  EnvironmentPort,
  EnvironmentResizeOperation,
  EnvironmentResizePlan,
  EnvironmentResources,
  EnvironmentSourcesUpdate,
  ExecRequest,
  ExecResult,
  FileEntry,
  ListEnvironmentsParams,
  ResizeEnvironmentRequest,
  StartupScriptUpdate,
  UpdateEnvironmentLabelsRequest,
  UpdateEnvironmentSourcesRequest,
} from "./types.js";

function resolveOrgId(orgId: string): string {
  if (!orgId) {
    throw new Error(
      "organizationId is required — pass organizationId in ClientOptions or set CODEWIRE_ORGANIZATION_ID",
    );
  }
  return orgId;
}

type ProfileSelector =
  | { case: "accessProfileId"; value: string }
  | { case: "name"; value: string };

function parseProfileSelector(raw: string): ProfileSelector {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("codewire: profile must be a nonempty string");
  }
  if (trimmed.startsWith("local:")) {
    throw new Error("codewire: cloud environments cannot use local credential profiles");
  }
  const selector = trimmed.startsWith("platform:") ? trimmed.slice("platform:".length) : trimmed;
  if (selector.startsWith("id:")) {
    const id = selector.slice("id:".length);
    if (!id || id.includes("/") || /\s/.test(id)) {
      throw new Error("codewire: invalid credential profile ID selector");
    }
    return { case: "accessProfileId", value: id };
  }
  const name = selector.startsWith("user/") ? selector.slice("user/".length) : selector;
  if (!name) {
    throw new Error("codewire: credential profile name must not be empty");
  }
  if (name.includes("/")) {
    throw new Error("codewire: organization credential profile resolution is not supported yet");
  }
  return { case: "name", value: name };
}

const DEFAULT_WAIT_TIMEOUT_MS = 300_000;
const DEFAULT_EXEC_TIMEOUT_MS = 600_000;

export interface CreateAndExecResult {
  environment: Environment;
  exec: ExecResult;
}

export class Environments {
  constructor(
    private clients: CodewireClients,
    private orgId: string,
    private credential: "api key" | "user token" | "unknown" = "unknown",
  ) {}

  private async resolveProfileCreateBody(
    body: CreateEnvironmentRequest,
  ): Promise<CreateEnvironmentRequest> {
    if (body.profile === undefined || body.profile === null) {
      return body;
    }
    if (typeof body.profile !== "string" || body.profile.trim() === "") {
      throw new Error("codewire: profile must be a nonempty string");
    }
    if (body.project_spec?.credentials !== undefined || body.expected_profile_revision !== undefined) {
      throw new Error(
        "codewire: do not set project_spec.credentials or expected_profile_revision when passing profile",
      );
    }
    if (this.credential === "api key") {
      throw new Error(
        "codewire: an API key cannot bind a personal credential profile; " +
        "use a user token (CODEWIRE_JWT_TOKEN from `cw auth token`)",
      );
    }
    if (body.confirm_personal_credentials !== true) {
      throw new Error(
        "codewire: confirm_personal_credentials must be true to bind a personal credential profile",
      );
    }
    const selector = parseProfileSelector(body.profile);
    const response = await this.clients.accessProfiles.getAccessProfile({ selector });
    const resolved = response.accessProfile;
    if (!resolved || !resolved.id || resolved.revision <= 0n) {
      throw new Error("codewire: access profile response omitted id or revision");
    }
    const { profile: _omitted, ...rest } = body;
    return {
      ...rest,
      project_spec: {
        ...body.project_spec,
        credentials: { profile: `platform:id:${resolved.id}` },
      },
      expected_profile_revision: resolved.revision,
      confirm_personal_credentials: true,
    };
  }

  /** Create a new environment. */
  async create(
    body: CreateEnvironmentRequest,
    opts?: { wait?: boolean; waitTimeout?: number },
  ): Promise<Environment> {
    try {
      const orgId = resolveOrgId(this.orgId);
      const resolvedBody = await this.resolveProfileCreateBody(body);
      const response = await this.clients.environments.createEnvironment(
        toProtoCreateEnvironmentRequest(orgId, resolvedBody),
      );
      if (!response.environment) {
        throw new Error("environment response omitted environment");
      }
      const data = fromProtoEnvironment(response.environment);
      const expectedSources = createEnvironmentSourceSelection(resolvedBody);
      if (
        data.org_id !== orgId ||
        data.source_selection === undefined ||
        !environmentSourceSelectionAcknowledges(data.source_selection, expectedSources)
      ) {
        throw new Error(
          "environment creation returned a different organization or source selection",
        );
      }
      const environment = this.wrap(data);
      if (opts?.wait && environment.state !== "running") {
        await environment.waitReady({ timeout: opts.waitTimeout });
      }
      return environment;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Create a `standard` cloud environment and immediately run a non-interactive
   * initial command in one RPC round trip. Falls back to `create({ wait: true })`
   * followed by `exec()` only when targeting an older server that returns
   * `UNIMPLEMENTED`.
   */
  async createAndExec(
    body: CreateEnvironmentRequest,
    command: CreateAndExecCommand,
    opts?: { waitTimeout?: number },
  ): Promise<CreateAndExecResult> {
    if (
      opts?.waitTimeout !== undefined &&
      (!Number.isFinite(opts.waitTimeout) || opts.waitTimeout <= 0)
    ) {
      throw new Error("codewire: waitTimeout must be a positive number of milliseconds");
    }
    const orgId = resolveOrgId(this.orgId);
    const resolvedBody = await this.resolveProfileCreateBody(body);
    const request = toProtoCreateAndExecRequest(orgId, resolvedBody, command);
    const waitTimeoutMs = opts?.waitTimeout ?? DEFAULT_WAIT_TIMEOUT_MS;
    const commandTimeoutMs =
      command.timeout !== undefined
        ? Math.ceil(command.timeout * 1000)
        : DEFAULT_EXEC_TIMEOUT_MS;
    const callOptions = {
      timeoutMs: Math.ceil(waitTimeoutMs) + commandTimeoutMs + SERVER_TIMEOUT_BUFFER_MS,
    };
    try {
      const response = await this.clients.environments.createAndExec(
        request,
        callOptions,
      );
      const protoEnv = response.create?.environment;
      if (!protoEnv) {
        throw new Error("createAndExec response omitted environment");
      }
      if (!response.exec) {
        throw new Error("createAndExec response omitted exec result");
      }
      const data = fromProtoEnvironment(protoEnv);
      const expectedSources = createEnvironmentSourceSelection(resolvedBody);
      if (
        data.org_id !== orgId ||
        data.source_selection === undefined ||
        !environmentSourceSelectionAcknowledges(data.source_selection, expectedSources)
      ) {
        throw new Error(
          "environment creation returned a different organization or source selection",
        );
      }
      return {
        environment: this.wrap(data),
        exec: fromProtoExecResult(response.exec),
      };
    } catch (error) {
      if (error instanceof ConnectError && error.code === Code.Unimplemented) {
        const environment = await this.create(resolvedBody, {
          wait: true,
          waitTimeout: opts?.waitTimeout,
        });
        const exec = await this.exec(environment.id, {
          command: command.command,
          working_dir: command.working_dir,
          env: command.env,
          timeout: command.timeout,
          user: command.user,
        });
        return { environment, exec };
      }
      throw mapConnectError(error);
    }
  }

  /** List environments, optionally filtered by type, state or labels. */
  async list(params?: ListEnvironmentsParams): Promise<Environment[]> {
    try {
      const request = toProtoListEnvironmentsRequest(
        resolveOrgId(this.orgId),
        params,
      );
      const environments: Environment[] = [];
      let pageToken = "";
      do {
        const response = await this.clients.environments.listEnvironments({
          ...request,
          pageToken,
        });
        const pollInterval = pollIntervalMs(response.pollInterval);
        environments.push(
          ...response.environments.map((environment) =>
            this.wrap(fromProtoEnvironment(environment), pollInterval),
          ),
        );
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return environments;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Get an environment by ID. */
  async get(envId: string): Promise<Environment> {
    try {
      const response = await this.clients.environments.getEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
      if (!response.environment) {
        throw new Error("environment response omitted environment");
      }
      return this.wrap(
        fromProtoEnvironment(response.environment),
        pollIntervalMs(response.pollInterval),
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Start an idempotent platform resize. */
  async resize(
    envId: string,
    request: ResizeEnvironmentRequest,
  ): Promise<EnvironmentResizeOperation> {
    try {
      const response = await this.clients.environments.resizeEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
        cpuMillicores: request.cpu_millicores,
        memoryMb: request.memory_mb,
        diskGb: request.disk_gb,
        requestId: request.request_id,
        force: request.force ?? false,
        disruptionPolicy: request.allow_restart
          ? EnvironmentResizeDisruptionPolicy.ALLOW_RESTART
          : EnvironmentResizeDisruptionPolicy.LIVE_ONLY,
      });
      if (!response.operation) {
        throw new Error("resize response omitted operation");
      }
      return fromProtoEnvironmentResizeOperation(response.operation);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Ask the platform whether a resize is live, deferred, or disruptive. */
  async planResize(
    envId: string,
    desired: EnvironmentResources,
  ): Promise<EnvironmentResizePlan> {
    try {
      const response = await this.clients.environments.planEnvironmentResize({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
        cpuMillicores: desired.cpu_millicores,
        memoryMb: desired.memory_mb,
        diskGb: desired.disk_gb,
      });
      if (!response.plan) throw new Error("resize plan response omitted plan");
      return fromProtoEnvironmentResizePlan(response.plan);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Read a durable platform resize operation. */
  async getResizeOperation(
    envId: string,
    operationId: string,
  ): Promise<EnvironmentResizeOperation> {
    try {
      const response =
        await this.clients.environments.getEnvironmentResizeOperation({
          orgId: resolveOrgId(this.orgId),
          environmentId: envId,
          operationId,
        });
      if (!response.operation) {
        throw new Error("resize response omitted operation");
      }
      return fromProtoEnvironmentResizeOperation(response.operation);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete an environment. */
  async delete(envId: string): Promise<void> {
    try {
      await this.clients.environments.deleteEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Stop a running environment. */
  async stop(envId: string): Promise<void> {
    try {
      await this.clients.environments.stopEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Start a stopped environment. */
  async start(envId: string): Promise<void> {
    try {
      await this.clients.environments.startEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Pause a running standard environment's VM inside its Pod. */
  async suspend(envId: string): Promise<void> {
    try {
      await this.clients.environments.suspendEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Wake a suspended standard environment's VM. */
  async resume(envId: string): Promise<void> {
    try {
      await this.clients.environments.resumeEnvironment({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Set and remove an environment's labels in one change, or with `replace`
   * make `set` the whole set, and return the labels it leaves. A change over
   * a limit is refused whole. */
  async updateLabels(
    envId: string,
    request: UpdateEnvironmentLabelsRequest,
  ): Promise<Record<string, string>> {
    try {
      const response = await this.clients.environments.updateEnvironmentLabels({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
        set: { ...request.set },
        remove: [...(request.remove ?? [])],
        replace: request.replace ?? false,
      });
      return { ...response.labels };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Replace only application-secret sources and provider-profile selection.
   * The caller supplies the exact current selection and generation as the
   * concurrency fence; this method never fetches and retries on conflict. */
  async updateSources(
    envId: string,
    request: UpdateEnvironmentSourcesRequest,
  ): Promise<EnvironmentSourcesUpdate> {
    try {
      return fromProtoEnvironmentSourcesUpdate(
        await this.clients.environments.updateEnvironmentSources(
          toProtoUpdateEnvironmentSourcesRequest(
            resolveOrgId(this.orgId),
            envId,
            request,
          ),
        ),
        envId,
        request.expected_operation_generation,
        request.replacement,
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Save the script every start of the environment runs; an empty one
   * removes it. Only its creator may, while it is running or stopped; a
   * running environment runs the new script at its next start. */
  async setStartupScript(
    envId: string,
    startupScript: string,
  ): Promise<StartupScriptUpdate> {
    try {
      return fromProtoStartupScriptUpdate(
        await this.clients.environments.setEnvironmentStartupScript({
          orgId: resolveOrgId(this.orgId),
          environmentId: envId,
          startupScript,
        }),
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Execute a command in the environment. */
  async exec(envId: string, request: ExecRequest): Promise<ExecResult> {
    return execEnvironment(
      this.clients.exec,
      resolveOrgId(this.orgId),
      envId,
      request,
    );
  }

  /** List files in the environment at the given path. */
  listFiles(envId: string, path?: string): Promise<FileEntry[]> {
    return this.files(envId).list(path);
  }

  /** Upload a file to the environment. */
  uploadFile(
    envId: string,
    src: Uint8Array,
    remotePath: string,
  ): Promise<void> {
    return this.files(envId).upload(src, remotePath);
  }

  /** Download a file from the environment. */
  downloadFile(envId: string, remotePath: string): Promise<ArrayBuffer> {
    return this.files(envId).download(remotePath);
  }

  /** List exposed ports for the environment. */
  async listPorts(envId: string): Promise<EnvironmentPort[]> {
    try {
      const ports: EnvironmentPort[] = [];
      let pageToken = "";
      do {
        const response = await this.clients.ports.listPorts({
          orgId: resolveOrgId(this.orgId),
          environmentId: envId,
          pageToken,
        });
        ports.push(...response.ports.map(fromProtoEnvironmentPort));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return ports;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Expose a port on the environment. */
  async createPort(
    envId: string,
    request: CreatePortRequest,
  ): Promise<EnvironmentPort> {
    try {
      const response = await this.clients.ports.createPort(
        toProtoCreatePortRequest(resolveOrgId(this.orgId), envId, request),
      );
      if (!response.port) throw new Error("port response omitted port");
      return fromProtoEnvironmentPort(response.port);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Remove an exposed port from the environment. */
  async deletePort(envId: string, portId: string): Promise<void> {
    try {
      await this.clients.ports.deletePort({
        orgId: resolveOrgId(this.orgId),
        environmentId: envId,
        portId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private files(envId: string): Files {
    return new Files(
      this.clients.files,
      this.clients.fileUploads,
      resolveOrgId(this.orgId),
      envId,
    );
  }

  private wrap(data: import("./types.js").EnvironmentData, pollInterval = 2_000): Environment {
    return new Environment(
      data,
      this.clients,
      resolveOrgId(this.orgId),
      pollInterval,
    );
  }
}

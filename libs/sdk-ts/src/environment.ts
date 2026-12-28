import { Files } from "./files.js";
import { CwRuntime } from "./cw-runtime.js";
import { Desktop } from "./desktop.js";
import { Browser } from "./browser.js";
import { execEnvironment } from "./exec.js";
import { PlatformAgents } from "./platform-agents.js";
import { EnvironmentResizeDisruptionPolicy } from "@codewire/proto-ts/gen/codewire/v1/environment_pb";
import {
  fromProtoEnvironment,
  fromProtoEnvironmentSourcesUpdate,
  fromProtoStartupScriptUpdate,
  fromProtoEnvironmentResizeOperation,
  fromProtoEnvironmentResizePlan,
  fromProtoEnvironmentPort,
  pollIntervalMs,
  toProtoCreatePortRequest,
  toProtoUpdateEnvironmentSourcesRequest,
} from "./convert.js";
import type { CodewireClients } from "./transport.js";
import {
  CodewireError,
  TimeoutError,
  mapConnectError,
  type CreatePortRequest,
  type EnvironmentData,
  type EnvironmentHost,
  type EnvironmentPort,
  type EnvironmentResizeOperation,
  type EnvironmentResizePlan,
  type EnvironmentResources,
  type EnvironmentSourceSelection,
  type EnvironmentSourcesUpdate,
  type StartupScriptUpdate,
  type ExecRequest,
  type ExecResult,
  type EnvironmentVisibility,
  type IsolationTier,
  type ResizeEnvironmentRequest,
  type UpdateEnvironmentSourcesRequest,
} from "./types.js";

export class Environment implements EnvironmentData {
  readonly id: string;
  readonly org_id: string;
  readonly created_by: string;
  readonly preset_id: string | undefined;
  readonly type: string;
  readonly name: string | undefined;
  readonly network: string | undefined;
  readonly state: string;
  readonly desired_state: string;
  readonly error_code: string | undefined;
  readonly stop_reason: string | undefined;
  readonly restarted_at: string | undefined;
  readonly restart_cause: string | undefined;
  readonly host: EnvironmentHost | undefined;
  readonly idle_stop_seconds: number;
  readonly idle_suspend_seconds: number;
  readonly suspended_at: string | undefined;
  readonly idle_hibernate_seconds: number;
  readonly hibernated_at: string | undefined;
  readonly hibernate_reason: string | undefined;
  readonly hibernate_fallback_reason: string | undefined;
  readonly region: string | undefined;
  readonly error_reason: string | undefined;
  readonly isolation_tier: IsolationTier;
  readonly visibility: EnvironmentVisibility;
  readonly protected: boolean;
  readonly recoverable: boolean;
  readonly state_changed_at: string;
  readonly retry_count: number;
  readonly setup_complete: boolean;
  readonly setup_error: string | undefined;
  readonly setup_phase: number;
  readonly ttl_seconds: number | undefined;
  readonly deletion_grace_until: string | undefined;
  readonly deletion_requested_at: string | undefined;
  readonly shutdown_at: string | undefined;
  readonly cpu_millicores: number;
  readonly memory_mb: number;
  readonly disk_gb: number;
  readonly total_running_seconds: number;
  readonly created_at: string;
  readonly started_at: string | undefined;
  readonly stopped_at: string | undefined;
  readonly destroyed_at: string | undefined;
  readonly ports: EnvironmentPort[] | undefined;
  readonly preset_name: string | undefined;
  readonly operation_generation: bigint;
  readonly source_selection: EnvironmentSourceSelection | undefined;
  readonly labels: Record<string, string>;
  readonly files: Files;
  readonly runtime: CwRuntime;
  readonly desktop: Desktop;
  readonly browser: Browser;
  readonly agents: PlatformAgents;

  constructor(
    data: EnvironmentData,
    private clients: CodewireClients,
    private orgId: string,
    private pollInterval = 2_000,
  ) {
    Object.assign(this, data);
    this.id = data.id;
    this.org_id = data.org_id;
    this.created_by = data.created_by;
    this.preset_id = data.preset_id;
    this.type = data.type;
    this.name = data.name ?? undefined;
    this.network = data.network ?? undefined;
    this.state = data.state;
    this.desired_state = data.desired_state;
    this.error_code = data.error_code ?? undefined;
    this.stop_reason = data.stop_reason ?? undefined;
    this.restarted_at = data.restarted_at ?? undefined;
    this.restart_cause = data.restart_cause ?? undefined;
    this.host = data.host ?? undefined;
    this.region = data.region ?? undefined;
    this.idle_stop_seconds = data.idle_stop_seconds ?? 0;
    this.idle_suspend_seconds = data.idle_suspend_seconds ?? 0;
    this.suspended_at = data.suspended_at ?? undefined;
    this.idle_hibernate_seconds = data.idle_hibernate_seconds ?? 0;
    this.hibernated_at = data.hibernated_at ?? undefined;
    this.hibernate_reason = data.hibernate_reason ?? undefined;
    this.hibernate_fallback_reason = data.hibernate_fallback_reason ?? undefined;
    this.error_reason = data.error_reason ?? undefined;
    this.isolation_tier = data.isolation_tier;
    this.visibility = data.visibility;
    this.protected = data.protected;
    this.recoverable = data.recoverable;
    this.state_changed_at = data.state_changed_at;
    this.retry_count = data.retry_count;
    this.setup_complete = data.setup_complete;
    this.setup_error = data.setup_error ?? undefined;
    this.setup_phase = data.setup_phase;
    this.ttl_seconds = data.ttl_seconds ?? undefined;
    this.deletion_grace_until = data.deletion_grace_until ?? undefined;
    this.deletion_requested_at = data.deletion_requested_at ?? undefined;
    this.shutdown_at = data.shutdown_at ?? undefined;
    this.cpu_millicores = data.cpu_millicores;
    this.memory_mb = data.memory_mb;
    this.disk_gb = data.disk_gb;
    this.total_running_seconds = data.total_running_seconds;
    this.created_at = data.created_at;
    this.started_at = data.started_at ?? undefined;
    this.stopped_at = data.stopped_at ?? undefined;
    this.destroyed_at = data.destroyed_at ?? undefined;
    this.ports = data.ports;
    this.preset_name = data.preset_name ?? undefined;
    this.operation_generation = data.operation_generation;
    this.source_selection = data.source_selection;
    this.labels = { ...data.labels };
    this.runtime = new CwRuntime(clients.cwRuntime, clients.cwRuntimeUpdates, orgId, this.id);
    this.agents = new PlatformAgents(clients.environmentAgents, orgId, this.id);
    this.desktop = new Desktop(clients.desktop, orgId, this.id);
    this.browser = new Browser(clients.browser, orgId, this.id);
    this.files = new Files(
      clients.files,
      clients.fileUploads,
      orgId,
      this.id,
    );
  }

  /** Execute a command in the environment. */
  async exec(request: ExecRequest): Promise<ExecResult> {
    return execEnvironment(this.clients.exec, this.orgId, this.id, request);
  }

  /** Start the environment. */
  async start(): Promise<void> {
    try {
      await this.clients.environments.startEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Stop the environment. */
  async stop(): Promise<void> {
    try {
      await this.clients.environments.stopEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Pause a running standard environment's VM inside its Pod. */
  async suspend(): Promise<void> {
    try {
      await this.clients.environments.suspendEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Wake a suspended standard environment's VM. */
  async resume(): Promise<void> {
    try {
      await this.clients.environments.resumeEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Replace only source selection under the caller's exact concurrency fence. */
  async updateSources(
    request: UpdateEnvironmentSourcesRequest,
  ): Promise<EnvironmentSourcesUpdate> {
    try {
      return fromProtoEnvironmentSourcesUpdate(
        await this.clients.environments.updateEnvironmentSources(
          toProtoUpdateEnvironmentSourcesRequest(this.orgId, this.id, request),
        ),
        this.id,
        request.expected_operation_generation,
        request.replacement,
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Save the script every start of this environment runs; an empty one
   * removes it. Only its creator may, while it is running or stopped; a
   * running environment runs the new script at its next start. */
  async setStartupScript(startupScript: string): Promise<StartupScriptUpdate> {
    try {
      return fromProtoStartupScriptUpdate(
        await this.clients.environments.setEnvironmentStartupScript({
          orgId: this.orgId,
          environmentId: this.id,
          startupScript,
        }),
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Start an idempotent platform resize for this environment. */
  async resize(request: ResizeEnvironmentRequest): Promise<EnvironmentResizeOperation> {
    try {
      const response = await this.clients.environments.resizeEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
        cpuMillicores: request.cpu_millicores,
        memoryMb: request.memory_mb,
        diskGb: request.disk_gb,
        requestId: request.request_id,
        force: request.force ?? false,
        disruptionPolicy: request.allow_restart
          ? EnvironmentResizeDisruptionPolicy.ALLOW_RESTART
          : EnvironmentResizeDisruptionPolicy.LIVE_ONLY,
      });
      if (!response.operation) throw new Error("resize response omitted operation");
      return fromProtoEnvironmentResizeOperation(response.operation);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Ask the platform whether a resize is live, deferred, or disruptive. */
  async planResize(desired: EnvironmentResources): Promise<EnvironmentResizePlan> {
    try {
      const response = await this.clients.environments.planEnvironmentResize({
        orgId: this.orgId,
        environmentId: this.id,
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

  /** Read a durable platform resize operation for this environment. */
  async getResizeOperation(operationId: string): Promise<EnvironmentResizeOperation> {
    try {
      const response =
        await this.clients.environments.getEnvironmentResizeOperation({
          orgId: this.orgId,
          environmentId: this.id,
          operationId,
        });
      if (!response.operation) throw new Error("resize response omitted operation");
      return fromProtoEnvironmentResizeOperation(response.operation);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete the environment. */
  async remove(): Promise<void> {
    try {
      await this.clients.environments.deleteEnvironment({
        orgId: this.orgId,
        environmentId: this.id,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Extend the environment's TTL by `additionalSeconds` (60 to 86400). */
  async extendTtl(additionalSeconds: number): Promise<void> {
    try {
      await this.clients.environments.extendEnvironmentTtl({
        orgId: this.orgId,
        environmentId: this.id,
        additionalSeconds,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List exposed ports for the environment. */
  async listPorts(): Promise<EnvironmentPort[]> {
    try {
      const ports: EnvironmentPort[] = [];
      let pageToken = "";
      do {
        const response = await this.clients.ports.listPorts({
          orgId: this.orgId,
          environmentId: this.id,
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
  async createPort(request: CreatePortRequest): Promise<EnvironmentPort> {
    try {
      const response = await this.clients.ports.createPort(
        toProtoCreatePortRequest(this.orgId, this.id, request),
      );
      if (!response.port) throw new Error("port response omitted port");
      return fromProtoEnvironmentPort(response.port);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Remove an exposed port from the environment. */
  async deletePort(portId: string): Promise<void> {
    try {
      await this.clients.ports.deletePort({
        orgId: this.orgId,
        environmentId: this.id,
        portId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Poll until environment state is "running". */
  async waitReady(opts?: { timeout?: number; interval?: number }): Promise<void> {
    const timeout = opts?.timeout ?? 300_000;
    let interval = opts?.interval ?? this.pollInterval;
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      try {
        const response = await this.clients.environments.getEnvironment({
          orgId: this.orgId,
          environmentId: this.id,
        });
        if (!response.environment) {
          throw new Error("environment response omitted environment");
        }
        const data = fromProtoEnvironment(response.environment);
        Object.assign(this, data);
        this.pollInterval = pollIntervalMs(response.pollInterval);
        if (!opts?.interval) interval = this.pollInterval;
        if (data.state === "running") return;
        if (data.state === "error" || data.state === "destroyed") {
          throw new CodewireError(
            0,
            `environment entered state ${data.state}: ${data.error_reason ?? ""}`,
          );
        }
      } catch (error) {
        throw mapConnectError(error);
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await new Promise((resolve) => setTimeout(resolve, Math.min(interval, remaining)));
    }
    throw new TimeoutError(`environment not ready after ${timeout}ms`);
  }
}

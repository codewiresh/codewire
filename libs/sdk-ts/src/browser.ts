import type { Timestamp } from "@bufbuild/protobuf/wkt";
import {
  BrowserSessionStatus as ProtoSessionStatus,
  EnvironmentBrowserState as ProtoBrowserState,
  type BrowserSession as ProtoBrowserSession,
  type EnvironmentBrowser as ProtoEnvironmentBrowser,
} from "@codewire/proto-ts/gen/codewire/v1/environment_browser_pb";
import type {
  BrowserSessionClient,
  EnvironmentBrowserClient,
} from "./transport.js";
import { mapConnectError } from "./types.js";

/**
 * Starting Chromium inside a running Sandbox waits until port 9222 serves a
 * live page target. Give slightly more headroom than the server's 40-second
 * launch budget so the server's own error arrives cleanly.
 */
const START_TIMEOUT_MS = 45_000;

/**
 * Creating a browser session may fall back to a cold Sandbox boot (up to 60s
 * server readiness wait) before launching Chromium.
 */
const CREATE_SESSION_TIMEOUT_MS = 75_000;

export type EnvironmentBrowserState =
  | "unavailable"
  | "stopped"
  | "starting"
  | "running"
  | "unknown";

export interface EnvironmentBrowserRunning {
  /** Loopback CDP port inside the workload (9222). */
  port: number;
  headless: boolean;
  viewportWidth: number;
  viewportHeight: number;
  startedAt?: string;
}

export interface EnvironmentBrowser {
  state: EnvironmentBrowserState;
  /** Set when state is `"unavailable"`. */
  unavailableReason?: string;
  /** Set while state is `"running"`. */
  running?: EnvironmentBrowserRunning;
}

export interface BrowserStartOptions {
  /** Defaults to `true` (headless) when omitted. */
  headless?: boolean;
  /** Viewport width in pixels (default 1280; valid 320..=3840). */
  viewportWidth?: number;
  /** Viewport height in pixels (default 720; valid 240..=2160). */
  viewportHeight?: number;
  /** Optional unauthenticated proxy URI (`http://`, `https://`, or `socks5://`). */
  proxyServer?: string;
}

export interface BrowserConnectUrl {
  /** Authenticated CDP WebSocket URL carrying a short-lived `cwb_` ticket. Do not log it. */
  connectUrl: string;
  expiresAt?: string;
}

export interface StartBrowserResult {
  browser: EnvironmentBrowser;
  /** Authenticated CDP WebSocket URL carrying a short-lived `cwb_` ticket. Do not log it. */
  connectUrl: string;
  connectUrlExpiresAt?: string;
}

export type BrowserSessionStatus =
  | "created"
  | "running"
  | "completed"
  | "failed"
  | "timed_out"
  | "unknown";

export interface BrowserSession {
  /** Matches the underlying environment's ID. */
  sessionId: string;
  orgId: string;
  status: BrowserSessionStatus;
  headless: boolean;
  viewportWidth: number;
  viewportHeight: number;
  createdAt?: string;
  expiresAt?: string;
  endedAt?: string;
  labels: Record<string, string>;
}

export interface CreateBrowserSessionOptions extends BrowserStartOptions {
  /** Auto-destroy TTL in seconds (default 900; valid 60..=86400). */
  timeoutSeconds?: number;
  /** Optional user metadata stored on the underlying environment's labels. */
  labels?: Record<string, string>;
  /** Optional client idempotency key for safe retries. */
  idempotencyKey?: string;
}

export interface BrowserSessionWithConnectUrl {
  session: BrowserSession;
  /** Authenticated CDP WebSocket URL carrying a short-lived `cwb_` ticket. Do not log it. */
  connectUrl: string;
  connectUrlExpiresAt?: string;
}

export interface GetBrowserSessionOptions {
  /** When `true`, also mints and returns `connectUrl` (requires operator access and `write:environments`). */
  includeConnectUrl?: boolean;
}

export interface GetBrowserSessionResult {
  session: BrowserSession;
  connectUrl?: string;
  connectUrlExpiresAt?: string;
}

export interface ListBrowserSessionsOptions {
  /** When `false` (default), returns only active sessions (`created`/`running`). */
  includeEnded?: boolean;
}

/** The managed Chromium browser inside one running environment or Sandbox. */
export class Browser {
  constructor(
    private readonly client: EnvironmentBrowserClient,
    private readonly orgId: string,
    private readonly environmentId: string,
  ) {}

  /** Starts the managed browser (or returns the running one) and mints a CDP connect URL. */
  async start(options: BrowserStartOptions = {}): Promise<StartBrowserResult> {
    try {
      const response = await this.client.startBrowser(
        {
          orgId: this.orgId,
          environmentId: this.environmentId,
          headless: options.headless,
          viewportWidth: options.viewportWidth ?? 0,
          viewportHeight: options.viewportHeight ?? 0,
          proxyServer: options.proxyServer ?? "",
        },
        { timeoutMs: START_TIMEOUT_MS },
      );
      return {
        browser: fromProtoEnvironmentBrowser(response.browser),
        connectUrl: response.connectUrl,
        connectUrlExpiresAt: timestampString(response.connectUrlExpiresAt),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Reads the managed browser's state without minting a connect URL. */
  async get(): Promise<EnvironmentBrowser> {
    try {
      const response = await this.client.getBrowser({
        orgId: this.orgId,
        environmentId: this.environmentId,
      });
      return fromProtoEnvironmentBrowser(response.browser);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Mints a fresh short-lived CDP WebSocket connect URL for a running browser. */
  async mintConnectUrl(): Promise<BrowserConnectUrl> {
    try {
      const response = await this.client.mintBrowserConnectUrl({
        orgId: this.orgId,
        environmentId: this.environmentId,
      });
      return {
        connectUrl: response.connectUrl,
        expiresAt: timestampString(response.expiresAt),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Stops the managed browser. Stopping one that does not run succeeds. */
  async stop(): Promise<EnvironmentBrowser> {
    try {
      const response = await this.client.stopBrowser({
        orgId: this.orgId,
        environmentId: this.environmentId,
      });
      return fromProtoEnvironmentBrowser(response.browser);
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

/** Single-call ephemeral browser session facade (`BrowserSessionService`). */
export class BrowserSessions {
  constructor(
    private readonly client: BrowserSessionClient,
    private readonly orgId: string,
  ) {}

  /** Provisions an ephemeral Sandbox, starts Chromium, and returns `{ session, connectUrl }` in one call. */
  async create(
    options: CreateBrowserSessionOptions = {},
  ): Promise<BrowserSessionWithConnectUrl> {
    try {
      const response = await this.client.createBrowserSession(
        {
          orgId: this.orgId,
          headless: options.headless,
          viewportWidth: options.viewportWidth ?? 0,
          viewportHeight: options.viewportHeight ?? 0,
          timeoutSeconds: options.timeoutSeconds ?? 0,
          proxyServer: options.proxyServer ?? "",
          labels: options.labels ?? {},
          idempotencyKey: options.idempotencyKey ?? "",
        },
        { timeoutMs: CREATE_SESSION_TIMEOUT_MS },
      );
      return {
        session: fromProtoBrowserSession(response.session),
        connectUrl: response.connectUrl,
        connectUrlExpiresAt: timestampString(response.connectUrlExpiresAt),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Retrieves a browser session by ID. */
  async get(
    sessionId: string,
    options: GetBrowserSessionOptions = {},
  ): Promise<GetBrowserSessionResult> {
    try {
      const response = await this.client.getBrowserSession({
        orgId: this.orgId,
        sessionId,
        includeConnectUrl: options.includeConnectUrl ?? false,
      });
      return {
        session: fromProtoBrowserSession(response.session),
        connectUrl: response.connectUrl === "" ? undefined : response.connectUrl,
        connectUrlExpiresAt: timestampString(response.connectUrlExpiresAt),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Lists browser sessions in the organization. Never returns `connectUrl`. */
  async list(options: ListBrowserSessionsOptions = {}): Promise<BrowserSession[]> {
    try {
      const response = await this.client.listBrowserSessions({
        orgId: this.orgId,
        includeEnded: options.includeEnded ?? false,
      });
      return response.sessions.map(fromProtoBrowserSession);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Destroys a browser session and its underlying environment idempotently. */
  async destroy(sessionId: string): Promise<BrowserSession> {
    try {
      const response = await this.client.destroyBrowserSession({
        orgId: this.orgId,
        sessionId,
      });
      return fromProtoBrowserSession(response.session);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Mints a fresh short-lived CDP WebSocket connect URL for a running browser session. */
  async getConnectUrl(sessionId: string): Promise<BrowserConnectUrl> {
    try {
      const response = await this.client.getBrowserSessionConnectUrl({
        orgId: this.orgId,
        sessionId,
      });
      return {
        connectUrl: response.connectUrl,
        expiresAt: timestampString(response.expiresAt),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

export function fromProtoEnvironmentBrowser(
  value: ProtoEnvironmentBrowser | undefined,
): EnvironmentBrowser {
  if (!value) throw new Error("browser response omitted browser");
  return {
    state: mapBrowserState(value.state),
    unavailableReason:
      value.unavailableReason === "" ? undefined : value.unavailableReason,
    running: value.running
      ? {
          port: value.running.port,
          headless: value.running.headless,
          viewportWidth: value.running.viewportWidth,
          viewportHeight: value.running.viewportHeight,
          startedAt: timestampString(value.running.startedAt),
        }
      : undefined,
  };
}

export function fromProtoBrowserSession(
  value: ProtoBrowserSession | undefined,
): BrowserSession {
  if (!value) throw new Error("browser session response omitted session");
  return {
    sessionId: value.sessionId,
    orgId: value.orgId,
    status: mapSessionStatus(value.status),
    headless: value.headless,
    viewportWidth: value.viewportWidth,
    viewportHeight: value.viewportHeight,
    createdAt: timestampString(value.createdAt),
    expiresAt: timestampString(value.expiresAt),
    endedAt: timestampString(value.endedAt),
    labels: { ...value.labels },
  };
}

function mapBrowserState(state: ProtoBrowserState): EnvironmentBrowserState {
  switch (state) {
    case ProtoBrowserState.UNAVAILABLE:
      return "unavailable";
    case ProtoBrowserState.STOPPED:
      return "stopped";
    case ProtoBrowserState.STARTING:
      return "starting";
    case ProtoBrowserState.RUNNING:
      return "running";
    default:
      return "unknown";
  }
}

function mapSessionStatus(status: ProtoSessionStatus): BrowserSessionStatus {
  switch (status) {
    case ProtoSessionStatus.CREATED:
      return "created";
    case ProtoSessionStatus.RUNNING:
      return "running";
    case ProtoSessionStatus.COMPLETED:
      return "completed";
    case ProtoSessionStatus.FAILED:
      return "failed";
    case ProtoSessionStatus.TIMED_OUT:
      return "timed_out";
    default:
      return "unknown";
  }
}

function timestampString(value: Timestamp | undefined): string | undefined {
  if (!value) return undefined;
  return new Date(Number(value.seconds) * 1_000)
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z");
}

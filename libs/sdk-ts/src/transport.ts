import type * as http2 from "node:http2";
import {
  createClient,
  type Client,
  type Interceptor,
  type Transport,
} from "@connectrpc/connect";
import {
  Http2SessionManager,
  createConnectTransport as createNodeConnectTransport,
  createGrpcTransport as createNodeGrpcTransport,
} from "@connectrpc/connect-node";
import { createConnectTransport as createWebConnectTransport } from "@connectrpc/connect-web";
import { ApiKeyService } from "@codewire/proto-ts/gen/codewire/v1/api_key_pb";
import { ArtifactService } from "@codewire/proto-ts/gen/codewire/v1/artifact_pb";
import { EnvironmentService } from "@codewire/proto-ts/gen/codewire/v1/environment_pb";
import { EnvironmentCwRuntimeService } from "@codewire/proto-ts/gen/codewire/v1/environment_cw_runtime_pb";
import { EnvironmentAgentService } from "@codewire/proto-ts/gen/codewire/v1/environment_agent_pb";
import { EnvironmentDesktopService } from "@codewire/proto-ts/gen/codewire/v1/environment_desktop_pb";
import {
  BrowserSessionService,
  EnvironmentBrowserService,
} from "@codewire/proto-ts/gen/codewire/v1/environment_browser_pb";
import { EnvironmentSessionService } from "@codewire/proto-ts/gen/codewire/v1/environment_session_pb";
import { ExecService } from "@codewire/proto-ts/gen/codewire/v1/exec_pb";
import { FileService } from "@codewire/proto-ts/gen/codewire/v1/file_pb";
import { OrganizationService } from "@codewire/proto-ts/gen/codewire/v1/organization_pb";
import { PortService } from "@codewire/proto-ts/gen/codewire/v1/port_pb";
import { PresetService } from "@codewire/proto-ts/gen/codewire/v1/preset_pb";
import { SecretService } from "@codewire/proto-ts/gen/codewire/v1/secret_pb";
import { SnapshotService } from "@codewire/proto-ts/gen/codewire/v1/snapshot_pb";
import { VolumeService } from "@codewire/proto-ts/gen/codewire/v1/volume_pb";
import { AccessProfileService } from "@codewire/proto-ts/gen/codewire/v1/access_profile_pb";
import { NetworkPolicyService } from "@codewire/proto-ts/gen/codewire/v1/network_policy_pb";
import { SandboxIdentityService } from "@codewire/proto-ts/gen/codewire/v1/sandbox_identity_pb";
import { AuditService } from "@codewire/proto-ts/gen/codewire/v1/audit_pb";
import { CredentialService, CredentialMutationService, GithubRepositoryService } from "@codewire/proto-ts/gen/codewire/v1/credential_pb";

export type ApiKeyClient = Client<typeof ApiKeyService>;
export type ArtifactClient = Client<typeof ArtifactService>;
export type EnvironmentClient = Client<typeof EnvironmentService>;
export type CwRuntimeClient = Client<typeof EnvironmentCwRuntimeService>;
export type EnvironmentAgentClient = Client<typeof EnvironmentAgentService>;
export type DesktopClient = Client<typeof EnvironmentDesktopService>;
export type EnvironmentBrowserClient = Client<typeof EnvironmentBrowserService>;
export type BrowserSessionClient = Client<typeof BrowserSessionService>;
export type SessionClient = Client<typeof EnvironmentSessionService>;
export type ExecClient = Client<typeof ExecService>;
export type FileClient = Client<typeof FileService>;
export type OrganizationClient = Client<typeof OrganizationService>;
export type PortClient = Client<typeof PortService>;
export type PresetClient = Client<typeof PresetService>;
export type SecretClient = Client<typeof SecretService>;
export type SnapshotClient = Client<typeof SnapshotService>;
export type VolumeClient = Client<typeof VolumeService>;
export type AccessProfileClient = Client<typeof AccessProfileService>;
export type NetworkPolicyClient = Client<typeof NetworkPolicyService>;
export type SandboxIdentityClient = Client<typeof SandboxIdentityService>;
export type AuditClient = Client<typeof AuditService>;
export type CredentialClient = Client<typeof CredentialService>;
export type CredentialMutationClient = Client<typeof CredentialMutationService>;
export type GithubRepositoryClient = Client<typeof GithubRepositoryService>;

export interface CodewireClients {
  credentials: CredentialClient;
  credentialMutations: CredentialMutationClient;
  githubRepositories: GithubRepositoryClient;
  accessProfiles: AccessProfileClient;
  networkPolicies: NetworkPolicyClient;
  sandboxIdentity: SandboxIdentityClient;
  audit: AuditClient;
  apiKeys: ApiKeyClient;
  artifacts: ArtifactClient;
  environments: EnvironmentClient;
  cwRuntime: CwRuntimeClient;
  cwRuntimeUpdates: CwRuntimeClient;
  environmentAgents: EnvironmentAgentClient;
  desktop: DesktopClient;
  browser: EnvironmentBrowserClient;
  browserSessions: BrowserSessionClient;
  sessions: SessionClient;
  sessionsAttach: SessionClient;
  exec: ExecClient;
  execRun: ExecClient;
  files: FileClient;
  fileUploads: FileClient;
  organizations: OrganizationClient;
  ports: PortClient;
  presets: PresetClient;
  secrets: SecretClient;
  snapshots: SnapshotClient;
  volumes: VolumeClient;
  /** Close any pooled HTTP/2 sessions opened by this client set. */
  close: () => void;
}

interface ConnectClientOptions {
  /** The API key or user token. */
  bearer: string;
  baseUrl: string;
  fetch?: typeof globalThis.fetch;
  timeout?: number;
}

/** Bound unary runtime responses before Connect's buffering decoder reads them. */
export function boundedRuntimeFetch(fetcher: typeof globalThis.fetch): typeof globalThis.fetch {
  return boundedResponseFetch(fetcher, 32 * 1024, "cw runtime");
}

function boundedResponseFetch(fetcher: typeof globalThis.fetch, maximum: number, operation: string): typeof globalThis.fetch {
  return async (input, init) => {
    const response = await fetcher(input, init);
    if (!response.body) return response;
    const reader = response.body.getReader();
    let bytes = 0;
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const next = await reader.read();
          if (next.done) { controller.close(); return; }
          bytes += next.value.byteLength;
          if (bytes > maximum) {
            await reader.cancel();
            controller.error(new Error(`${operation} response exceeds its bound`));
            return;
          }
          controller.enqueue(next.value);
        } catch (error) { controller.error(error); }
      },
      async cancel(reason) { await reader.cancel(reason); },
    }, { highWaterMark: 0 });
    return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
  };
}

// Cloudflare/Envoy edges advertise SETTINGS_MAX_CONCURRENT_STREAMS=100; cap
// each shared session at 64 in-flight streams so 100+ concurrent calls spread
// cleanly across sessions without tripping NGHTTP2_REFUSED_STREAM.
const SHARED_H2_MAX_STREAMS_PER_SESSION = 64;
const SHARED_H2_MAX_SESSIONS_PER_ORIGIN = 16;
const SHARED_H2_IDLE_TIMEOUT_MS = 60_000;
const SHARED_H2_PING_INTERVAL_MS = 30_000;
const HTTP2_RST_REFUSED_STREAM = 7;

// Match the server and CLI HTTP/2 receive windows (16 MiB per stream, 32 MiB
// connection) and 256 KiB max frame size. Node.js http2 defaults stream and
// connection windows to 64 KiB (capping FileService.DownloadFile at ~5.5 MB/s
// over ~11 ms RTTs) and maxSessionMemory to 10 MiB (below the 16/32 MiB windows).
export const SHARED_H2_STREAM_WINDOW_BYTES = 16 * 1024 * 1024;
export const SHARED_H2_CONNECTION_WINDOW_BYTES = 32 * 1024 * 1024;
export const SHARED_H2_MAX_FRAME_SIZE_BYTES = 256 * 1024;
export const SHARED_H2_MAX_SESSION_MEMORY_MB = 64;

/**
 * `Http2SessionManager` configured with 16 MiB per-stream and 32 MiB
 * connection-level receive windows, 256 KiB max frame size, and a bounded
 * 64 MiB session memory ceiling so server-streaming RPCs such as
 * `FileService.DownloadFile` are not throttled by Node's 64 KiB / 10 MiB defaults.
 */
export class WindowedHttp2SessionManager extends Http2SessionManager {
  private readonly sizedSessions = new WeakSet<http2.Http2Session>();
  private readonly connectionWindowBytes: number;

  constructor(
    url: URL | string,
    pingOptions?: ConstructorParameters<typeof Http2SessionManager>[1],
    http2SessionOptions?: ConstructorParameters<typeof Http2SessionManager>[2],
    connectionWindowBytes: number = SHARED_H2_CONNECTION_WINDOW_BYTES,
  ) {
    super(url, pingOptions, {
      ...http2SessionOptions,
      maxSessionMemory:
        http2SessionOptions?.maxSessionMemory ?? SHARED_H2_MAX_SESSION_MEMORY_MB,
      settings: {
        ...http2SessionOptions?.settings,
        initialWindowSize:
          http2SessionOptions?.settings?.initialWindowSize ?? SHARED_H2_STREAM_WINDOW_BYTES,
        maxFrameSize:
          http2SessionOptions?.settings?.maxFrameSize ?? SHARED_H2_MAX_FRAME_SIZE_BYTES,
      },
    });
    this.connectionWindowBytes = connectionWindowBytes;
  }

  override async request(
    method: string,
    path: string,
    headers: http2.OutgoingHttpHeaders,
    options: Omit<http2.ClientSessionRequestOptions, "signal">,
  ): Promise<http2.ClientHttp2Stream> {
    const stream = await super.request(method, path, headers, options);
    const session = stream.session;
    if (
      session &&
      !session.closed &&
      !session.destroyed &&
      !session.connecting &&
      !this.sizedSessions.has(session)
    ) {
      try {
        session.setLocalWindowSize(this.connectionWindowBytes);
        this.sizedSessions.add(session);
      } catch {
        // Leave the session unmarked so a subsequent request can retry if
        // the underlying HTTP/2 handle was not ready yet; a closed session
        // surfaces its own transport error to the caller.
      }
    }
    return stream;
  }
}

interface SharedHttp2Slot {
  readonly manager: Http2SessionManager;
  readonly jsonTransport: Transport;
  readonly binaryTransport: Transport;
  inFlight: number;
}

export interface SharedHttp2PoolConfig {
  maxStreamsPerSession?: number;
  maxSessionsPerOrigin?: number;
  createSlot?: (baseUrl: string) => SharedHttp2Slot;
}

/**
 * Per-baseUrl HTTP/2 session pool shared across `Codewire` instances in the
 * same Node.js process so concurrent fan-outs (e.g. burst sandbox creates)
 * multiplex over a single TLS 1.3 / HTTP/2 connection instead of opening one
 * HTTP/1.1 TCP+TLS handshake per concurrent request, scaling lazily to extra
 * sessions only above `maxStreamsPerSession` in-flight calls.
 */
export class SharedHttp2Pool {
  private readonly pools = new Map<string, SharedHttp2Slot[]>();
  private readonly maxStreamsPerSession: number;
  private readonly maxSessionsPerOrigin: number;
  private readonly createSlot: (baseUrl: string) => SharedHttp2Slot;

  constructor(config: SharedHttp2PoolConfig = {}) {
    this.maxStreamsPerSession = config.maxStreamsPerSession ?? SHARED_H2_MAX_STREAMS_PER_SESSION;
    this.maxSessionsPerOrigin = config.maxSessionsPerOrigin ?? SHARED_H2_MAX_SESSIONS_PER_ORIGIN;
    this.createSlot = config.createSlot ?? defaultCreateSharedHttp2Slot;
  }

  acquire(baseUrl: string, exclude?: SharedHttp2Slot): SharedHttp2Slot {
    const key = normalizeBaseUrl(baseUrl);
    let slots = this.pools.get(key);
    if (!slots) {
      slots = [];
      this.pools.set(key, slots);
    }
    if (slots.length > 1) {
      for (let i = slots.length - 1; i >= 0 && slots.length > 1; i--) {
        if (slots[i] !== exclude && slots[i].inFlight === 0 && slots[i].manager.state() === "closed") {
          slots.splice(i, 1);
        }
      }
    }
    let chosen: SharedHttp2Slot | undefined;
    for (const slot of slots) {
      if (slot === exclude) {
        continue;
      }
      if (!chosen || slot.inFlight < chosen.inFlight) {
        chosen = slot;
      }
    }
    if (
      !chosen ||
      (chosen.inFlight >= this.maxStreamsPerSession && slots.length < this.maxSessionsPerOrigin)
    ) {
      if (slots.length < this.maxSessionsPerOrigin) {
        chosen = this.createSlot(key);
        slots.push(chosen);
      } else if (!chosen) {
        chosen = exclude ?? slots[0];
      }
    }
    chosen.inFlight += 1;
    return chosen;
  }

  release(slot: SharedHttp2Slot): void {
    slot.inFlight = Math.max(0, slot.inFlight - 1);
  }

  slotCount(baseUrl: string): number {
    return this.pools.get(normalizeBaseUrl(baseUrl))?.length ?? 0;
  }

  transportFor(
    baseUrl: string,
    bearer: string,
    defaultTimeoutMs: number | undefined,
    useBinaryFormat: boolean,
  ): Transport {
    const pool = this;
    return {
      async unary(method, signal, timeoutMs, header, input, contextValues) {
        const invokeOnSlot = async (slot: SharedHttp2Slot) => {
          try {
            const inner = useBinaryFormat ? slot.binaryTransport : slot.jsonTransport;
            return await inner.unary(
              method,
              signal,
              timeoutMs ?? defaultTimeoutMs,
              withBearerHeader(header, bearer),
              input,
              contextValues,
            );
          } finally {
            pool.release(slot);
          }
        };

        const firstSlot = pool.acquire(baseUrl);
        try {
          return await invokeOnSlot(firstSlot);
        } catch (error) {
          // RFC 9113 §8.7 guarantees REFUSED_STREAM was rejected prior to
          // server-side processing, so one retry on an alternate session is
          // safe even for non-idempotent mutations.
          if (signal?.aborted || !isRefusedStreamError(error)) {
            throw error;
          }
          const retrySlot = pool.acquire(baseUrl, firstSlot);
          return await invokeOnSlot(retrySlot);
        }
      },
      async stream(method, signal, timeoutMs, header, input, contextValues) {
        type InputItem = typeof input extends AsyncIterable<infer T> ? T : never;
        let sourceIterator: AsyncIterator<InputItem> | undefined;
        const buffered: InputItem[] = [];
        let inputDone = false;
        let canReplay = true;
        const maxReplayItems = 1;

        const makeInputIterable = (): AsyncIterable<InputItem> => ({
          async *[Symbol.asyncIterator]() {
            for (const item of buffered) {
              yield item;
            }
            if (inputDone) {
              return;
            }
            if (!sourceIterator) {
              sourceIterator = (input as AsyncIterable<InputItem>)[Symbol.asyncIterator]();
            }
            while (true) {
              const next = await sourceIterator.next();
              if (next.done) {
                inputDone = true;
                return;
              }
              if (canReplay) {
                if (buffered.length < maxReplayItems) {
                  buffered.push(next.value);
                } else {
                  canReplay = false;
                  buffered.length = 0;
                }
              }
              yield next.value;
            }
          },
        });

        const openOnSlot = async (slot: SharedHttp2Slot) => {
          const inner = useBinaryFormat ? slot.binaryTransport : slot.jsonTransport;
          return inner.stream(
            method,
            signal,
            timeoutMs ?? defaultTimeoutMs,
            withBearerHeader(header, bearer),
            makeInputIterable() as typeof input,
            contextValues,
          );
        };

        let activeSlot = pool.acquire(baseUrl);
        let retried = false;
        let response;
        try {
          response = await openOnSlot(activeSlot);
        } catch (error) {
          const failedSlot = activeSlot;
          pool.release(failedSlot);
          // RFC 9113 §8.7 guarantees REFUSED_STREAM was rejected prior to
          // server-side processing, so one retry on an alternate session is
          // safe before any response frame has been received.
          if (signal?.aborted || !canReplay || !isRefusedStreamError(error)) {
            throw error;
          }
          retried = true;
          activeSlot = pool.acquire(baseUrl, failedSlot);
          try {
            response = await openOnSlot(activeSlot);
          } catch (retryError) {
            pool.release(activeSlot);
            throw retryError;
          }
        }

        let released = false;
        const releaseActive = () => {
          if (!released) {
            released = true;
            pool.release(activeSlot);
          }
        };

        const wrappedMessage = (async function* () {
          let currentResponse = response;
          let yieldedAny = false;
          try {
            while (true) {
              try {
                for await (const chunk of currentResponse.message) {
                  yieldedAny = true;
                  yield chunk;
                }
                return;
              } catch (error) {
                if (
                  retried ||
                  yieldedAny ||
                  signal?.aborted ||
                  !canReplay ||
                  !isRefusedStreamError(error)
                ) {
                  throw error;
                }
                retried = true;
                const failedSlot = activeSlot;
                pool.release(failedSlot);
                activeSlot = pool.acquire(baseUrl, failedSlot);
                currentResponse = await openOnSlot(activeSlot);
              }
            }
          } finally {
            releaseActive();
          }
        })();

        return {
          ...response,
          message: wrappedMessage,
        };
      },
    };
  }
}

function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

export function isRefusedStreamError(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current != null; depth++) {
    if (typeof current === "object") {
      const obj = current as {
        message?: unknown;
        code?: unknown;
        rstCode?: unknown;
        cause?: unknown;
      };
      if (
        typeof obj.message === "string" &&
        (obj.message.includes("NGHTTP2_REFUSED_STREAM") || obj.message.includes("REFUSED_STREAM"))
      ) {
        return true;
      }
      if (obj.code === "ERR_HTTP2_STREAM_ERROR" && obj.rstCode === HTTP2_RST_REFUSED_STREAM) {
        return true;
      }
      current = obj.cause;
      continue;
    }
    if (
      typeof current === "string" &&
      (current.includes("NGHTTP2_REFUSED_STREAM") || current.includes("REFUSED_STREAM"))
    ) {
      return true;
    }
    break;
  }
  return false;
}

function withBearerHeader(header: HeadersInit | undefined, bearer: string): Headers {
  const headers = new Headers(header);
  headers.set("Authorization", `Bearer ${bearer}`);
  return headers;
}

function defaultCreateSharedHttp2Slot(baseUrl: string): SharedHttp2Slot {
  const manager = new WindowedHttp2SessionManager(baseUrl, {
    idleConnectionTimeoutMs: SHARED_H2_IDLE_TIMEOUT_MS,
    pingIntervalMs: SHARED_H2_PING_INTERVAL_MS,
  });
  return {
    manager,
    jsonTransport: createNodeConnectTransport({
      baseUrl,
      httpVersion: "2",
      sessionManager: manager,
      useBinaryFormat: false,
    }),
    binaryTransport: createNodeConnectTransport({
      baseUrl,
      httpVersion: "2",
      sessionManager: manager,
      useBinaryFormat: true,
    }),
    inFlight: 0,
  };
}

export function shouldUseSharedHttp2(options: Pick<ConnectClientOptions, "baseUrl" | "fetch">): boolean {
  return (
    options.fetch === undefined &&
    typeof process !== "undefined" &&
    Boolean(process.versions?.node) &&
    /^https:\/\//i.test(options.baseUrl)
  );
}

export function shouldUseGrpcForSessionAttach(baseUrl: string): boolean {
  return /^https:\/\//i.test(baseUrl);
}

const defaultSharedHttp2Pool = new SharedHttp2Pool();

export function createCodewireClients(
  options: ConnectClientOptions,
): CodewireClients {
  const bearerInterceptor: Interceptor = (next) => async (request) => {
    request.header.set("Authorization", `Bearer ${options.bearer}`);
    return next(request);
  };
  const defaultTimeoutMs = options.timeout ?? 30_000;
  const useSharedHttp2 = shouldUseSharedHttp2(options);

  const fetchTransport: Transport = useSharedHttp2
    ? defaultSharedHttp2Pool.transportFor(options.baseUrl, options.bearer, defaultTimeoutMs, false)
    : createWebConnectTransport({
        baseUrl: options.baseUrl,
        defaultTimeoutMs,
        fetch: options.fetch,
        interceptors: [bearerInterceptor],
        useBinaryFormat: false,
      });

  // FileService transfers raw file bytes; binary protobuf framing avoids
  // base64 expansion and JSON serialization on every download/write chunk.
  // Omit defaultTimeoutMs so streaming downloads and large writes are not
  // cut off by the default unary RPC timeout; per-call AbortSignal and
  // timeoutMs still govern cancellation.
  const fileTransport: Transport = useSharedHttp2
    ? defaultSharedHttp2Pool.transportFor(options.baseUrl, options.bearer, undefined, true)
    : createWebConnectTransport({
        baseUrl: options.baseUrl,
        fetch: options.fetch,
        interceptors: [bearerInterceptor],
        useBinaryFormat: true,
      });

  // Fetch cannot express Connect client-streaming requests. Keep the public
  // fetch override on every fetch-capable call and use the official Node
  // transport solely for FileService.UploadFile's typed stream. Omit
  // defaultTimeoutMs so large uploads are not cut off by the default unary
  // RPC timeout; per-call AbortSignal and timeoutMs still govern cancellation.
  const uploadTransport = createNodeConnectTransport({
    baseUrl: options.baseUrl,
    httpVersion: "1.1",
    interceptors: [bearerInterceptor],
    useBinaryFormat: true,
  });

  // ExecService.Run is a bidirectional stream, which requires HTTP/2 on Node.
  // Use a short idle timeout and expose close() so scripts and tests do not
  // hold idle HTTP/2 sessions open against servers.
  const bidiSessionManager = new WindowedHttp2SessionManager(options.baseUrl, {
    idleConnectionTimeoutMs: 5_000,
  });
  const bidiTransport = createNodeConnectTransport({
    baseUrl: options.baseUrl,
    httpVersion: "2",
    sessionManager: bidiSessionManager,
    defaultTimeoutMs: options.timeout ?? 30_000,
    interceptors: [bearerInterceptor],
    useBinaryFormat: true,
  });

  // EnvironmentSessionService.AttachSession is a long-lived bidirectional stream
  // over HTTP/2. Public HTTPS endpoints use native gRPC so Cloudflare and
  // ingress-nginx preserve bidirectional request-stream progress; cleartext
  // http:// endpoints retain Connect. Omit defaultTimeoutMs so interactive
  // attachments are not cut off after 30s unless the caller passes a timeout.
  const sessionsAttachTransport = shouldUseGrpcForSessionAttach(options.baseUrl)
    ? createNodeGrpcTransport({
        baseUrl: options.baseUrl,
        sessionManager: bidiSessionManager,
        interceptors: [bearerInterceptor],
      })
    : createNodeConnectTransport({
        baseUrl: options.baseUrl,
        httpVersion: "2",
        sessionManager: bidiSessionManager,
        interceptors: [bearerInterceptor],
        useBinaryFormat: true,
      });

  const runtimeUnaryTransport = createWebConnectTransport({
    baseUrl: options.baseUrl,
    defaultTimeoutMs: options.timeout ?? 30_000,
    fetch: boundedRuntimeFetch(options.fetch ?? globalThis.fetch),
    interceptors: [bearerInterceptor],
    useBinaryFormat: true,
  });
  const runtimeUpdateTransport = createNodeConnectTransport({
    baseUrl: options.baseUrl,
    httpVersion: "1.1",
    defaultTimeoutMs: options.timeout ?? 30_000,
    interceptors: [bearerInterceptor],
    useBinaryFormat: true,
    readMaxBytes: 32 * 1024,
    writeMaxBytes: 64 * 1024 + 1024,
  });
  const agentTransport = createWebConnectTransport({
    baseUrl: options.baseUrl,
    defaultTimeoutMs: options.timeout ?? 30_000,
    fetch: boundedResponseFetch(options.fetch ?? globalThis.fetch, 5 * 1024 * 1024 + 32 * 1024, "agent"),
    interceptors: [bearerInterceptor],
    useBinaryFormat: true,
  });

  return {
    credentials: createClient(CredentialService, fetchTransport),
    credentialMutations: createClient(CredentialMutationService, fetchTransport),
    githubRepositories: createClient(GithubRepositoryService, fetchTransport),
    accessProfiles: createClient(AccessProfileService, fetchTransport),
    networkPolicies: createClient(NetworkPolicyService, fetchTransport),
    sandboxIdentity: createClient(SandboxIdentityService, fetchTransport),
    audit: createClient(AuditService, fetchTransport),
    apiKeys: createClient(ApiKeyService, fetchTransport),
    artifacts: createClient(ArtifactService, fileTransport),
    environments: createClient(EnvironmentService, fetchTransport),
    cwRuntime: createClient(EnvironmentCwRuntimeService, runtimeUnaryTransport),
    cwRuntimeUpdates: createClient(EnvironmentCwRuntimeService, runtimeUpdateTransport),
    environmentAgents: createClient(EnvironmentAgentService, agentTransport),
    desktop: createClient(EnvironmentDesktopService, fetchTransport),
    browser: createClient(EnvironmentBrowserService, fetchTransport),
    browserSessions: createClient(BrowserSessionService, fetchTransport),
    sessions: createClient(EnvironmentSessionService, fetchTransport),
    sessionsAttach: createClient(EnvironmentSessionService, sessionsAttachTransport),
    exec: createClient(ExecService, fetchTransport),
    execRun: createClient(ExecService, bidiTransport),
    files: createClient(FileService, fileTransport),
    fileUploads: createClient(FileService, uploadTransport),
    organizations: createClient(OrganizationService, fetchTransport),
    ports: createClient(PortService, fetchTransport),
    presets: createClient(PresetService, fetchTransport),
    secrets: createClient(SecretService, fetchTransport),
    snapshots: createClient(SnapshotService, fetchTransport),
    volumes: createClient(VolumeService, fetchTransport),
    close: () => {
      bidiSessionManager.abort();
    },
  };
}

export function createApiKeyClient(options: ConnectClientOptions): ApiKeyClient {
  return createCodewireClients(options).apiKeys;
}

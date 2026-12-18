import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";
import { ApiKeyService } from "@codewire/proto-ts/gen/codewire/v1/api_key_pb";
import { FileService } from "@codewire/proto-ts/gen/codewire/v1/file_pb";
import {
  SharedHttp2Pool,
  createCodewireClients,
  isRefusedStreamError,
  shouldUseGrpcForSessionAttach,
  shouldUseSharedHttp2,
} from "./transport.js";

export async function runTransportTests(): Promise<void> {
  // 1. shouldUseSharedHttp2 only enables pooled HTTP/2 on HTTPS Node URLs without custom fetch.
  assert.equal(shouldUseSharedHttp2({ baseUrl: "https://codewire.sh" }), true);
  assert.equal(shouldUseSharedHttp2({ baseUrl: "HTTPS://codewire-dev.sh/" }), true);
  assert.equal(shouldUseSharedHttp2({ baseUrl: "http://127.0.0.1:8080" }), false);
  assert.equal(
    shouldUseSharedHttp2({
      baseUrl: "https://codewire.sh",
      fetch: globalThis.fetch,
    }),
    false,
  );

  // 2. SharedHttp2Pool multiplexes concurrent calls onto 1 slot up to maxStreamsPerSession,
  //    lazily scales to a 2nd slot when saturated (capped by maxSessionsPerOrigin),
  //    preserves distinct Authorization headers per client, and tracks stream inFlight counts.
  const seenAuthBySlot: Array<Array<string | null>> = [];
  const slotStates: Array<"open" | "idle" | "closed"> = [];
  const pendingResolvers: Array<() => void> = [];

  const pool = new SharedHttp2Pool({
    maxStreamsPerSession: 2,
    maxSessionsPerOrigin: 2,
    createSlot: () => {
      const slotIndex = seenAuthBySlot.length;
      seenAuthBySlot.push([]);
      slotStates.push("open");
      const fakeTransport: Transport = {
        async unary(_method, _signal, timeoutMs, header) {
          const auth = new Headers(header).get("authorization");
          seenAuthBySlot[slotIndex].push(auth);
          await new Promise<void>((resolve) => {
            pendingResolvers.push(resolve);
          });
          return {
            stream: false,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: { timeoutMs } as never,
          };
        },
        async stream(_method, _signal, _timeoutMs, header) {
          const auth = new Headers(header).get("authorization");
          seenAuthBySlot[slotIndex].push(auth);
          const message = (async function* () {
            yield { chunk: 1 } as never;
            await new Promise<void>((resolve) => {
              pendingResolvers.push(resolve);
            });
            yield { chunk: 2 } as never;
          })();
          return {
            stream: true,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message,
          };
        },
      };
      return {
        manager: {
          state: () => slotStates[slotIndex],
        } as never,
        jsonTransport: fakeTransport,
        binaryTransport: fakeTransport,
        inFlight: 0,
      };
    },
  });

  const tA = pool.transportFor("https://codewire.sh/", "tok_a", 12_345, false);
  const tB = pool.transportFor("https://codewire.sh", "tok_b", 5_000, false);

  // Two concurrent calls share slot 0 (normalizing trailing slash).
  const p1 = tA.unary({} as never, undefined, undefined, undefined, {} as never);
  const p2 = tB.unary({} as never, undefined, 9_999, undefined, {} as never);
  assert.equal(pool.slotCount("https://codewire.sh"), 1, "first 2 concurrent calls share 1 H2 slot");

  // 3rd concurrent call exceeds maxStreamsPerSession=2 and lazily opens slot 1.
  const p3 = tA.unary({} as never, undefined, undefined, undefined, {} as never);
  assert.equal(pool.slotCount("https://codewire.sh"), 2, "3rd concurrent call opens 2nd H2 slot");

  // 4th & 5th concurrent calls respect maxSessionsPerOrigin=2.
  const p4 = tB.unary({} as never, undefined, undefined, undefined, {} as never);
  const p5 = tA.unary({} as never, undefined, undefined, undefined, {} as never);
  assert.equal(pool.slotCount("https://codewire.sh"), 2, "pool caps at maxSessionsPerOrigin");

  // Resolve all 5 unary calls and verify distinct per-client bearer tokens & default timeouts.
  while (pendingResolvers.length > 0) {
    pendingResolvers.shift()!();
  }
  const results = await Promise.all([p1, p2, p3, p4, p5]);
  assert.equal((results[0].message as unknown as { timeoutMs: number }).timeoutMs, 12_345);
  assert.equal((results[1].message as unknown as { timeoutMs: number }).timeoutMs, 9_999);
  assert.deepEqual(
    [...seenAuthBySlot[0], ...seenAuthBySlot[1]].sort(),
    ["Bearer tok_a", "Bearer tok_a", "Bearer tok_a", "Bearer tok_b", "Bearer tok_b"],
  );

  // Closed idle extra slots are pruned on next acquire, and streaming calls release inFlight on completion.
  slotStates[1] = "closed";
  const streamResp = await tA.stream({} as never, undefined, undefined, undefined, (async function* () {})());
  assert.equal(pool.slotCount("https://codewire.sh"), 1, "closed extra slot pruned on acquire");
  const chunks: unknown[] = [];
  const reader = (async () => {
    for await (const chunk of streamResp.message) {
      chunks.push(chunk);
    }
  })();
  // Wait a microtask for stream to yield chunk 1 and park on resolver.
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(chunks.length, 1);
  // While stream is active on slot 0 (inFlight=1), one more call still shares slot 0.
  const p6 = tB.unary({} as never, undefined, undefined, undefined, {} as never);
  assert.equal(pool.slotCount("https://codewire.sh"), 1, "active stream + 1 unary share slot 0");
  while (pendingResolvers.length > 0) {
    pendingResolvers.shift()!();
  }
  await Promise.all([reader, p6]);
  assert.equal(chunks.length, 2);

  // 3. Default pool spreads >64 concurrent streams across sessions so it stays
  //    below typical 100-stream edge SETTINGS_MAX_CONCURRENT_STREAMS limits.
  const defaultResolvers: Array<() => void> = [];
  const defaultLimitPool = new SharedHttp2Pool({
    createSlot: () => {
      const fakeTransport: Transport = {
        async unary() {
          await new Promise<void>((resolve) => defaultResolvers.push(resolve));
          return {
            stream: false,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: {} as never,
          };
        },
        async stream() {
          throw new Error("unused");
        },
      };
      return {
        manager: { state: () => "open" } as never,
        jsonTransport: fakeTransport,
        binaryTransport: fakeTransport,
        inFlight: 0,
      };
    },
  });
  const tDefault = defaultLimitPool.transportFor("https://codewire.sh", "tok", 5_000, false);
  const burstPromises = Array.from({ length: 65 }, () =>
    tDefault.unary({} as never, undefined, undefined, undefined, {} as never),
  );
  assert.equal(
    defaultLimitPool.slotCount("https://codewire.sh"),
    2,
    "65th concurrent call spills onto a 2nd H2 session under default 64-stream cap",
  );
  while (defaultResolvers.length > 0) {
    defaultResolvers.shift()!();
  }
  await Promise.all(burstPromises);

  // 4. Unary NGHTTP2_REFUSED_STREAM retries once on an alternate session,
  //    while non-REFUSED_STREAM errors and aborted calls do not retry.
  assert.equal(
    isRefusedStreamError(new Error("Stream closed with error code NGHTTP2_REFUSED_STREAM")),
    true,
  );
  assert.equal(
    isRefusedStreamError(
      Object.assign(new Error("wrapped"), {
        cause: Object.assign(new Error("rst"), { code: "ERR_HTTP2_STREAM_ERROR", rstCode: 7 }),
      }),
    ),
    true,
  );
  assert.equal(isRefusedStreamError(new Error("internal server error")), false);

  const callsPerSlot: number[] = [];
  const retryPool = new SharedHttp2Pool({
    maxStreamsPerSession: 64,
    maxSessionsPerOrigin: 4,
    createSlot: () => {
      const idx = callsPerSlot.length;
      callsPerSlot.push(0);
      const fakeTransport: Transport = {
        async unary(_method, _signal, _timeoutMs, _header, input) {
          callsPerSlot[idx] += 1;
          const mode = (input as unknown as { mode?: string })?.mode;
          if (idx === 0 && mode === "refused") {
            throw new Error("Stream closed with error code NGHTTP2_REFUSED_STREAM");
          }
          if (mode === "other") {
            throw new Error("upstream unavailable");
          }
          return {
            stream: false,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: { slot: idx } as never,
          };
        },
        async stream() {
          throw new Error("unused");
        },
      };
      return {
        manager: { state: () => "open" } as never,
        jsonTransport: fakeTransport,
        binaryTransport: fakeTransport,
        inFlight: 0,
      };
    },
  });
  const tRetry = retryPool.transportFor("https://codewire.sh", "tok", 5_000, false);
  const retried = await tRetry.unary(
    {} as never,
    undefined,
    undefined,
    undefined,
    { mode: "refused" } as never,
  );
  assert.equal((retried.message as unknown as { slot: number }).slot, 1, "retried on fresh slot 1");
  assert.deepEqual(callsPerSlot, [1, 1], "slot 0 refused once and slot 1 served retry");

  await assert.rejects(
    tRetry.unary({} as never, undefined, undefined, undefined, { mode: "other" } as never),
    /upstream unavailable/,
  );
  assert.equal(callsPerSlot[0] + callsPerSlot[1], 3, "non-refused error did not retry");

  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(
    tRetry.unary({} as never, aborted.signal, undefined, undefined, { mode: "refused" } as never),
    /NGHTTP2_REFUSED_STREAM/,
  );
  assert.equal(callsPerSlot[0] + callsPerSlot[1], 4, "aborted call did not retry");

  // 5. Session attach uses native gRPC on HTTPS origins (Cloudflare/ingress-nginx
  //    bidirectional streaming) and Connect on cleartext HTTP origins.
  assert.equal(shouldUseGrpcForSessionAttach("https://codewire.sh"), true);
  assert.equal(shouldUseGrpcForSessionAttach("HTTPS://codewire-dev.sh"), true);
  assert.equal(shouldUseGrpcForSessionAttach("http://127.0.0.1:8080"), false);

  // 6. SharedHttp2Pool.transportFor with defaultTimeoutMs=undefined (used by
  //    HTTPS FileService) omits implicit whole-call deadlines while preserving
  //    per-call timeoutMs and AbortSignal.
  const recordedTimeouts: Array<{ kind: "unary" | "stream"; timeoutMs: number | undefined; signal: AbortSignal | undefined }> = [];
  const noDefaultTimeoutPool = new SharedHttp2Pool({
    createSlot: () => {
      const fakeTransport: Transport = {
        async unary(_method, signal, timeoutMs) {
          recordedTimeouts.push({ kind: "unary", timeoutMs, signal });
          return {
            stream: false,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: {} as never,
          };
        },
        async stream(_method, signal, timeoutMs) {
          recordedTimeouts.push({ kind: "stream", timeoutMs, signal });
          return {
            stream: true,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: (async function* () {})(),
          };
        },
      };
      return {
        manager: { state: () => "open" } as never,
        jsonTransport: fakeTransport,
        binaryTransport: fakeTransport,
        inFlight: 0,
      };
    },
  });
  const tFileH2 = noDefaultTimeoutPool.transportFor("https://codewire.sh", "tok", undefined, true);
  const callerSignal = new AbortController().signal;
  await tFileH2.unary({} as never, undefined, undefined, undefined, {} as never);
  await tFileH2.unary({} as never, callerSignal, 4_321, undefined, {} as never);
  const s1 = await tFileH2.stream({} as never, undefined, undefined, undefined, (async function* () {})());
  for await (const _chunk of s1.message) { /* drain */ }
  const s2 = await tFileH2.stream({} as never, callerSignal, 7_654, undefined, (async function* () {})());
  for await (const _chunk of s2.message) { /* drain */ }
  assert.deepEqual(recordedTimeouts, [
    { kind: "unary", timeoutMs: undefined, signal: undefined },
    { kind: "unary", timeoutMs: 4_321, signal: callerSignal },
    { kind: "stream", timeoutMs: undefined, signal: undefined },
    { kind: "stream", timeoutMs: 7_654, signal: callerSignal },
  ]);

  // 7. FileService transports omit defaultTimeoutMs so large transfers are not
  //    killed by the short default RPC timeout, while non-file RPCs still apply
  //    it and per-call timeoutMs / AbortSignal remain enforced on FileService.
  const delay = (ms: number, signal?: AbortSignal) =>
    new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason ?? new Error("aborted"));
        return;
      }
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      const onAbort = () => {
        clearTimeout(timer);
        reject(signal?.reason ?? new Error("aborted"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
    });

  const slowTransferMs = 150;
  const server = createServer(
    connectNodeAdapter({
      routes: (router) => {
        router.service(ApiKeyService, {
          async listApiKeys(_req, context) {
            await delay(slowTransferMs, context.signal);
            return { apiKeys: [] };
          },
        });
        router.service(FileService, {
          async writeFiles(req, context) {
            await delay(slowTransferMs, context.signal);
            return {
              files: req.files.map((f) => ({
                path: f.path,
                size: BigInt(f.content.byteLength),
              })),
            };
          },
          async *downloadFile(_req, context) {
            yield {
              payload: {
                case: "chunk" as const,
                value: new TextEncoder().encode("part-1-"),
              },
            };
            await delay(slowTransferMs, context.signal);
            yield {
              payload: {
                case: "chunk" as const,
                value: new TextEncoder().encode("part-2"),
              },
            };
          },
          async uploadFile(requests, context) {
            let total = 0;
            for await (const msg of requests) {
              if (msg.payload.case === "chunk") {
                total += msg.payload.value.byteLength;
              }
            }
            await delay(slowTransferMs, context.signal);
            return { path: "/workspace/large.bin", size: BigInt(total) };
          },
          async uploadFilePart(requests, context) {
            let total = 0;
            let finish = false;
            for await (const msg of requests) {
              if (msg.payload.case === "header") {
                finish = msg.payload.value.finish;
              } else if (msg.payload.case === "chunk") {
                total += msg.payload.value.byteLength;
              }
            }
            await delay(slowTransferMs, context.signal);
            return { path: "/workspace/large.bin", size: BigInt(total), finished: finish };
          },
        });
      },
    }),
  );

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const clients = createCodewireClients({
    bearer: "test-token",
    baseUrl: `http://127.0.0.1:${port}`,
    timeout: 50,
  });

  try {
    // Non-file unary RPC still enforces options.timeout (50ms < 150ms).
    await assert.rejects(
      clients.apiKeys.listApiKeys({}),
      (err: unknown) => err instanceof ConnectError && err.code === Code.DeadlineExceeded,
      "non-file RPC should still time out under options.timeout",
    );

    // Slow FileService uploadFile, uploadFilePart, downloadFile, and writeFiles
    // outlive the 50ms client default timeout without error.
    const uploadRes = await clients.fileUploads.uploadFile(
      (async function* () {
        yield {
          payload: {
            case: "header" as const,
            value: { orgId: "org_1", environmentId: "env_1", path: "/workspace/large.bin" },
          },
        };
        yield {
          payload: {
            case: "chunk" as const,
            value: new Uint8Array(1024),
          },
        };
      })(),
    );
    assert.equal(uploadRes.size, 1024n, "uploadFile should not be killed by defaultTimeoutMs");

    const uploadPartRes = await clients.fileUploads.uploadFilePart(
      (async function* () {
        yield {
          payload: {
            case: "header" as const,
            value: {
              orgId: "org_1",
              environmentId: "env_1",
              path: "/workspace/large.bin",
              uploadId: "u1",
              offset: 0n,
              finish: true,
            },
          },
        };
        yield {
          payload: {
            case: "chunk" as const,
            value: new Uint8Array(2048),
          },
        };
      })(),
    );
    assert.equal(uploadPartRes.size, 2048n, "uploadFilePart should not be killed by defaultTimeoutMs");
    assert.equal(uploadPartRes.finished, true);

    const downloadedParts: string[] = [];
    for await (const resp of clients.files.downloadFile({
      orgId: "org_1",
      environmentId: "env_1",
      path: "/workspace/large.bin",
    })) {
      if (resp.payload.case === "chunk") {
        downloadedParts.push(new TextDecoder().decode(resp.payload.value));
      }
    }
    assert.equal(downloadedParts.join(""), "part-1-part-2", "downloadFile should not be killed by defaultTimeoutMs");

    const writeRes = await clients.files.writeFiles({
      orgId: "org_1",
      environmentId: "env_1",
      files: [{ path: "/workspace/w.bin", content: new Uint8Array(512) }],
    });
    assert.equal(writeRes.files[0]?.size, 512n, "writeFiles should not be killed by defaultTimeoutMs");

    // Per-call timeoutMs is still enforced on FileService uploads and downloads.
    await assert.rejects(
      clients.fileUploads.uploadFile(
        (async function* () {
          yield {
            payload: {
              case: "header" as const,
              value: { orgId: "org_1", environmentId: "env_1", path: "/workspace/large.bin" },
            },
          };
          yield {
            payload: {
              case: "chunk" as const,
              value: new Uint8Array(64),
            },
          };
        })(),
        { timeoutMs: 30 },
      ),
      (err: unknown) => err instanceof ConnectError && err.code === Code.DeadlineExceeded,
      "caller-supplied timeoutMs must still cancel uploadFile",
    );

    await assert.rejects(
      (async () => {
        for await (const _resp of clients.files.downloadFile(
          { orgId: "org_1", environmentId: "env_1", path: "/workspace/large.bin" },
          { timeoutMs: 30 },
        )) {
          // drain
        }
      })(),
      (err: unknown) => err instanceof ConnectError && err.code === Code.DeadlineExceeded,
      "caller-supplied timeoutMs must still cancel downloadFile",
    );

    // Per-call AbortSignal is still enforced on FileService uploads and downloads.
    const uploadAbort = new AbortController();
    setTimeout(() => uploadAbort.abort(), 30);
    await assert.rejects(
      clients.fileUploads.uploadFile(
        (async function* () {
          yield {
            payload: {
              case: "header" as const,
              value: { orgId: "org_1", environmentId: "env_1", path: "/workspace/large.bin" },
            },
          };
          yield {
            payload: {
              case: "chunk" as const,
              value: new Uint8Array(64),
            },
          };
        })(),
        { signal: uploadAbort.signal },
      ),
      (err: unknown) => err instanceof ConnectError && err.code === Code.Canceled,
      "caller-supplied AbortSignal must still cancel uploadFile",
    );

    const downloadAbort = new AbortController();
    setTimeout(() => downloadAbort.abort(), 30);
    await assert.rejects(
      (async () => {
        for await (const _resp of clients.files.downloadFile(
          { orgId: "org_1", environmentId: "env_1", path: "/workspace/large.bin" },
          { signal: downloadAbort.signal },
        )) {
          // drain
        }
      })(),
      (err: unknown) => err instanceof ConnectError && err.code === Code.Canceled,
      "caller-supplied AbortSignal must still cancel downloadFile",
    );
  } finally {
    clients.close();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  console.log("transport tests passed");
}

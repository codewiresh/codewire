import assert from "node:assert/strict";
import { createServer } from "node:http";
import * as http2 from "node:http2";
import type { AddressInfo } from "node:net";
import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";
import { ApiKeyService } from "@codewire/proto-ts/gen/codewire/v1/api_key_pb";
import { FileService } from "@codewire/proto-ts/gen/codewire/v1/file_pb";
import { OrganizationService } from "@codewire/proto-ts/gen/codewire/v1/organization_pb";
import { SnapshotService, SnapshotState } from "@codewire/proto-ts/gen/codewire/v1/snapshot_pb";
import { Codewire } from "./index.js";
import { Files } from "./files.js";
import {
  SHARED_H2_CONNECTION_WINDOW_BYTES,
  SHARED_H2_MAX_FRAME_SIZE_BYTES,
  SHARED_H2_STREAM_WINDOW_BYTES,
  SharedHttp2Pool,
  WindowedHttp2SessionManager,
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

  // 4b. Stream NGHTTP2_REFUSED_STREAM retries once on an alternate session when
  //     rejected during stream open or before the first yielded frame (replaying
  //     single-item server-streaming requests), while post-first-frame errors,
  //     non-REFUSED_STREAM errors, aborted calls, and multi-item client streams
  //     do not retry and always release inFlight counts.
  const streamSlots: Array<{ inFlight: number; calls: number; seenInputs: unknown[][] }> = [];
  const streamRetryPool = new SharedHttp2Pool({
    maxStreamsPerSession: 64,
    maxSessionsPerOrigin: 4,
    createSlot: () => {
      const idx = streamSlots.length;
      const state = { inFlight: 0, calls: 0, seenInputs: [] as unknown[][] };
      streamSlots.push(state);
      const fakeTransport: Transport = {
        async unary() {
          throw new Error("unused");
        },
        async stream(_method, _signal, _timeoutMs, _header, input) {
          state.calls += 1;
          const items: unknown[] = [];
          for await (const item of input) {
            items.push(item);
          }
          state.seenInputs.push(items);
          const mode = (items[0] as { mode?: string } | undefined)?.mode;
          if (idx === 0 && mode === "refused-on-open") {
            throw new Error("Stream closed with error code NGHTTP2_REFUSED_STREAM");
          }
          if (mode === "refused-always") {
            throw new Error("Stream closed with error code NGHTTP2_REFUSED_STREAM");
          }
          if (mode === "other-on-open") {
            throw new Error("stream upstream unavailable");
          }
          if (idx === 0 && mode === "refused-before-first-frame") {
            return {
              stream: true,
              service: {} as never,
              method: {} as never,
              header: new Headers(),
              trailer: new Headers(),
              message: (async function* () {
                throw Object.assign(new Error("wrapped"), {
                  cause: Object.assign(new Error("rst"), { code: "ERR_HTTP2_STREAM_ERROR", rstCode: 7 }),
                });
              })(),
            };
          }
          if (mode === "refused-after-first-frame") {
            return {
              stream: true,
              service: {} as never,
              method: {} as never,
              header: new Headers(),
              trailer: new Headers(),
              message: (async function* () {
                yield { slot: idx, frame: 1 } as never;
                throw new Error("Stream closed with error code NGHTTP2_REFUSED_STREAM");
              })(),
            };
          }
          if (mode === "other-before-first-frame") {
            return {
              stream: true,
              service: {} as never,
              method: {} as never,
              header: new Headers(),
              trailer: new Headers(),
              message: (async function* () {
                throw new Error("stream body failure");
              })(),
            };
          }
          return {
            stream: true,
            service: {} as never,
            method: {} as never,
            header: new Headers(),
            trailer: new Headers(),
            message: (async function* () {
              yield { slot: idx, payload: items } as never;
            })(),
          };
        },
      };
      return {
        manager: { state: () => "open" } as never,
        jsonTransport: fakeTransport,
        binaryTransport: fakeTransport,
        get inFlight() {
          return state.inFlight;
        },
        set inFlight(value: number) {
          state.inFlight = value;
        },
      };
    },
  });
  const tStreamRetry = streamRetryPool.transportFor("https://codewire.sh", "tok", 5_000, false);

  // Refused during open -> retries once on slot 1 and replays the request message.
  const openRetryResp = await tStreamRetry.stream(
    {} as never,
    undefined,
    undefined,
    undefined,
    (async function* () {
      yield { mode: "refused-on-open", cmd: "echo hi" } as never;
    })(),
  );
  const openRetryChunks: unknown[] = [];
  for await (const chunk of openRetryResp.message) {
    openRetryChunks.push(chunk);
  }
  assert.deepEqual(openRetryChunks, [
    { slot: 1, payload: [{ mode: "refused-on-open", cmd: "echo hi" }] },
  ]);
  assert.equal(streamSlots[0].calls, 1);
  assert.equal(streamSlots[1].calls, 1);
  assert.deepEqual(streamSlots[1].seenInputs[0], [{ mode: "refused-on-open", cmd: "echo hi" }]);
  assert.equal(streamSlots[0].inFlight, 0);
  assert.equal(streamSlots[1].inFlight, 0);

  // Refused before first yielded frame -> retries once on slot 1 and replays input.
  const beforeFrameResp = await tStreamRetry.stream(
    {} as never,
    undefined,
    undefined,
    undefined,
    (async function* () {
      yield { mode: "refused-before-first-frame", cmd: "echo ok" } as never;
    })(),
  );
  const beforeFrameChunks: unknown[] = [];
  for await (const chunk of beforeFrameResp.message) {
    beforeFrameChunks.push(chunk);
  }
  assert.deepEqual(beforeFrameChunks, [
    { slot: 1, payload: [{ mode: "refused-before-first-frame", cmd: "echo ok" }] },
  ]);
  assert.equal(streamSlots[0].inFlight, 0);
  assert.equal(streamSlots[1].inFlight, 0);

  // Refused AFTER first frame was already yielded -> MUST NOT retry.
  const callsBeforePostYield = streamSlots.reduce((sum, s) => sum + s.calls, 0);
  const postYieldResp = await tStreamRetry.stream(
    {} as never,
    undefined,
    undefined,
    undefined,
    (async function* () {
      yield { mode: "refused-after-first-frame" } as never;
    })(),
  );
  const postYieldChunks: unknown[] = [];
  await assert.rejects(
    (async () => {
      for await (const chunk of postYieldResp.message) {
        postYieldChunks.push(chunk);
      }
    })(),
    /NGHTTP2_REFUSED_STREAM/,
  );
  assert.equal(postYieldChunks.length, 1, "first frame was yielded before error");
  assert.equal(
    streamSlots.reduce((sum, s) => sum + s.calls, 0),
    callsBeforePostYield + 1,
    "post-first-frame REFUSED_STREAM must not retry",
  );
  assert.equal(streamSlots.every((s) => s.inFlight === 0), true);

  // Non-REFUSED_STREAM errors do not retry (neither on open nor before first frame).
  const callsBeforeOther = streamSlots.reduce((sum, s) => sum + s.calls, 0);
  await assert.rejects(
    tStreamRetry.stream(
      {} as never,
      undefined,
      undefined,
      undefined,
      (async function* () {
        yield { mode: "other-on-open" } as never;
      })(),
    ),
    /stream upstream unavailable/,
  );
  assert.equal(streamSlots.reduce((sum, s) => sum + s.calls, 0), callsBeforeOther + 1);
  const otherBodyResp = await tStreamRetry.stream(
    {} as never,
    undefined,
    undefined,
    undefined,
    (async function* () {
      yield { mode: "other-before-first-frame" } as never;
    })(),
  );
  await assert.rejects(
    (async () => {
      for await (const _chunk of otherBodyResp.message) {
        // drain
      }
    })(),
    /stream body failure/,
  );
  assert.equal(streamSlots.reduce((sum, s) => sum + s.calls, 0), callsBeforeOther + 2);

  // Aborted signal does not retry.
  const callsBeforeAborted = streamSlots.reduce((sum, s) => sum + s.calls, 0);
  await assert.rejects(
    tStreamRetry.stream(
      {} as never,
      aborted.signal,
      undefined,
      undefined,
      (async function* () {
        yield { mode: "refused-always" } as never;
      })(),
    ),
    /NGHTTP2_REFUSED_STREAM/,
  );
  assert.equal(streamSlots.reduce((sum, s) => sum + s.calls, 0), callsBeforeAborted + 1);

  // Multi-item client stream cannot be safely replayed after >1 item consumed.
  const callsBeforeMulti = streamSlots.reduce((sum, s) => sum + s.calls, 0);
  await assert.rejects(
    tStreamRetry.stream(
      {} as never,
      undefined,
      undefined,
      undefined,
      (async function* () {
        yield { mode: "refused-always", part: 1 } as never;
        yield { mode: "refused-always", part: 2 } as never;
      })(),
    ),
    /NGHTTP2_REFUSED_STREAM/,
  );
  assert.equal(
    streamSlots.reduce((sum, s) => sum + s.calls, 0),
    callsBeforeMulti + 1,
    "multi-item client stream must not retry once >1 item consumed",
  );

  // Persistent REFUSED_STREAM retries at most once and releases both slots.
  const callsBeforeAlways = streamSlots.reduce((sum, s) => sum + s.calls, 0);
  await assert.rejects(
    tStreamRetry.stream(
      {} as never,
      undefined,
      undefined,
      undefined,
      (async function* () {
        yield { mode: "refused-always" } as never;
      })(),
    ),
    /NGHTTP2_REFUSED_STREAM/,
  );
  assert.equal(
    streamSlots.reduce((sum, s) => sum + s.calls, 0),
    callsBeforeAlways + 2,
    "persistent REFUSED_STREAM retries at most once",
  );
  assert.equal(streamSlots.every((s) => s.inFlight === 0), true, "all slots released after stream retry tests");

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

  // 8. Codewire.snapshots and Codewire.organizations use the pooled Connect transport.
  const snapServer = createServer(
    connectNodeAdapter({
      routes: (router) => {
        router.service(OrganizationService, {
          async listOrganizations(req) {
            if (!req.pageToken) {
              return {
                organizations: [
                  { organization: { id: "org_1", name: "Acme", slug: "acme" } },
                ],
                nextPageToken: "page-2",
              };
            }
            return {
              organizations: [
                { organization: { id: "org_2", name: "Beta", slug: "beta" } },
              ],
              nextPageToken: "",
            };
          },
        });
        router.service(SnapshotService, {
          async getSnapshot(req) {
            return {
              snapshot: {
                id: req.snapshotId,
                orgId: req.orgId,
                name: "snap-a",
                sourceEnvironmentId: "env_1",
                state: SnapshotState.READY,
                hasLiveCheckpoint: true,
              },
            };
          },
          async listSnapshots(req) {
            return {
              snapshots: [
                {
                  id: "snap_1",
                  orgId: req.orgId,
                  name: "snap-a",
                  sourceEnvironmentId: "env_1",
                  state: SnapshotState.READY,
                  hasLiveCheckpoint: false,
                },
              ],
            };
          },
          async renameSnapshot(req) {
            return {
              snapshot: {
                id: req.snapshotId,
                orgId: req.orgId,
                name: req.name,
                sourceEnvironmentId: "env_1",
                state: SnapshotState.READY,
                hasLiveCheckpoint: false,
              },
            };
          },
          async deleteSnapshot() {
            return {};
          },
        });
      },
    }),
  );
  await new Promise<void>((resolve) => snapServer.listen(0, "127.0.0.1", resolve));
  const snapPort = (snapServer.address() as AddressInfo).port;
  const sdk = new Codewire({
    apiKey: "cw_test",
    organizationId: "org_1",
    apiUrl: `http://127.0.0.1:${snapPort}`,
  });
  try {
    const orgs = await sdk.organizations.list();
    assert.deepEqual(orgs, [
      { id: "org_1", name: "Acme", slug: "acme" },
      { id: "org_2", name: "Beta", slug: "beta" },
    ]);
    const snap = await sdk.snapshots.get("snap_1");
    assert.equal(snap.id, "snap_1");
    assert.equal(snap.state, "ready");
    assert.equal(snap.hasLiveCheckpoint, true);
    const snaps = await sdk.snapshots.list();
    assert.equal(snaps.length, 1);
    const renamed = await sdk.snapshots.rename("snap_1", "snap-b");
    assert.equal(renamed.name, "snap-b");
    await sdk.snapshots.delete("snap_1");
  } finally {
    sdk.close();
    snapServer.closeAllConnections();
    await new Promise<void>((resolve) => snapServer.close(() => resolve()));
  }

  // 9. WindowedHttp2SessionManager configures 16 MiB per-stream, 32 MiB
  //    connection-level HTTP/2 receive windows, and 256 KiB max frame size so
  //    server-streaming downloads are not throttled by Node's defaults.
  let observedStreamWindow = 0;
  let observedConnectionWindow = 0;
  let observedMaxFrameSize = 0;
  const h2Server = http2.createServer();
  h2Server.on("stream", (stream: http2.ServerHttp2Stream) => {
    const sess = stream.session;
    // Wait briefly for the client's initial SETTINGS + connection WINDOW_UPDATE
    // to be applied on the server session before inspecting its remote window.
    setTimeout(() => {
      observedStreamWindow = sess?.remoteSettings.initialWindowSize ?? 0;
      observedConnectionWindow = sess?.state.remoteWindowSize ?? 0;
      observedMaxFrameSize = sess?.remoteSettings.maxFrameSize ?? 0;
      stream.respond({ ":status": 200 });
      stream.end("ok");
    }, 25);
  });
  await new Promise<void>((resolve) => h2Server.listen(0, "127.0.0.1", resolve));
  const h2Port = (h2Server.address() as AddressInfo).port;
  const h2Manager = new WindowedHttp2SessionManager(`http://127.0.0.1:${h2Port}`);
  try {
    const req = await h2Manager.request("GET", "/", {}, {});
    req.on("error", () => {});
    const closed = new Promise<void>((resolve) => req.once("close", resolve));
    req.end();
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.from(chunk));
    }
    await closed;
    assert.equal(Buffer.concat(chunks).toString("utf8"), "ok");
    assert.equal(
      observedStreamWindow,
      SHARED_H2_STREAM_WINDOW_BYTES,
      "stream initialWindowSize should be 16 MiB",
    );
    assert.equal(
      observedMaxFrameSize,
      SHARED_H2_MAX_FRAME_SIZE_BYTES,
      "maxFrameSize should be 256 KiB",
    );
    assert.ok(
      observedConnectionWindow >= SHARED_H2_CONNECTION_WINDOW_BYTES - 1024,
      `connection remoteWindowSize (${observedConnectionWindow}) should be ~32 MiB, not 64 KiB`,
    );
  } finally {
    h2Manager.abort();
    await new Promise<void>((resolve) => h2Server.close(() => resolve()));
  }

  // 9b. WindowedHttp2SessionManager retries setLocalWindowSize on the next
  //     request if the first attempt fails transiently instead of permanently
  //     marking the session as sized at Node's 64 KiB default.
  {
    let setCalls = 0;
    let appliedWindow = 0;
    const retryServer = http2.createServer();
    retryServer.on("stream", (stream: http2.ServerHttp2Stream) => {
      stream.respond({ ":status": 200 });
      stream.end("ok");
    });
    await new Promise<void>((resolve) => retryServer.listen(0, "127.0.0.1", resolve));
    const retryPort = (retryServer.address() as AddressInfo).port;
    const retryManager = new WindowedHttp2SessionManager(`http://127.0.0.1:${retryPort}`);
    try {
      // Force the first request's setLocalWindowSize call to fail transiently.
      const origProtoSet = http2.connect(`http://127.0.0.1:${retryPort}`);
      const sessionProto = Object.getPrototypeOf(origProtoSet) as http2.ClientHttp2Session;
      origProtoSet.destroy();
      const origSetLocalWindowSize = sessionProto.setLocalWindowSize;
      sessionProto.setLocalWindowSize = function patchedSetLocalWindowSize(
        this: http2.ClientHttp2Session,
        size: number,
      ) {
        setCalls += 1;
        if (setCalls === 1) {
          throw new TypeError("transient handle not ready");
        }
        appliedWindow = size;
        return origSetLocalWindowSize.call(this, size);
      };
      try {
        const req1 = await retryManager.request("GET", "/first", {}, {});
        req1.on("error", () => {});
        req1.end();
        for await (const _chunk of req1) {
          // drain
        }
        assert.equal(setCalls, 1, "first request should attempt setLocalWindowSize");
        assert.equal(appliedWindow, 0, "first failed attempt should not record applied window");

        const req2 = await retryManager.request("GET", "/second", {}, {});
        req2.on("error", () => {});
        req2.end();
        for await (const _chunk of req2) {
          // drain
        }
        assert.equal(setCalls, 2, "second request must retry setLocalWindowSize after failure");
        assert.equal(
          appliedWindow,
          SHARED_H2_CONNECTION_WINDOW_BYTES,
          "second request should apply 32 MiB connection window",
        );

        const req3 = await retryManager.request("GET", "/third", {}, {});
        req3.on("error", () => {});
        req3.end();
        for await (const _chunk of req3) {
          // drain
        }
        assert.equal(setCalls, 2, "third request should not re-apply once succeeded");
      } finally {
        sessionProto.setLocalWindowSize = origSetLocalWindowSize;
      }
    } finally {
      retryManager.abort();
      await new Promise<void>((resolve) => retryServer.close(() => resolve()));
    }
  }

  // 10. Files.download pre-allocates from advertised info.size and handles
  //     exact-size, truncated, oversized, and info-less streams without losing bytes.
  {
    const mkFiles = (frames: Array<{ payload: { case: "info"; value: { size: bigint } } | { case: "chunk"; value: Uint8Array } }>) => {
      const fakeClient = {
        async *downloadFile() {
          for (const frame of frames) {
            yield frame;
          }
        },
      } as never;
      return new Files(fakeClient, fakeClient, "org_1", "env_1");
    };
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([5, 6, 7]);

    const exact = new Uint8Array(
      await mkFiles([
        { payload: { case: "info", value: { size: 7n } } },
        { payload: { case: "chunk", value: a } },
        { payload: { case: "chunk", value: b } },
      ]).download("/exact"),
    );
    assert.deepEqual(exact, new Uint8Array([1, 2, 3, 4, 5, 6, 7]));

    const truncated = new Uint8Array(
      await mkFiles([
        { payload: { case: "info", value: { size: 100n } } },
        { payload: { case: "chunk", value: a } },
      ]).download("/truncated"),
    );
    assert.deepEqual(truncated, a);

    const oversized = new Uint8Array(
      await mkFiles([
        { payload: { case: "info", value: { size: 3n } } },
        { payload: { case: "chunk", value: a } },
        { payload: { case: "chunk", value: b } },
      ]).download("/oversized"),
    );
    assert.deepEqual(oversized, new Uint8Array([1, 2, 3, 4, 5, 6, 7]));

    const noInfo = new Uint8Array(
      await mkFiles([
        { payload: { case: "chunk", value: a } },
        { payload: { case: "chunk", value: b } },
      ]).download("/no-info"),
    );
    assert.deepEqual(noInfo, new Uint8Array([1, 2, 3, 4, 5, 6, 7]));
  }

  console.log("transport tests passed");
}

import assert from "node:assert/strict";
import type { Transport } from "@connectrpc/connect";
import { SharedHttp2Pool, shouldUseSharedHttp2 } from "./transport.js";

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

  console.log("transport tests passed");
}

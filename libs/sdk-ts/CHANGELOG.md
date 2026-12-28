# Changelog

All notable changes to `@codewire/sdk` are documented here.

## 0.2.5

### Added
- Expose `client.volumes` (`VolumeService`) for independent persistent volumes (#8834).
- Support `allowPublicUdp` on network policies (#8809) and shared cache scope options (#8391).

### Fixed
- Configure 16 MiB per-stream and 32 MiB connection-level HTTP/2 receive windows, 256 KiB max frame size, and 64 MiB session memory ceiling in `WindowedHttp2SessionManager`, and retry `setLocalWindowSize` if an initial attempt fails transiently instead of pinning the session to Node's 64 KiB default (#8813, #8827, #8109).
- Pre-allocate `Files.download` buffers from the advertised file size to avoid intermediate chunk copies (#8827).
- Reduce readiness poll sleep and skip redundant post-create status polls (#8982).

## 0.2.4

### Fixed
- Inline compiled public `@codewire/proto-ts` schemas under `dist/{esm,cjs}/_proto` and remove the unpublished `@codewire/proto-ts` dependency from the published `package.json`, fixing 404 resolution failures in Bun, pnpm, and strict lockfile installers (#8329).

## 0.2.3

### Added
- Support opt-in `user: "root"` on command execution (`sandbox.commands.run` / `exec`) (#7877).
- Full managed run session capabilities and native gRPC for HTTPS `AttachSession` streams (#8082, #8089).
- Expose `client.snapshots` (`get`, `list`, `rename`, `delete`) and `client.organizations` (`list`) over the shared pooled Connect transport (#8175).

### Fixed
- Omit `defaultTimeoutMs` on `FileService` transports so large file uploads and streaming downloads are not terminated by the short default unary RPC timeout while preserving per-call `timeoutMs` and `AbortSignal` (#8157).
- Automatically retry `SharedHttp2Pool.stream()` once on an alternate HTTP/2 session when the peer rejects the stream before the first yielded frame with `NGHTTP2_REFUSED_STREAM` (RFC 9113 §8.7) (#8175).

## 0.2.2

### Fixed
- Lowered the default per-session stream cap in `SharedHttp2Pool` from 128 to 64 (scaling up to 16 sessions per origin) so 100+ concurrent fan-outs stay below reverse-proxy `SETTINGS_MAX_CONCURRENT_STREAMS=100` limits instead of hitting `NGHTTP2_REFUSED_STREAM`.
- Automatically retry unary RPCs once on an alternate HTTP/2 session when the peer rejects a stream before processing with `NGHTTP2_REFUSED_STREAM` (RFC 9113 §8.7).

## 0.2.1

### Added
- Shared per-origin HTTP/2 session pooling on Node.js for HTTPS endpoints (`EnvironmentService`, `ExecService`, `FileService`, `SnapshotService`, etc.), multiplexing concurrent calls across `Codewire` instances onto a single TLS 1.3 / HTTP/2 session and scaling lazily above 128 in-flight streams while preserving custom `fetch` overrides and `http://` compatibility.

### Fixed
- Automatically route long-timeout (>60s) `exec` calls through `StreamExec` with periodic keepalives so reverse proxies do not terminate silent long-running commands with 524 timeouts (#7551).

## 0.2.0

### Added
- Ergonomic camelCase `client.sandboxes` API and `Sandbox` static helpers (`Sandbox.create`, `Sandbox.get`, `Sandbox.list`) as the primary SDK surface (`client.environments` remains supported as the low-level / legacy snake_case API).
- Live streaming command execution (`onStdout`, `onStderr`, `stdin`) and durable background command handles (`CommandHandle`) via `sandbox.commands`.
- Interactive terminal sessions (`sandbox.terminal.open`) and port URL helpers (`sandbox.ports`).
- Extended filesystem operations on `sandbox.files` (`read`, `readBytes`, `write`, `writeMany`, `list`, `stat`, `exists`, `remove`, `rename`, `makeDir`).
- Hosted disk snapshots (`sandbox.snapshot`), TTL extension (`sandbox.setTimeout`), and `start`/`stop` lifecycle helpers.
- Dual ESM and CommonJS compiled builds (`dist/esm` and `dist/cjs`) for both `@codewire/sdk` and bundled `@codewire/proto-ts` with full TypeScript declarations and conditional `exports` supporting Node.js 22+/24+ ESM, CJS `require()`, and `tsx`.

### Fixed
- Silenced the `CODEWIRE_SETTINGS` ignored-variable warning when a lower-precedence source carries the exact same credential kind and value as the chosen source (such as `new Codewire({ apiKey: process.env.CODEWIRE_API_KEY })`), while preserving warnings when credentials genuinely differ.
- Eliminated `ERR_PACKAGE_PATH_NOT_EXPORTED` and `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING` errors by shipping compiled ESM/CJS outputs with zero raw `.ts` files in `node_modules`.

## 0.1.1

- Initial public TypeScript SDK release with `client.environments`, Connect-RPC transports, presets, secrets, credentials, access profiles, network policies, audit, and mesh clients.

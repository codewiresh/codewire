# Changelog

All notable changes to `@codewire/sdk` are documented here.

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

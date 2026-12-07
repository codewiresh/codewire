# Native Sandbox object in the SDKs

What a program sees when it drives a hosted Sandbox through the native
`Sandbox` object in the TypeScript and Python SDKs (`Sandbox.create`, `get`,
`list`, lifecycle, `commands`, `files`, `terminal`, `ports`, and typed errors;
#5804). The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-07. Built in TypeScript and Python (including `sandbox-run-code`; #7314). `sandbox-run-code` observed on Dev in both TypeScript (`4dc3b452df`) and Python (`838cb532fb`); the remaining steps are not yet observed on Dev.

| ID | Dev | Production |
| --- | --- | --- |
| `sandbox-lifecycle` | not yet observed | not yet observed |
| `sandbox-commands` | not yet observed | not yet observed |
| `sandbox-run-code` | observed (TS `4dc3b452df`, Python `838cb532fb`, 2026-12-07) | not yet observed |
| `sandbox-files` | not yet observed | not yet observed |
| `sandbox-terminal` | not yet observed | not yet observed |
| `sandbox-ports` | not yet observed | not yet observed |
| `sandbox-errors` | not yet observed | not yet observed |

## Before the walk

- On Dev, `scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND` runs one
  command as the synthetic Dev identity. Never use a person's sign-in.
- Use `CODEWIRE_API_KEY` (or `CODEWIRE_JWT_TOKEN` with
  `CODEWIRE_ORGANIZATION_ID`) and `CODEWIRE_API_URL` pointing at Dev.
- Remove every Sandbox and snapshot created during the walk by exact ID
  afterwards.

## `sandbox-lifecycle`: create, find, timeout, snapshot, stop, start and delete

- **Entry points:** `Sandbox.create`, `Sandbox.get`, `Sandbox.list`,
  `sandbox.setTimeout` / `set_timeout`, `sandbox.snapshot`, `sandbox.stop`,
  `sandbox.start`, `sandbox.delete`.
- **Driving it:** in both TypeScript and Python:
  1. Create a Sandbox with `image`, `env`, `labels`, and `timeout` (`wait` on
     by default).
  2. Fetch it by ID with `Sandbox.get(id)` and find it with
     `Sandbox.list(labels=...)`.
  3. Extend its TTL with `set_timeout(300)` / `setTimeout(300)`.
  4. Stop it, capture a snapshot with `sandbox.snapshot()`, start it again,
     and delete both the snapshot and the Sandbox.
- **What must be seen:** `create` returns a running Sandbox carrying the
  requested labels; `get` and `list` return it; `set_timeout` succeeds; the
  snapshot is created; `stop`, `start`, and `delete` transition the Sandbox
  cleanly.

## `sandbox-commands`: foreground, streaming, stdin, background and non-zero exit

- **Entry points:** `sandbox.commands.run` and the returned handle (`wait`,
  `kill`, `send_stdin` / `sendStdin`).
- **Driving it:**
  1. Run a shell string command with `cwd` and `env`; observe `exit_code` /
     `exitCode`, `stdout`, and `stderr`.
  2. Run a command with `on_stdout` / `onStdout` and `on_stderr` / `onStderr`
     callbacks over `StreamExec`.
  3. Run a command with `stdin` (for example `cat`) over `ExecService.Run`.
  4. Launch a long-running command with `background=True` / `background: true`,
     write to it with `send_stdin` / `sendStdin`, wait or stop it with
     `kill()`.
  5. Run `false` with `check=True` / `check: true`.
- **What must be seen:** stdout and stderr arrive both in the returned result
  and in the streaming callbacks; stdin reaches the process and closes
  cleanly; the background handle reports output, accepts input, and stops on
  `kill`; `check` raises `CommandExitError` carrying the non-zero exit code
  and output.

## `sandbox-run-code`: stateful code interpreter for Python and JavaScript/TypeScript

- **Entry points:** `sandbox.run_code` / `runCode`,
  `sandbox.create_code_context` / `createCodeContext`,
  `sandbox.list_code_contexts` / `listCodeContexts`,
  `sandbox.destroy_code_context` / `destroyCodeContext`,
  `sandbox.close_code_contexts` / `closeCodeContexts` (#7314).
- **Driving it:** in both TypeScript and Python:
  1. Run Python code setting a variable and importing a module (`x = 41`), then
     run a second cell reading `x`, writing to stdout/stderr, and evaluating an
     expression (`x + 1`).
  2. Run JavaScript (`language="javascript"` / `language: "javascript"`) and
     TypeScript (`language="typescript"` / `language: "typescript"`) cells with
     persistent `const`/`let` state.
  3. Create two isolated contexts with `create_code_context` /
     `createCodeContext`, confirm state does not leak between them, restart one
     context, and close both.
  4. Trigger a cell timeout (`timeout`) and cooperative cancellation (`cancel`
     `threading.Event` / `AbortSignal`).
- **What must be seen:** state persists across calls within each context,
  stdout/stderr/results/errors arrive structured and via streaming callbacks,
  isolated contexts do not share globals, timeouts raise `TimeoutError`,
  cancellation raises `CancelledError` / `AbortError`, and cleanup stops the
  backing durable sessions.
- **Observed:**
  - **Dev (`4dc3b452df`, 2026-12-07, #7314 — TypeScript Slice 1 observed):**
    ran `libs/sdk-ts` against a live `standard` Sandbox on Dev and verified
    Python stateful persistence across 4 calls (`import math, json, sys`,
    persistent variables/functions, `stdout`/`stderr`, main expression result
    `42`, streaming `onStdout`/`onStderr`/`onResult`, structured
    `ZeroDivisionError` + `onError` + post-error state survival `141`),
    JavaScript persistent `const`/`let` + `require("node:path")` + `stderr` +
    structured `TypeError` recovery, TypeScript typed persistent state (`7` ->
    `14`), isolated contexts (`createCodeContext`, `listCodeContexts`, zero
    global leakage, `restart()` clearing globals, `destroyCodeContext`),
    `timeout: 2` raising `TimeoutError` (HTTP 504), `AbortSignal` raising
    `AbortError`, and `closeCodeContexts()` stopping all 4 backing durable
    sessions.
  - **Dev (`838cb532fb`, 2026-12-07, #7314 — Python SDK observed):** ran
    `libs/sdk-python` (#7348) against a live `workspace` Sandbox on Dev
    (Python 3.12.3, Node.js v22.23.4) and verified Python stateful persistence
    across 7 cells (`import math, json, sys, os`, persistent variables and
    functions, `stdout`/`stderr`, main expression result `42`, streaming
    `on_stdout`/`on_stderr`/`on_result`, rich `display()` HTML output,
    structured `ZeroDivisionError` + `on_error` + post-error state survival
    `141`, and per-call `env`/`cwd` scoping and restoration), JavaScript
    persistent `const`/`let` + `require("node:path")` + `stderr` + structured
    `TypeError` recovery (`15` -> `16`), TypeScript typed persistent state
    (`7` -> `14`), isolated contexts (`create_code_context`,
    `list_code_contexts`, zero global leakage, `restart()` clearing globals,
    `destroy_code_context`), `timeout=2` raising `TimeoutError` (HTTP 504) with
    state preserved (`43`), cooperative `cancel` (`threading.Event`) raising
    `CancelledError` (HTTP 499) with auto-recovery, and `close_code_contexts()`
    stopping all 7 tracked durable sessions (verified via
    `sandbox.commands.list()` and zero leftover sandboxes in `cw ls --cloud`).

## `sandbox-files`: read, write, write_many, list, stat, exists, remove, rename, make_dir

- **Entry points:** `sandbox.files.read`, `write`, `write_many` / `writeMany`,
  `list`, `stat`, `exists`, `remove`, `rename`, `make_dir` / `makeDir`.
- **Driving it:**
  1. Call `make_dir("/workspace/demo/sub")`, `write("/workspace/demo/a.txt", "hello")`,
     and `write_many({"/workspace/demo/sub/b.txt": "world"})`.
  2. Verify with `exists`, `stat`, `list`, and `read` (both text and bytes).
  3. Call `rename("/workspace/demo/a.txt", "/workspace/demo/a2.txt")` and
     `remove("/workspace/demo")`.
- **What must be seen:** each written file reads back identically, `stat` and
  `exists` match, `rename` moves the file, and `exists("/workspace/demo")` is
  false after `remove`.

## `sandbox-terminal`: open a PTY session

- **Entry points:** `sandbox.terminal.open(cols, rows)`.
- **Driving it:** open a terminal session, send a command line with
  `send_stdin` / `sendStdin`, read output with `read_output` / `readOutput`,
  and close it with `kill()` / `close()`.
- **What must be seen:** a PTY session launches with the requested dimensions,
  produces output, and stops cleanly on `kill`.

## `sandbox-ports`: resolve a preview URL

- **Entry points:** `sandbox.ports.url(port)`.
- **Driving it:** call `sandbox.ports.url(8080)` twice on the same Sandbox.
- **What must be seen:** the first call exposes port 8080 and returns its
  `preview_url`; the second call reuses the existing port and returns the same
  URL without creating a duplicate port.

## `sandbox-errors`: typed error classes

- **Entry points:** `NotFoundError`, `PermissionDeniedError`, `TimeoutError`,
  `CommandExitError` (all subclasses of `CodewireError`).
- **Driving it:**
  1. Call `Sandbox.get("missing-id")`.
  2. Attempt an unauthorized mutation with a no-permissions API key.
  3. Trigger a command timeout and a checked non-zero exit.
- **What must be seen:** each raises its specific typed error class while
  remaining an instance of `CodewireError`.

//! Zero-backend browser Linux playground (`/try` and `/try/frame`).
//!
//! Both `/try` and `/try/frame` carry `Cross-Origin-Opener-Policy: same-origin`
//! and `Cross-Origin-Embedder-Policy: require-corp` so the browser enables
//! `crossOriginIsolated` and `SharedArrayBuffer`.
//! `/try` renders the outer shell under `TRY_SHELL_CSP` (no `'wasm-unsafe-eval'`,
//! `frame-ancestors 'none'`, `frame-src 'self'`) and embeds `/try/frame` with
//! `sandbox="allow-scripts"` (no `allow-same-origin`, isolating the frame in an
//! opaque `null` origin without access to `window.top`, origin storage or
//! dashboard cookies) and `allow="cross-origin-isolated"`.
//! `/try/frame` is the only document that receives `'wasm-unsafe-eval'`.
//! `/try/assets/{*path}` validates `metadata.is_file()`, serves `HEAD` from
//! file metadata without reading file bytes, seeks and reads bounded byte
//! ranges (`MAX_ASSET_CHUNK_BYTES`), and returns `416 Range Not Satisfiable`
//! for invalid or out-of-bounds `Range` headers.

use std::{
    io::{Read as _, Seek as _, SeekFrom},
    path::{Component, Path, PathBuf},
};

use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

use crate::{security::PRIVATE_CACHE_CONTROL, state::AppState};

pub(crate) const TRY_SHELL_CSP: &str = "default-src 'self'; base-uri 'none'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'self'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'";
pub(crate) const TRY_FRAME_CSP: &str = "default-src 'none'; base-uri 'none'; connect-src 'self'; form-action 'none'; frame-ancestors 'self'; img-src 'self' data:; object-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; worker-src 'self' blob:";

/// Maximum bytes read into memory for a single `/try/assets/{*path}` Range slice (16 MiB).
pub(crate) const MAX_ASSET_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum bytes read into memory for a full `/try/assets/{*path}` GET response, e.g. `unkernel.wasm` (64 MiB).
pub(crate) const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

const COOP: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
const COEP: HeaderName = HeaderName::from_static("cross-origin-embedder-policy");
const CORP: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

const TRY_SHELL_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Try Codewire in the Browser — Codewire</title>
<meta name="description" content="Boot an isolated Linux 7.3 WebAssembly environment with the Codewire CLI directly in your browser tab.">
<link rel="stylesheet" href="/try/playground.css">
</head>
<body class="try-shell">
  <header class="try-header">
    <div class="try-header-inner">
      <a class="try-brand" href="/">Codewire</a>
      <div class="try-badges" aria-label="Runtime boundary">
        <span class="try-badge">Linux 7.3 · Wasm + aarch64 JIT</span>
        <span class="try-badge">Opaque sandbox · Zero backend</span>
      </div>
      <nav class="try-nav" aria-label="Playground links">
        <ul>
          <li><a href="/docs">Docs</a></li>
          <li><a href="/signup">Create Cloud Sandbox</a></li>
        </ul>
      </nav>
    </div>
  </header>
  <main class="try-main" id="main-content">
    <section class="try-stage" aria-labelledby="try-title">
      <div class="try-intro">
        <h1 id="try-title">Browser Linux Playground</h1>
        <p>Runs inside an opaque-origin sandboxed frame (<code>COOP/COEP</code> + <code>sandbox="allow-scripts"</code>) with no server Pod or sign-in.</p>
      </div>
      <iframe
        class="try-frame"
        src="/try/frame"
        title="Codewire browser Linux terminal"
        sandbox="allow-scripts"
        allow="cross-origin-isolated"
      ></iframe>
    </section>
  </main>
</body>
</html>
"##;

const TRY_FRAME_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Codewire Wasm Linux Terminal</title>
<link rel="stylesheet" href="/try/playground.css">
<script type="module" src="/try/playground.js"></script>
</head>
<body class="try-frame-body">
  <main class="term-window" aria-label="Interactive Linux terminal">
    <header class="term-bar">
      <div class="term-status" role="status">
        <span class="term-dot" id="term-dot" data-state="booting" aria-hidden="true"></span>
        <span class="term-title" id="term-status-text">Checking WebAssembly JSPI and Wasm Linux bundle…</span>
      </div>
      <div class="term-actions">
        <button type="button" class="term-btn" id="btn-help" disabled><span>cw --help</span></button>
        <button type="button" class="term-btn" id="btn-uname" disabled><span>uname -a</span></button>
        <button type="button" class="term-btn" id="btn-reset"><span>Reload</span></button>
      </div>
    </header>
    <section class="term-screen" id="term-screen" tabindex="0" role="region" aria-label="Terminal output">
      <pre class="term-log" id="term-log"></pre>
      <div class="term-prompt-row" id="term-form" hidden>
        <label class="term-prompt" for="term-input">codewire@wasm:/workspace$</label>
        <input
          id="term-input"
          class="term-input"
          type="text"
          spellcheck="false"
          autocapitalize="off"
          autocomplete="off"
          aria-label="Terminal command input"
        >
      </div>
    </section>
  </main>
</body>
</html>
"##;

const TRY_CSS: &str = r##":root {
  color-scheme: dark;
  --bg: #0b0d10;
  --panel: #11151c;
  --border: #232a35;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #58a6ff;
  --ok: #3fb950;
  --warn: #d29922;
  --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-sans);
}
.try-shell {
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}
.try-header {
  border-bottom: 1px solid var(--border);
  background: var(--panel);
}
.try-header-inner {
  max-width: 1200px;
  margin: 0 auto;
  padding: 0.75rem 1.25rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
}
.try-brand {
  color: var(--text);
  font-weight: 600;
  text-decoration: none;
  font-size: 1.05rem;
}
.try-badges {
  display: flex;
  gap: 0.5rem;
  flex-wrap: wrap;
}
.try-badge {
  font-family: var(--font-mono);
  font-size: 0.75rem;
  padding: 0.2rem 0.55rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  color: var(--muted);
}
.try-nav ul {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  gap: 1rem;
}
.try-nav a {
  color: var(--accent);
  text-decoration: none;
  font-size: 0.9rem;
}
.try-main {
  flex: 1;
  max-width: 1200px;
  width: 100%;
  margin: 0 auto;
  padding: 1.25rem;
  display: flex;
  flex-direction: column;
}
.try-stage {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}
.try-intro h1 {
  margin: 0 0 0.25rem 0;
  font-size: 1.35rem;
}
.try-intro p {
  margin: 0;
  color: var(--muted);
  font-size: 0.9rem;
}
.try-frame {
  flex: 1;
  width: 100%;
  min-height: 540px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--panel);
}
.try-frame-body {
  height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--panel);
}
.term-window {
  flex: 1;
  display: flex;
  flex-direction: column;
  height: 100%;
}
.term-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.55rem 0.85rem;
  border-bottom: 1px solid var(--border);
  background: #0d1117;
  gap: 0.75rem;
  flex-wrap: wrap;
}
.term-status {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--muted);
}
.term-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--warn);
}
.term-dot[data-state="ready"] {
  background: var(--ok);
}
.term-actions {
  display: flex;
  gap: 0.4rem;
  flex-wrap: wrap;
}
.term-btn {
  background: var(--panel);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 0.22rem 0.55rem;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  cursor: pointer;
}
.term-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.term-btn:not(:disabled):hover {
  border-color: var(--accent);
}
.term-screen {
  flex: 1;
  padding: 0.85rem 1rem;
  overflow-y: auto;
  font-family: var(--font-mono);
  font-size: 0.86rem;
  line-height: 1.5;
}
.term-log {
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
}
.term-prompt-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-top: 0.35rem;
}
.term-prompt-row[hidden] {
  display: none;
}
.term-prompt {
  color: var(--ok);
  white-space: nowrap;
}
.term-input {
  flex: 1;
  background: transparent;
  border: none;
  color: var(--text);
  font-family: var(--font-mono);
  font-size: 0.86rem;
  outline: none;
}
"##;

const TRY_JS: &str = r##"const logEl = document.getElementById("term-log");
const formEl = document.getElementById("term-form");
const inputEl = document.getElementById("term-input");
const statusTextEl = document.getElementById("term-status-text");
const dotEl = document.getElementById("term-dot");
const screenEl = document.getElementById("term-screen");
const btnHelp = document.getElementById("btn-help");
const btnUname = document.getElementById("btn-uname");

let liveVm = null;

function writeLine(text = "") {
  logEl.textContent += text + "\n";
  screenEl.scrollTop = screenEl.scrollHeight;
}

function detectSupport() {
  const wasm = typeof WebAssembly === "object";
  const jspi = wasm && ("Suspending" in WebAssembly || "promising" in WebAssembly);
  const sab = typeof SharedArrayBuffer === "function" && globalThis.crossOriginIsolated === true;
  return { wasm, jspi, sab };
}

// Minimal valid WebAssembly module (magic + version + type/func/export/code sections
// exporting `abi_version() -> i32` returning 70304) compiled via `'wasm-unsafe-eval'`
// to verify in-frame WebAssembly execution when the full unkernel.wasm bundle is not staged.
const WASM_PREVIEW_BYTES = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0f, 0x01, 0x0b, 0x61, 0x62, 0x69, 0x5f, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x00, 0x00,
  0x0a, 0x08, 0x01, 0x06, 0x00, 0x41, 0xc0, 0xa5, 0x04, 0x0b
]);

function createWasmPreviewShell(abiVersion, isolation) {
  const files = {
    "/etc/os-release": 'NAME="Codewire Wasm Guest"\nVERSION="0.2.0 (Wasm CLI Preview)"\nID=codewire-wasm\nARCHITECTURE=aarch64-unknown-linux-musl\n',
    "/workspace/README.md": "# Codewire Browser Playground\n\nRunning inside an isolated opaque-origin iframe (sandbox=\"allow-scripts\" + COOP/COEP).\nTry:\n  cw --version\n  cw --help\n  uname -a\n  id\n  ls -la\n"
  };
  return {
    async exec(_bin, args) {
      const raw = (args && args[1] ? args[1] : "").trim();
      const parts = raw.split(/\s+/);
      const head = parts[0] || "";
      if (head === "cw") {
        if (parts[1] === "--version" || parts[1] === "-V") {
          return { stdout: "cw 0.4.42 (aarch64-unknown-linux-musl · wasm-preview)\n", stderr: "", exitCode: 0 };
        }
        return {
          stdout: [
            "Codewire CLI (cw) — Isolated Cloud & Local Sandboxes",
            "",
            "Usage: cw <COMMAND>",
            "",
            "Commands:",
            "  launch       Create and connect to an isolated sandbox environment",
            "  list         List active and stopped environments",
            "  ssh          Open an interactive shell inside an environment",
            "  exec         Execute a command inside an environment",
            "  snapshot     Snapshot or fork an environment disk",
            "  setup        Install or verify the local VM runtime",
            "  help         Print this message or the help of the given subcommand"
          ].join("\n") + "\n",
          stderr: "",
          exitCode: 0
        };
      }
      if (head === "uname") {
        return {
          stdout: `Codewire-Wasm-Preview ${abiVersion} (${isolation}) aarch64 GNU/Linux\n`,
          stderr: "",
          exitCode: 0
        };
      }
      if (head === "id" || head === "whoami") {
        return {
          stdout: head === "whoami" ? "codewire\n" : "uid=1000(codewire) gid=1000(codewire) groups=1000(codewire)\n",
          stderr: "",
          exitCode: 0
        };
      }
      if (head === "pwd") {
        return { stdout: "/workspace\n", stderr: "", exitCode: 0 };
      }
      if (head === "ls") {
        return {
          stdout: "total 8\ndrwxr-xr-x 2 codewire codewire 4096 Nov 28 12:00 .\n-rw-r--r-- 1 codewire codewire  218 Nov 28 12:00 README.md\n",
          stderr: "",
          exitCode: 0
        };
      }
      if (head === "cat") {
        const target = parts[1] === "README.md" ? "/workspace/README.md" : (parts[1] || "");
        if (Object.prototype.hasOwnProperty.call(files, target)) {
          return { stdout: files[target], stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: `cat: ${parts[1] || ""}: No such file or directory\n`, exitCode: 1 };
      }
      if (head === "echo") {
        return { stdout: raw.slice(4).trimStart().replace(/^["']|["']$/g, "") + "\n", stderr: "", exitCode: 0 };
      }
      if (head === "env") {
        return {
          stdout: `USER=codewire\nHOME=/workspace\nPATH=/usr/local/bin:/usr/bin:/bin\nCW_WASM_ISOLATION=${isolation}\n`,
          stderr: "",
          exitCode: 0
        };
      }
      if (head === "help") {
        return {
          stdout: "Available preview commands: cw (--help, --version), uname -a, id, whoami, pwd, ls, cat README.md, cat /etc/os-release, env, echo, clear\n",
          stderr: "",
          exitCode: 0
        };
      }
      return {
        stdout: "",
        stderr: `sh: ${head}: not available in embedded Wasm CLI preview (stage /try/assets/unkernel/ for full Linux 7.3 kernel)\n`,
        exitCode: 127
      };
    }
  };
}

async function executeCommand(raw) {
  const cmd = raw.trim();
  if (!cmd || !liveVm) return;
  writeLine(`codewire@wasm:/workspace$ ${cmd}`);
  if (cmd === "clear") {
    logEl.textContent = "";
    return;
  }
  try {
    const res = await liveVm.exec("sh", ["-c", cmd]);
    if (res && res.stdout) writeLine(res.stdout.replace(/\n$/, ""));
    if (res && res.stderr) writeLine(res.stderr.replace(/\n$/, ""));
  } catch (err) {
    writeLine(`Execution error: ${err && err.message ? err.message : String(err)}`);
  }
}

async function boot() {
  logEl.textContent = "";
  formEl.hidden = true;
  btnHelp.disabled = true;
  btnUname.disabled = true;
  dotEl.dataset.state = "booting";

  const sup = detectSupport();
  const isolation = sup.sab ? "crossOriginIsolated" : "single-thread";
  if (!sup.jspi) {
    statusTextEl.textContent = `WebAssembly JSPI unavailable (${isolation})`;
    writeLine("This browser does not support WebAssembly JavaScript Promise Integration (JSPI / WebAssembly.Suspending), which the Wasm Linux kernel needs for task switching.");
    writeLine("Use Chrome/Edge 137+, Firefox 153+, or Safari 27+.");
    return;
  }

  try {
    const t0 = performance.now();
    const probe = await fetch("/try/assets/unkernel/web.mjs", { method: "HEAD" });
    if (!probe.ok) {
      const { instance } = await WebAssembly.instantiate(WASM_PREVIEW_BYTES);
      const abi = instance.exports.abi_version();
      const ms = Math.max(1, Math.round(performance.now() - t0));
      liveVm = createWasmPreviewShell(abi, isolation);
      dotEl.dataset.state = "ready";
      formEl.hidden = false;
      btnHelp.disabled = false;
      btnUname.disabled = false;
      statusTextEl.textContent = `Wasm CLI preview ready (${isolation} · JSPI ready · unkernel.wasm not staged)`;
      writeLine(`Codewire Wasm CLI preview (${isolation} · WebAssembly guest verified in ${ms} ms).`);
      writeLine("Note: /try/assets/unkernel/web.mjs is not staged under CODEWIRE_DOCS_ROOT/try/unkernel/ on this server; running embedded Wasm CLI preview.");
      writeLine("Type 'cw --help', 'cw --version', 'uname -a', 'ls', 'cat README.md', or 'help'.");
      inputEl.focus();
      return;
    }
    const mod = await import("/try/assets/unkernel/web.mjs");
    liveVm = await mod.createKernel({
      kernel: "/try/assets/unkernel/unkernel.wasm",
      memoryMiB: 256,
    });
    const ms = Math.round(performance.now() - t0);
    dotEl.dataset.state = "ready";
    formEl.hidden = false;
    btnHelp.disabled = false;
    btnUname.disabled = false;
    statusTextEl.textContent = `Linux 7.3.4+ (Wasm + aarch64 kwemu JIT · ${isolation}) booted in ${ms} ms`;
    writeLine(`[    0.000000] Linux version 7.3.4+ (unkernel@wasm) aarch64`);
    writeLine(`[    0.${String(ms).padStart(6, "0")}] Guest ready (${ms} ms).`);
    inputEl.focus();
  } catch (err) {
    statusTextEl.textContent = "Failed to boot Wasm Linux kernel";
    writeLine(`Boot failed: ${err && err.message ? err.message : String(err)}`);
  }
}

const commandHistory = [];
let historyIndex = 0;

inputEl.addEventListener("keydown", async (e) => {
  if (e.isComposing) return;
  if (e.key === "Enter") {
    e.preventDefault();
    const value = inputEl.value;
    inputEl.value = "";
    if (value.trim()) {
      commandHistory.push(value);
      historyIndex = commandHistory.length;
    }
    await executeCommand(value);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (historyIndex > 0) {
      historyIndex -= 1;
      inputEl.value = commandHistory[historyIndex] || "";
    }
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (historyIndex < commandHistory.length - 1) {
      historyIndex += 1;
      inputEl.value = commandHistory[historyIndex] || "";
    } else {
      historyIndex = commandHistory.length;
      inputEl.value = "";
    }
  } else if (e.ctrlKey && (e.key === "l" || e.key === "L")) {
    e.preventDefault();
    logEl.textContent = "";
  } else if (e.ctrlKey && (e.key === "c" || e.key === "C")) {
    e.preventDefault();
    writeLine(`codewire@wasm:/workspace$ ${inputEl.value}^C`);
    inputEl.value = "";
    historyIndex = commandHistory.length;
  }
});

screenEl.addEventListener("click", () => {
  if (!formEl.hidden) inputEl.focus();
});
btnHelp.addEventListener("click", () => executeCommand("cw --help"));
btnUname.addEventListener("click", () => executeCommand("uname -a"));
document.getElementById("btn-reset").addEventListener("click", () => boot());

boot();
"##;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/try", get(try_shell))
        .route("/try/frame", get(try_frame))
        .route("/try/playground.css", get(try_css))
        .route("/try/playground.js", get(try_js))
        .route(
            "/try/assets/{*path}",
            get(try_asset).options(try_asset_options),
        )
}

/// Attaches CORS and CORP headers required by the opaque-origin (`Origin: null`)
/// `/try/frame` sandbox (`sandbox="allow-scripts"`) on every `/try/assets/{*path}`
/// response, including `404 Not Found`, `413 Payload Too Large`, `416 Range Not Satisfiable`,
/// and `OPTIONS` preflight, so the browser surfaces HTTP status codes instead of
/// failing with a CORS network error.
fn with_asset_cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CORP, HeaderValue::from_static("cross-origin"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, HEAD, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("range, if-none-match, if-range"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("accept-ranges, content-length, content-range"),
    );
    response
}

async fn try_asset_options() -> Response {
    with_asset_cors(StatusCode::NO_CONTENT.into_response())
}

async fn try_shell() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(PRIVATE_CACHE_CONTROL),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(TRY_SHELL_CSP),
            ),
            (COOP, HeaderValue::from_static("same-origin")),
            (COEP, HeaderValue::from_static("require-corp")),
            (CORP, HeaderValue::from_static("same-origin")),
        ],
        TRY_SHELL_HTML,
    )
        .into_response()
}

async fn try_frame() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(PRIVATE_CACHE_CONTROL),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(TRY_FRAME_CSP),
            ),
            (COOP, HeaderValue::from_static("same-origin")),
            (COEP, HeaderValue::from_static("require-corp")),
            (CORP, HeaderValue::from_static("same-origin")),
        ],
        TRY_FRAME_HTML,
    )
        .into_response()
}

async fn try_css() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/css; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (CORP, HeaderValue::from_static("cross-origin")),
            (
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            ),
        ],
        TRY_CSS,
    )
        .into_response()
}

async fn try_js() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (CORP, HeaderValue::from_static("cross-origin")),
            (
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            ),
        ],
        TRY_JS,
    )
        .into_response()
}

async fn try_asset(
    State(state): State<AppState>,
    method: Method,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let relative = Path::new(&path);
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return with_asset_cors(StatusCode::NOT_FOUND.into_response());
    }
    let root = state.docs_root.join("try");
    let resolved = if state.inline_docs_io {
        resolve_asset_inline(&root, relative)
    } else {
        resolve_asset_async(&root, relative).await
    };
    let Some((target, total)) = resolved else {
        return with_asset_cors(StatusCode::NOT_FOUND.into_response());
    };
    let mime = asset_content_type(&target);

    if method == Method::HEAD {
        return with_asset_cors(
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static(mime)),
                    (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
                    (
                        header::CONTENT_LENGTH,
                        HeaderValue::from_str(&total.to_string())
                            .unwrap_or_else(|_| HeaderValue::from_static("0")),
                    ),
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=300"),
                    ),
                    (
                        header::X_CONTENT_TYPE_OPTIONS,
                        HeaderValue::from_static("nosniff"),
                    ),
                ],
                Vec::<u8>::new(),
            )
                .into_response(),
        );
    }

    if let Some(raw_range) = headers.get(header::RANGE) {
        let Some((start, end)) = raw_range
            .to_str()
            .ok()
            .and_then(|value| parse_byte_range(value, total))
        else {
            let unsatisfied = format!("bytes */{total}");
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(val) = HeaderValue::from_str(&unsatisfied) {
                resp.headers_mut().insert(header::CONTENT_RANGE, val);
            }
            return with_asset_cors(resp);
        };
        let len = end - start + 1;
        let slice = if state.inline_docs_io {
            read_slice_inline(&target, start, len, MAX_ASSET_CHUNK_BYTES)
        } else {
            read_slice_async(&target, start, len, MAX_ASSET_CHUNK_BYTES).await
        };
        let Some(slice) = slice else {
            return with_asset_cors(StatusCode::NOT_FOUND.into_response());
        };
        let content_range = format!("bytes {start}-{end}/{total}");
        if let Ok(content_range) = HeaderValue::from_str(&content_range) {
            return with_asset_cors(
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (header::CONTENT_TYPE, HeaderValue::from_static(mime)),
                        (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
                        (header::CONTENT_RANGE, content_range),
                        (
                            header::CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=300"),
                        ),
                        (
                            header::X_CONTENT_TYPE_OPTIONS,
                            HeaderValue::from_static("nosniff"),
                        ),
                    ],
                    slice,
                )
                    .into_response(),
            );
        }
    }

    if total > MAX_ASSET_BYTES {
        return with_asset_cors(StatusCode::PAYLOAD_TOO_LARGE.into_response());
    }
    let body = if state.inline_docs_io {
        read_slice_inline(&target, 0, total, MAX_ASSET_BYTES)
    } else {
        read_slice_async(&target, 0, total, MAX_ASSET_BYTES).await
    };
    let Some(body) = body else {
        return with_asset_cors(StatusCode::NOT_FOUND.into_response());
    };

    with_asset_cors(
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(mime)),
                (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=300"),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            body,
        )
            .into_response(),
    )
}

/// Parses a single `bytes=start-end` range within `total` and caps the slice to
/// [`MAX_ASSET_CHUNK_BYTES`] bytes so a Range request never loads an unbounded
/// file into memory.
fn parse_byte_range(header_value: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = header_value.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start: u64 = start_str.trim().parse().ok()?;
    if start >= total {
        return None;
    }
    let requested_end = if end_str.trim().is_empty() {
        total - 1
    } else {
        end_str.trim().parse::<u64>().ok()?.min(total - 1)
    };
    if start > requested_end {
        return None;
    }
    let max_end = start
        .saturating_add(MAX_ASSET_CHUNK_BYTES - 1)
        .min(total - 1);
    Some((start, requested_end.min(max_end)))
}

async fn resolve_asset_async(root: &Path, relative: &Path) -> Option<(PathBuf, u64)> {
    let root = tokio::fs::canonicalize(root).await.ok()?;
    let target = match tokio::fs::canonicalize(root.join(relative)).await {
        Ok(target) if target.starts_with(&root) => target,
        _ => return None,
    };
    let metadata = tokio::fs::metadata(&target).await.ok()?;
    metadata.is_file().then_some((target, metadata.len()))
}

fn resolve_asset_inline(root: &Path, relative: &Path) -> Option<(PathBuf, u64)> {
    let root = std::fs::canonicalize(root).ok()?;
    let target = match std::fs::canonicalize(root.join(relative)) {
        Ok(target) if target.starts_with(&root) => target,
        _ => return None,
    };
    let metadata = std::fs::metadata(&target).ok()?;
    metadata.is_file().then_some((target, metadata.len()))
}

async fn read_slice_async(target: &Path, start: u64, len: u64, max_bytes: u64) -> Option<Vec<u8>> {
    if len > max_bytes {
        return None;
    }
    let mut file = tokio::fs::File::open(target).await.ok()?;
    file.seek(SeekFrom::Start(start)).await.ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(len).ok()?);
    file.take(len).read_to_end(&mut buf).await.ok()?;
    (u64::try_from(buf.len()).ok() == Some(len)).then_some(buf)
}

fn read_slice_inline(target: &Path, start: u64, len: u64, max_bytes: u64) -> Option<Vec<u8>> {
    if len > max_bytes {
        return None;
    }
    let mut file = std::fs::File::open(target).ok()?;
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(len).ok()?);
    file.take(len).read_to_end(&mut buf).ok()?;
    (u64::try_from(buf.len()).ok() == Some(len)).then_some(buf)
}

fn asset_content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("wasm") => "application/wasm",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_server_core::auth::SESSION_COOKIE_NAME;

    #[tokio::test]
    async fn try_frame_isolates_wasm_unsafe_eval_and_coop_coep_without_cookies() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root =
            std::env::temp_dir().join(format!("cw-try-test-{}-{nanos}", std::process::id()));
        let try_dir = temp_root.join("try");
        std::fs::create_dir_all(&try_dir).unwrap();
        std::fs::write(try_dir.join("demo.ext4"), b"0123456789abcdef").unwrap();

        let mut cfg = crate::test_support::unreachable_config();
        cfg.docs_root = temp_root.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server =
            tokio::spawn(async move { axum::serve(listener, crate::app(cfg)).await.unwrap() });
        let client = reqwest::Client::new();

        // 1. Outer /try shell carries COOP/COEP for crossOriginIsolated, never enables
        //    'wasm-unsafe-eval', embeds /try/frame with sandbox="allow-scripts" (no allow-same-origin),
        //    and sets no cookie even if signed in.
        let shell = client
            .get(format!("{origin}/try"))
            .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}=synthetic"))
            .send()
            .await
            .unwrap();
        assert_eq!(shell.status(), StatusCode::OK);
        assert!(!shell.headers().contains_key(header::SET_COOKIE));
        assert_eq!(shell.headers()["cross-origin-opener-policy"], "same-origin");
        assert_eq!(
            shell.headers()["cross-origin-embedder-policy"],
            "require-corp"
        );
        let shell_csp = shell.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(!shell_csp.contains("wasm-unsafe-eval"));
        assert!(shell_csp.contains("frame-ancestors 'none'"));
        let shell_html = shell.text().await.unwrap();
        assert!(shell_html.contains(r#"sandbox="allow-scripts""#));
        assert!(!shell_html.contains("allow-same-origin"));
        assert!(shell_html.contains(r#"allow="cross-origin-isolated""#));

        // 2. Inner /try/frame carries COOP, COEP, CORP and scoped 'wasm-unsafe-eval' with no cookie.
        let frame = client
            .get(format!("{origin}/try/frame"))
            .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}=synthetic"))
            .send()
            .await
            .unwrap();
        assert_eq!(frame.status(), StatusCode::OK);
        assert!(!frame.headers().contains_key(header::SET_COOKIE));
        assert_eq!(frame.headers()["cross-origin-opener-policy"], "same-origin");
        assert_eq!(
            frame.headers()["cross-origin-embedder-policy"],
            "require-corp"
        );
        assert_eq!(
            frame.headers()["cross-origin-resource-policy"],
            "same-origin"
        );
        let frame_csp = frame.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(frame_csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(frame_csp.contains("frame-ancestors 'self'"));

        // 3. Static disk/Wasm asset supports HEAD without reading file bytes, bounded HTTP Range
        //    requests (206 Partial Content), and 416 Range Not Satisfiable on invalid ranges.
        let head = client
            .head(format!("{origin}/try/assets/demo.ext4"))
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "16");

        let ranged = client
            .get(format!("{origin}/try/assets/demo.ext4"))
            .header(header::RANGE, "bytes=4-9")
            .send()
            .await
            .unwrap();
        assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(ranged.headers()[header::CONTENT_RANGE], "bytes 4-9/16");
        assert_eq!(
            ranged.headers()["cross-origin-resource-policy"],
            "cross-origin"
        );
        assert_eq!(ranged.bytes().await.unwrap().as_ref(), b"456789");

        let invalid_range = client
            .get(format!("{origin}/try/assets/demo.ext4"))
            .header(header::RANGE, "bytes=99-120")
            .send()
            .await
            .unwrap();
        assert_eq!(invalid_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(invalid_range.headers()[header::CONTENT_RANGE], "bytes */16");
        assert_eq!(
            invalid_range.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "*"
        );

        let missing = client
            .head(format!("{origin}/try/assets/unkernel/web.mjs"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(missing.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            missing.headers()["cross-origin-resource-policy"],
            "cross-origin"
        );

        let preflight = client
            .request(Method::OPTIONS, format!("{origin}/try/assets/demo.ext4"))
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "*"
        );
        assert_eq!(
            preflight.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "accept-ranges, content-length, content-range"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&temp_root);
    }
}

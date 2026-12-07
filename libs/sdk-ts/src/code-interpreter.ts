import { CodewireError, TimeoutError } from "./types.js";
import type { CommandHandle, SandboxCommands, SandboxSession } from "./sandbox.js";

const STDIN_CHUNK_BYTES = 32 * 1024;
const DEFAULT_EXEC_TIMEOUT_SEC = 60;
const DEFAULT_READY_TIMEOUT_SEC = 30;
const INITIAL_POLL_MS = 20;
const MAX_POLL_MS = 150;
const WORKER_TIMEOUT_GRACE_MS = 2_000;
const STATUS_CHECK_POLL_STRIDE = 4;

const textEncoder = new TextEncoder();

/** Supported language identifiers accepted by `sandbox.runCode` and `createCodeContext`. */
export type CodeLanguage =
  | "python"
  | "py"
  | "javascript"
  | "js"
  | "typescript"
  | "ts";

/** Canonical runtime language name for a stateful `CodeContext`. */
export type NormalizedCodeLanguage = "python" | "javascript" | "typescript";

/** Structured result item emitted by evaluating a cell or calling `display(...)`. */
export interface ExecutionResult {
  readonly isMainResult: boolean;
  readonly text?: string;
  readonly html?: string;
  readonly markdown?: string;
  readonly svg?: string;
  readonly png?: string;
  readonly jpeg?: string;
  readonly json?: unknown;
  readonly extra?: Record<string, unknown>;
}

/** Structured uncaught error reported by executed code. */
export interface ExecutionError {
  readonly name: string;
  readonly value: string;
  readonly traceback: string;
}

/** Captured stdout and stderr chunk arrays for a single execution. */
export interface ExecutionLogs {
  readonly stdout: readonly string[];
  readonly stderr: readonly string[];
}

/** Outcome of a single `sandbox.runCode(...)` or `context.run(...)` call. */
export interface CodeExecution {
  readonly language: NormalizedCodeLanguage;
  readonly contextId: string;
  readonly executionCount: number;
  /** Primary text representation of the main expression result, if any. */
  readonly text?: string;
  /** Combined stdout string (`logs.stdout.join("")`). */
  readonly stdout: string;
  /** Combined stderr string (`logs.stderr.join("")`). */
  readonly stderr: string;
  readonly logs: ExecutionLogs;
  readonly results: readonly ExecutionResult[];
  readonly error?: ExecutionError;
}

/** Options for creating an isolated stateful `CodeContext`. */
export interface CodeContextOptions {
  /** Interpreter runtime language. Defaults to `"python"`. */
  language?: CodeLanguage;
  /** Initial working directory inside the Sandbox. */
  cwd?: string;
  /** Initial environment variables for the persistent interpreter process. */
  env?: Record<string, string>;
  /** Maximum seconds to wait for the interpreter worker to become ready. Defaults to `30`. */
  requestTimeout?: number;
}

/** Options for `sandbox.runCode(...)`. */
export interface RunCodeOptions {
  /** Runtime language. Defaults to `context.language` when `context` is provided, otherwise `"python"`. */
  language?: CodeLanguage;
  /** Explicit persistent context created by `sandbox.createCodeContext(...)`. */
  context?: CodeContext;
  /** Working directory used when lazily creating a default context for this language. */
  cwd?: string;
  /** Temporary environment variable overrides applied for this execution only. */
  env?: Record<string, string>;
  /** Execution timeout in seconds. Defaults to `60`. */
  timeout?: number;
  /** Cooperative cancellation signal. Aborting stops the in-flight execution. */
  signal?: AbortSignal;
  /** Invoked with each UTF-8 stdout chunk as it arrives. */
  onStdout?: (chunk: string) => void;
  /** Invoked with each UTF-8 stderr chunk as it arrives. */
  onStderr?: (chunk: string) => void;
  /** Invoked with each structured `ExecutionResult` as it arrives. */
  onResult?: (result: ExecutionResult) => void;
  /** Invoked if executed user code raises an uncaught error. */
  onError?: (error: ExecutionError) => void;
}

/** Normalize a `CodeLanguage` alias (`py`, `js`, `ts`) to its canonical name. */
export function normalizeCodeLanguage(language: CodeLanguage = "python"): NormalizedCodeLanguage {
  if (typeof language !== "string") {
    throw new Error("codewire: language must be a string");
  }
  switch (language.trim().toLowerCase()) {
    case "python":
    case "py":
      return "python";
    case "javascript":
    case "js":
      return "javascript";
    case "typescript":
    case "ts":
      return "typescript";
    default:
      throw new Error(
        `codewire: unsupported language "${language}" (expected "python", "javascript", or "typescript")`,
      );
  }
}

function validatePositiveNumber(value: number, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`codewire: ${field} must be a positive number`);
  }
  return value;
}

function generateFrameToken(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

function createAbortError(signal: AbortSignal): Error {
  const reason = signal.reason;
  if (reason instanceof Error) {
    return reason;
  }
  const message =
    typeof reason === "string" && reason.length > 0
      ? reason
      : "code execution was aborted";
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function isTerminalSessionState(state: SandboxSession["state"]): boolean {
  return (
    state === "exited" ||
    state === "stopped" ||
    state === "failed" ||
    state === "interrupted"
  );
}

// Persistent Python 3 stateful interpreter worker.
// Reads JSON-line requests from its private stdin handle and emits nonce-framed
// JSON events on its private stdout handle so user code output and input() calls
// cannot interfere with the control channel.
const PYTHON_WORKER_SCRIPT = [
  "import ast, base64, builtins, io, json, os, signal, sys, traceback",
  "_token = os.environ.pop('CW_CODE_INTERPRETER_TOKEN', '')",
  "_fs = '\\x1e__CWCI_' + _token + '__:'",
  "_fe = '\\x1f\\n'",
  "_pin = sys.stdin",
  "_pout = sys.stdout",
  "def _emit(obj):",
  "    _pout.write(_fs + json.dumps(obj, ensure_ascii=True) + _fe)",
  "    _pout.flush()",
  "class _CellTimeout(BaseException):",
  "    pass",
  "class _Writer:",
  "    def __init__(self, name, rid):",
  "        self._n = name",
  "        self._r = rid",
  "        self.encoding = 'utf-8'",
  "    def write(self, data):",
  "        if not isinstance(data, str):",
  "            data = str(data)",
  "        if data:",
  "            _emit({'type': self._n, 'id': self._r, 'data': data})",
  "        return len(data)",
  "    def flush(self):",
  "        pass",
  "    def isatty(self):",
  "        return False",
  "    def fileno(self):",
  "        raise io.UnsupportedOperation('fileno')",
  "def _fmt(val, is_main):",
  "    res = {'isMainResult': bool(is_main)}",
  "    try:",
  "        res['text'] = repr(val)",
  "    except Exception:",
  "        try:",
  "            res['text'] = str(val)",
  "        except Exception:",
  "            res['text'] = '<' + type(val).__name__ + ' object>'",
  "    for attr, key, is_bin in (('_repr_html_', 'html', False), ('_repr_markdown_', 'markdown', False), ('_repr_svg_', 'svg', False), ('_repr_png_', 'png', True), ('_repr_jpeg_', 'jpeg', True)):",
  "        fn = getattr(val, attr, None)",
  "        if callable(fn):",
  "            try:",
  "                out = fn()",
  "                if isinstance(out, tuple) and out:",
  "                    out = out[0]",
  "                if is_bin and isinstance(out, (bytes, bytearray)):",
  "                    out = base64.b64encode(bytes(out)).decode('ascii')",
  "                if isinstance(out, str):",
  "                    res[key] = out",
  "            except Exception:",
  "                pass",
  "    fn_j = getattr(val, '_repr_json_', None)",
  "    if callable(fn_j):",
  "        try:",
  "            out = fn_j()",
  "            if isinstance(out, tuple) and out:",
  "                out = out[0]",
  "            json.dumps(out)",
  "            res['json'] = out",
  "        except Exception:",
  "            pass",
  "    return res",
  "_cur_id = None",
  "def _display(*objs):",
  "    if _cur_id is None:",
  "        return",
  "    for obj in objs:",
  "        _emit({'type': 'result', 'id': _cur_id, 'result': _fmt(obj, False)})",
  "_ns = {'__name__': '__main__', '__doc__': None, '__package__': None, '__builtins__': builtins, 'display': _display}",
  "_count = 0",
  "_has_alarm = hasattr(signal, 'SIGALRM') and hasattr(signal, 'setitimer')",
  "def _on_alarm(signum, frame):",
  "    raise _CellTimeout('code execution timed out')",
  "if _has_alarm:",
  "    signal.signal(signal.SIGALRM, _on_alarm)",
  "_emit({'type': 'ready', 'language': 'python', 'runtimeVersion': '.'.join(map(str, sys.version_info[:3]))})",
  "for _raw in _pin:",
  "    _line = _raw.strip()",
  "    if not _line:",
  "        continue",
  "    try:",
  "        _req = json.loads(_line)",
  "    except Exception:",
  "        continue",
  "    if _req.get('type') == 'close':",
  "        break",
  "    if _req.get('type') != 'exec':",
  "        continue",
  "    _rid = _req.get('id')",
  "    _code = _req.get('code', '')",
  "    _tms = _req.get('timeoutMs')",
  "    _env = _req.get('env') or {}",
  "    _cwd = _req.get('cwd')",
  "    _count += 1",
  "    _cur_id = _rid",
  "    _old_out, _old_err, _old_in = sys.stdout, sys.stderr, sys.stdin",
  "    _saved_env = {}",
  "    _saved_cwd = None",
  "    _timed_out = False",
  "    try:",
  "        if isinstance(_cwd, str) and _cwd:",
  "            _saved_cwd = os.getcwd()",
  "            os.chdir(_cwd)",
  "        for _k, _v in _env.items():",
  "            _saved_env[_k] = os.environ.get(_k)",
  "            os.environ[str(_k)] = str(_v)",
  "        sys.stdout = _Writer('stdout', _rid)",
  "        sys.stderr = _Writer('stderr', _rid)",
  "        sys.stdin = io.StringIO('')",
  "        if _has_alarm and isinstance(_tms, (int, float)) and _tms > 0:",
  "            signal.setitimer(signal.ITIMER_REAL, float(_tms) / 1000.0)",
  "        _tree = ast.parse(_code, filename='<cell>', mode='exec')",
  "        _last = None",
  "        if _tree.body and isinstance(_tree.body[-1], ast.Expr):",
  "            _last = _tree.body.pop()",
  "        if _tree.body:",
  "            exec(compile(_tree, '<cell>', 'exec'), _ns)",
  "        if _last is not None:",
  "            _expr = ast.Expression(_last.value)",
  "            ast.fix_missing_locations(_expr)",
  "            _val = eval(compile(_expr, '<cell>', 'eval'), _ns)",
  "            if _val is not None:",
  "                _ns['_'] = _val",
  "                _emit({'type': 'result', 'id': _rid, 'result': _fmt(_val, True)})",
  "    except _CellTimeout as _exc:",
  "        _timed_out = True",
  "        _emit({'type': 'timeout', 'id': _rid, 'message': str(_exc)})",
  "    except BaseException as _exc:",
  "        if isinstance(_exc, SyntaxError):",
  "            _tb = ''.join(traceback.format_exception(type(_exc), _exc, None))",
  "        else:",
  "            _tbo = _exc.__traceback__",
  "            while _tbo is not None and _tbo.tb_frame.f_code.co_filename != '<cell>':",
  "                _tbo = _tbo.tb_next",
  "            _tb = ''.join(traceback.format_exception(type(_exc), _exc, _tbo or _exc.__traceback__))",
  "        _emit({'type': 'error', 'id': _rid, 'name': type(_exc).__name__, 'value': str(_exc), 'traceback': _tb})",
  "    finally:",
  "        if _has_alarm:",
  "            signal.setitimer(signal.ITIMER_REAL, 0)",
  "        if _saved_cwd is not None:",
  "            try:",
  "                os.chdir(_saved_cwd)",
  "            except Exception:",
  "                pass",
  "        for _k, _prev in _saved_env.items():",
  "            if _prev is None:",
  "                os.environ.pop(_k, None)",
  "            else:",
  "                os.environ[_k] = _prev",
  "        sys.stdout, sys.stderr, sys.stdin = _old_out, _old_err, _old_in",
  "        _cur_id = None",
  "    if not _timed_out:",
  "        _emit({'type': 'done', 'id': _rid, 'executionCount': _count})",
].join("\n");

// Persistent Node.js stateful interpreter worker for JavaScript and TypeScript.
// Uses a dedicated vm.Context for persistent lexical/global state across calls
// and a nonce-framed stdout channel isolated from user console/process output.
const JS_WORKER_SCRIPT = [
  "const vm = require('node:vm');",
  "const util = require('node:util');",
  "const path = require('node:path');",
  "const mod = require('node:module');",
  "const stream = require('node:stream');",
  "const { Console } = require('node:console');",
  "const token = process.env.CW_CODE_INTERPRETER_TOKEN || '';",
  "delete process.env.CW_CODE_INTERPRETER_TOKEN;",
  "const FS = '\\x1e__CWCI_' + token + '__:';",
  "const FE = '\\x1f\\n';",
  "const protoWrite = process.stdout.write.bind(process.stdout);",
  "const origEmitWarning = process.emitWarning.bind(process);",
  "process.emitWarning = (warning, ...args) => {",
  "  const msg = typeof warning === 'string' ? warning : (warning && warning.message) || '';",
  "  if (msg.includes('stripTypeScriptTypes')) return;",
  "  return origEmitWarning(warning, ...args);",
  "};",
  "function emit(obj) { protoWrite(FS + JSON.stringify(obj) + FE); }",
  "let activeId = null;",
  "let execCount = 0;",
  "function makeWriter(name) {",
  "  return new stream.Writable({",
  "    write(chunk, encoding, cb) {",
  "      const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);",
  "      if (text.length > 0 && activeId !== null) emit({ type: name, id: activeId, data: text });",
  "      cb();",
  "    },",
  "  });",
  "}",
  "const userStdout = makeWriter('stdout');",
  "const userStderr = makeWriter('stderr');",
  "const userConsole = new Console({ stdout: userStdout, stderr: userStderr, colorMode: false });",
  "const userProcess = new Proxy(process, {",
  "  get(target, prop) {",
  "    if (prop === 'stdout') return userStdout;",
  "    if (prop === 'stderr') return userStderr;",
  "    if (prop === 'stdin') return stream.Readable.from([]);",
  "    if (prop === 'exit') return (code = 0) => { const e = new Error('process.exit(' + code + ')'); e.name = 'ProcessExit'; e.code = code; throw e; };",
  "    const v = Reflect.get(target, prop);",
  "    return typeof v === 'function' ? v.bind(target) : v;",
  "  },",
  "});",
  "function fmt(val, isMain) {",
  "  const res = { isMainResult: Boolean(isMain) };",
  "  try {",
  "    res.text = typeof val === 'string' ? val : util.inspect(val, { depth: 4, colors: false });",
  "  } catch {",
  "    res.text = Object.prototype.toString.call(val);",
  "  }",
  "  if (val && (typeof val === 'object' || typeof val === 'function')) {",
  "    for (const [m, k] of [['_repr_html_', 'html'], ['_repr_markdown_', 'markdown'], ['_repr_svg_', 'svg'], ['_repr_png_', 'png'], ['_repr_jpeg_', 'jpeg']]) {",
  "      if (typeof val[m] === 'function') {",
  "        try {",
  "          let out = val[m]();",
  "          if (Buffer.isBuffer(out)) out = out.toString('base64');",
  "          if (typeof out === 'string') res[k] = out;",
  "        } catch {}",
  "      }",
  "    }",
  "    if (typeof val._repr_json_ === 'function') {",
  "      try {",
  "        const out = val._repr_json_();",
  "        JSON.stringify(out);",
  "        res.json = out;",
  "      } catch {}",
  "    }",
  "  }",
  "  return res;",
  "}",
  "const sandboxRequire = mod.createRequire(path.join(process.cwd(), 'index.js'));",
  "const sandboxGlobal = {",
  "  console: userConsole, process: userProcess, require: sandboxRequire,",
  "  display: (...objs) => { if (activeId !== null) for (const o of objs) emit({ type: 'result', id: activeId, result: fmt(o, false) }); },",
  "  Buffer, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, AbortSignal,",
  "  setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate,",
  "  queueMicrotask, structuredClone,",
  "  fetch: globalThis.fetch, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,",
  "  crypto: globalThis.crypto, performance: globalThis.performance,",
  "  __filename: path.join(process.cwd(), 'index.js'), __dirname: process.cwd(),",
  "};",
  "sandboxGlobal.global = sandboxGlobal;",
  "sandboxGlobal.globalThis = sandboxGlobal;",
  "const vmCtx = vm.createContext(sandboxGlobal);",
  "async function handleExec(req) {",
  "  const rid = req.id;",
  "  const tms = typeof req.timeoutMs === 'number' && req.timeoutMs > 0 ? Math.ceil(req.timeoutMs) : undefined;",
  "  const env = req.env && typeof req.env === 'object' ? req.env : {};",
  "  const reqCwd = typeof req.cwd === 'string' && req.cwd.length > 0 ? req.cwd : undefined;",
  "  const savedEnv = Object.create(null);",
  "  let savedCwd;",
  "  execCount += 1;",
  "  activeId = rid;",
  "  let timedOut = false;",
  "  const startedAt = Date.now();",
  "  try {",
  "    if (reqCwd !== undefined) {",
  "      savedCwd = process.cwd();",
  "      process.chdir(reqCwd);",
  "    }",
  "    for (const [k, v] of Object.entries(env)) {",
  "      savedEnv[k] = Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined;",
  "      process.env[k] = String(v);",
  "    }",
  "    let source = String(req.code ?? '');",
  "    if (req.language === 'typescript') {",
  "      if (typeof mod.stripTypeScriptTypes !== 'function') {",
  "        const e = new Error('TypeScript execution requires Node.js >= 22.13 with module.stripTypeScriptTypes');",
  "        e.name = 'UnsupportedRuntimeError';",
  "        throw e;",
  "      }",
  "      source = mod.stripTypeScriptTypes(source, { mode: 'strip' });",
  "    }",
  "    const runOpts = tms !== undefined ? { filename: '<cell>', timeout: tms, breakOnSigint: true } : { filename: '<cell>' };",
  "    let val;",
  "    try {",
  "      val = vm.runInContext(source, vmCtx, runOpts);",
  "    } catch (err) {",
  "      if (err && err.name === 'SyntaxError' && /await is only valid/i.test(String(err.message))) {",
  "        try {",
  "          val = vm.runInContext('(async () => { return (\\n' + source + '\\n); })()', vmCtx, runOpts);",
  "        } catch (exprErr) {",
  "          if (exprErr && exprErr.name === 'SyntaxError') {",
  "            val = vm.runInContext('(async () => {\\n' + source + '\\n})()', vmCtx, runOpts);",
  "          } else {",
  "            throw exprErr;",
  "          }",
  "        }",
  "      } else {",
  "        throw err;",
  "      }",
  "    }",
  "    if (val && (typeof val === 'object' || typeof val === 'function') && typeof val.then === 'function') {",
  "      if (tms !== undefined) {",
  "        const remaining = Math.max(1, tms - (Date.now() - startedAt));",
  "        let timer;",
  "        try {",
  "          val = await Promise.race([val, new Promise((_, rej) => { timer = setTimeout(() => { const e = new Error('code execution timed out'); e.code = 'ERR_SCRIPT_EXECUTION_TIMEOUT'; rej(e); }, remaining); })]);",
  "        } finally {",
  "          clearTimeout(timer);",
  "        }",
  "      } else {",
  "        val = await val;",
  "      }",
  "    }",
  "    if (val !== undefined) {",
  "      sandboxGlobal._ = val;",
  "      emit({ type: 'result', id: rid, result: fmt(val, true) });",
  "    }",
  "  } catch (err) {",
  "    if (err && err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {",
  "      timedOut = true;",
  "      emit({ type: 'timeout', id: rid, message: String(err.message || 'code execution timed out') });",
  "    } else {",
  "      const name = err && typeof err === 'object' && err.name ? String(err.name) : typeof err;",
  "      const value = err && typeof err === 'object' && err.message !== undefined ? String(err.message) : String(err);",
  "      const tb = err && typeof err === 'object' && err.stack ? String(err.stack) : name + ': ' + value;",
  "      emit({ type: 'error', id: rid, name, value, traceback: tb });",
  "    }",
  "  } finally {",
  "    if (savedCwd !== undefined) {",
  "      try { process.chdir(savedCwd); } catch {}",
  "    }",
  "    for (const [k, prev] of Object.entries(savedEnv)) {",
  "      if (prev === undefined) delete process.env[k];",
  "      else process.env[k] = prev;",
  "    }",
  "    activeId = null;",
  "  }",
  "  if (!timedOut) emit({ type: 'done', id: rid, executionCount: execCount });",
  "}",
  "let buf = '';",
  "const queue = [];",
  "let busy = false;",
  "async function drainQueue() {",
  "  if (busy) return;",
  "  busy = true;",
  "  try {",
  "    while (queue.length > 0) {",
  "      const req = queue.shift();",
  "      if (req.type === 'close') { process.exit(0); }",
  "      if (req.type === 'exec') { await handleExec(req); }",
  "    }",
  "  } finally {",
  "    busy = false;",
  "  }",
  "}",
  "process.stdin.setEncoding('utf8');",
  "process.stdin.on('data', (chunk) => {",
  "  buf += chunk;",
  "  let idx;",
  "  while ((idx = buf.indexOf('\\n')) !== -1) {",
  "    const line = buf.slice(0, idx).trim();",
  "    buf = buf.slice(idx + 1);",
  "    if (!line) continue;",
  "    try { queue.push(JSON.parse(line)); } catch {}",
  "  }",
  "  void drainQueue();",
  "});",
  "process.stdin.on('end', () => { process.exit(0); });",
  "emit({ type: 'ready', language: process.env.CW_CODE_INTERPRETER_LANG || 'javascript', runtimeVersion: process.versions.node });",
].join("\n");

interface WorkerFrameEvent {
  readonly type: "ready" | "stdout" | "stderr" | "result" | "error" | "timeout" | "done";
  readonly id?: number;
  readonly data?: string;
  readonly result?: ExecutionResult;
  readonly name?: string;
  readonly value?: string;
  readonly traceback?: string;
  readonly message?: string;
  readonly executionCount?: number;
  readonly runtimeVersion?: string;
}

function workerCommandFor(language: NormalizedCodeLanguage): string[] {
  if (language === "python") {
    return ["python3", "-u", "-c", PYTHON_WORKER_SCRIPT];
  }
  return ["node", "-e", JS_WORKER_SCRIPT];
}

function trailingPrefixLength(text: string, prefix: string): number {
  const maxCheck = Math.min(text.length, prefix.length - 1);
  for (let len = maxCheck; len > 0; len--) {
    if (text.endsWith(prefix.slice(0, len))) {
      return len;
    }
  }
  return 0;
}

class FrameStreamParser {
  private readonly frameStart: string;
  private readonly frameEnd = "\x1f\n";
  private buffer = "";

  constructor(token: string) {
    this.frameStart = `\x1e__CWCI_${token}__:`;
  }

  feed(
    chunk: string,
    onFrame: (frame: WorkerFrameEvent) => void,
    onRawStdout: (text: string) => void,
  ): void {
    this.buffer += chunk;
    while (this.buffer.length > 0) {
      const startIdx = this.buffer.indexOf(this.frameStart);
      if (startIdx === -1) {
        const keep = trailingPrefixLength(this.buffer, this.frameStart);
        const safeLen = this.buffer.length - keep;
        if (safeLen > 0) {
          onRawStdout(this.buffer.slice(0, safeLen));
          this.buffer = this.buffer.slice(safeLen);
        }
        return;
      }
      if (startIdx > 0) {
        onRawStdout(this.buffer.slice(0, startIdx));
        this.buffer = this.buffer.slice(startIdx);
      }
      const payloadStart = this.frameStart.length;
      const endIdx = this.buffer.indexOf(this.frameEnd, payloadStart);
      if (endIdx === -1) {
        return;
      }
      const rawJson = this.buffer.slice(payloadStart, endIdx);
      this.buffer = this.buffer.slice(endIdx + this.frameEnd.length);
      try {
        const parsed = JSON.parse(rawJson) as WorkerFrameEvent;
        if (parsed && typeof parsed === "object" && typeof parsed.type === "string") {
          onFrame(parsed);
        }
      } catch {
        // Ignore malformed control frame rather than crashing the stream.
      }
    }
  }

  flushRaw(onRawStdout: (text: string) => void): void {
    if (this.buffer.length > 0 && !this.buffer.startsWith(this.frameStart)) {
      onRawStdout(this.buffer);
      this.buffer = "";
    }
  }
}

async function sleepCancellable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw createAbortError(signal);
  }
  await new Promise<void>((resolve, reject) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(createAbortError(signal!));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** Persistent stateful interpreter context backed by a durable Sandbox session. */
export class CodeContext {
  readonly language: NormalizedCodeLanguage;
  readonly cwd?: string;
  private readonly initialEnv?: Record<string, string>;
  private readonly commands: SandboxCommands;
  private readonly sandboxId: string;
  private readonly onDispose?: (ctx: CodeContext) => void;

  private handle: CommandHandle | null = null;
  private parser: FrameStreamParser | null = null;
  private stdoutDecoder = new TextDecoder();
  private stderrDecoder = new TextDecoder();
  private cursor = 0n;
  private requestSeq = 0;
  private _closed = false;
  private _runtimeVersion?: string;
  private _id = "";
  private queue: Promise<void> = Promise.resolve();

  /** @internal */
  constructor(
    commands: SandboxCommands,
    sandboxId: string,
    language: NormalizedCodeLanguage,
    opts: {
      cwd?: string;
      env?: Record<string, string>;
      onDispose?: (ctx: CodeContext) => void;
    } = {},
  ) {
    this.commands = commands;
    this.sandboxId = sandboxId;
    this.language = language;
    this.cwd = opts.cwd;
    this.initialEnv = opts.env ? { ...opts.env } : undefined;
    this.onDispose = opts.onDispose;
  }

  /** Durable session ID backing this context. */
  get id(): string {
    return this._id;
  }

  /** Underlying Sandbox ID that owns this context. */
  get environmentId(): string {
    return this.sandboxId;
  }

  /** Interpreter runtime version reported on startup (e.g. `"3.12.7"` or `"22.14.0"`). */
  get runtimeVersion(): string | undefined {
    return this._runtimeVersion;
  }

  /** True after `close()` or `sandbox.destroyCodeContext(...)` has terminated this context. */
  get closed(): boolean {
    return this._closed;
  }

  /** @internal */
  async initialize(requestTimeoutSec = DEFAULT_READY_TIMEOUT_SEC): Promise<void> {
    const timeoutSec = validatePositiveNumber(requestTimeoutSec, "requestTimeout");
    await this.enqueue(async () => {
      if (this._closed) {
        throw new CodewireError(0, "codewire: code context is closed");
      }
      await this.launchWorker(timeoutSec);
    });
  }

  /** Execute code in this persistent context, preserving state across calls. */
  async run(
    code: string,
    opts: Omit<RunCodeOptions, "context" | "language"> = {},
  ): Promise<CodeExecution> {
    if (typeof code !== "string") {
      throw new Error("codewire: code must be a string");
    }
    const timeoutSec =
      opts.timeout !== undefined
        ? validatePositiveNumber(opts.timeout, "timeout")
        : DEFAULT_EXEC_TIMEOUT_SEC;

    if (opts.signal?.aborted) {
      throw createAbortError(opts.signal);
    }

    return this.enqueue(async () => {
      if (this._closed) {
        throw new CodewireError(0, "codewire: code context is closed");
      }
      if (opts.signal?.aborted) {
        throw createAbortError(opts.signal);
      }
      if (!this.handle || !this.parser) {
        await this.launchWorker(DEFAULT_READY_TIMEOUT_SEC, opts.signal);
      }
      return this.executeInWorker(code, timeoutSec, opts);
    });
  }

  /** Stop the underlying interpreter process and launch a fresh isolated runtime. */
  async restart(opts?: { requestTimeout?: number }): Promise<void> {
    const timeoutSec =
      opts?.requestTimeout !== undefined
        ? validatePositiveNumber(opts.requestTimeout, "requestTimeout")
        : DEFAULT_READY_TIMEOUT_SEC;
    await this.enqueue(async () => {
      if (this._closed) {
        throw new CodewireError(0, "codewire: code context is closed");
      }
      await this.terminateHandle();
      await this.launchWorker(timeoutSec);
    });
  }

  /** Stop the underlying durable interpreter session and release this context. */
  async close(): Promise<void> {
    if (this._closed) return;
    this._closed = true;
    this.onDispose?.(this);
    await this.terminateHandle();
  }

  /** @internal Mark locally closed without issuing an RPC (used after sandbox stop/delete). */
  invalidateLocal(): void {
    this._closed = true;
    this.handle = null;
    this.parser = null;
    this.cursor = 0n;
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async launchWorker(timeoutSec: number, signal?: AbortSignal): Promise<void> {
    const token = generateFrameToken();
    const env: Record<string, string> = {
      ...(this.initialEnv ?? {}),
      CW_CODE_INTERPRETER_TOKEN: token,
      CW_CODE_INTERPRETER_LANG: this.language,
    };

    const handle = await this.commands.run(workerCommandFor(this.language), {
      background: true,
      cwd: this.cwd,
      env,
    });
    const parser = new FrameStreamParser(token);
    this.handle = handle;
    this.parser = parser;
    this.stdoutDecoder = new TextDecoder();
    this.stderrDecoder = new TextDecoder();
    this.cursor = 0n;
    this._id = handle.sessionId;

    const deadline = Date.now() + Math.ceil(timeoutSec * 1000);
    let ready = false;
    let startupStderr = "";
    let pollMs = INITIAL_POLL_MS;
    let idlePolls = 0;
    const shouldStop = (): boolean =>
      ready || this._closed || Boolean(signal?.aborted) || Date.now() >= deadline;

    try {
      while (!ready) {
        if (this._closed) {
          throw new CodewireError(0, "codewire: code context was closed during startup");
        }
        if (signal?.aborted) {
          throw createAbortError(signal);
        }
        if (Date.now() >= deadline) {
          throw new TimeoutError(
            `code interpreter (${this.language}) did not become ready within ${timeoutSec}s`,
            undefined,
            undefined,
            "TIMEOUT",
          );
        }
        const gotData = await this.drainOutput(
          handle,
          parser,
          (frame) => {
            if (frame.type === "ready") {
              ready = true;
              if (typeof frame.runtimeVersion === "string" && frame.runtimeVersion.length > 0) {
                this._runtimeVersion = frame.runtimeVersion;
              }
            }
          },
          () => {},
          (errText) => {
            startupStderr += errText;
          },
          shouldStop,
        );
        if (ready) return;
        if (this._closed) {
          throw new CodewireError(0, "codewire: code context was closed during startup");
        }
        if (signal?.aborted) {
          throw createAbortError(signal);
        }
        if (Date.now() >= deadline) {
          throw new TimeoutError(
            `code interpreter (${this.language}) did not become ready within ${timeoutSec}s`,
            undefined,
            undefined,
            "TIMEOUT",
          );
        }

        if (gotData) {
          pollMs = INITIAL_POLL_MS;
          idlePolls = 0;
          continue;
        }

        idlePolls++;
        if (idlePolls === 1 || idlePolls % STATUS_CHECK_POLL_STRIDE === 0) {
          const status = await handle.status();
          if (isTerminalSessionState(status.state)) {
            await this.drainOutput(
              handle,
              parser,
              (frame) => {
                if (frame.type === "ready") ready = true;
              },
              () => {},
              (errText) => {
                startupStderr += errText;
              },
              () => ready,
            );
            if (ready) return;
            const detail = startupStderr.trim() || status.statusMessage || `state ${status.state}`;
            throw new CodewireError(
              0,
              `code interpreter (${this.language}) failed to start (exit ${status.exitCode ?? "unknown"}): ${detail}`,
            );
          }
        }

        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new TimeoutError(
            `code interpreter (${this.language}) did not become ready within ${timeoutSec}s`,
            undefined,
            undefined,
            "TIMEOUT",
          );
        }
        await sleepCancellable(Math.min(pollMs, remaining), signal);
        pollMs = Math.min(MAX_POLL_MS, pollMs * 2);
      }
    } catch (error) {
      await this.terminateHandle();
      throw error;
    }
  }

  private async executeInWorker(
    code: string,
    timeoutSec: number,
    opts: Omit<RunCodeOptions, "context" | "language">,
  ): Promise<CodeExecution> {
    const handle = this.handle;
    const parser = this.parser;
    if (!handle || !parser) {
      throw new CodewireError(0, "codewire: code context worker is not running");
    }

    const reqId = ++this.requestSeq;
    const timeoutMs = Math.ceil(timeoutSec * 1000);
    const payload = JSON.stringify({
      type: "exec",
      id: reqId,
      language: this.language,
      code,
      timeoutMs,
      env: opts.env,
      cwd: opts.cwd,
    }) + "\n";

    await this.writeStdinChunked(handle, payload);

    const stdoutChunks: string[] = [];
    const stderrChunks: string[] = [];
    const results: ExecutionResult[] = [];
    let execError: ExecutionError | undefined;
    let done = false;
    let workerTimedOut = false;
    let timeoutMessage = `code execution timed out after ${timeoutSec}s`;
    let executionCount = reqId;

    const pushStdout = (text: string): void => {
      if (text.length === 0) return;
      stdoutChunks.push(text);
      opts.onStdout?.(text);
    };
    const pushStderr = (text: string): void => {
      if (text.length === 0) return;
      stderrChunks.push(text);
      opts.onStderr?.(text);
    };
    const onFrame = (frame: WorkerFrameEvent): void => {
      if (frame.id !== reqId) return;
      switch (frame.type) {
        case "stdout":
          if (typeof frame.data === "string") pushStdout(frame.data);
          break;
        case "stderr":
          if (typeof frame.data === "string") pushStderr(frame.data);
          break;
        case "result":
          if (frame.result) {
            results.push(frame.result);
            opts.onResult?.(frame.result);
          }
          break;
        case "error":
          execError = {
            name: frame.name ?? "Error",
            value: frame.value ?? "",
            traceback: frame.traceback ?? "",
          };
          opts.onError?.(execError);
          break;
        case "timeout":
          workerTimedOut = true;
          if (typeof frame.message === "string" && frame.message.length > 0) {
            timeoutMessage = frame.message;
          }
          break;
        case "done":
          done = true;
          if (typeof frame.executionCount === "number") {
            executionCount = frame.executionCount;
          }
          break;
      }
    };

    // Give the in-worker soft timeout (SIGALRM / V8 timeout) a short grace window
    // to cleanly interrupt and preserve state before escalating to a session kill.
    const hardDeadline = Date.now() + timeoutMs + WORKER_TIMEOUT_GRACE_MS;
    let pollMs = INITIAL_POLL_MS;
    let idlePolls = 0;
    const shouldStop = (): boolean =>
      done ||
      workerTimedOut ||
      this._closed ||
      Boolean(opts.signal?.aborted) ||
      Date.now() >= hardDeadline;

    while (!done && !workerTimedOut) {
      if (this._closed) {
        throw new CodewireError(0, "codewire: code context was closed during execution");
      }
      if (opts.signal?.aborted) {
        await this.terminateHandle();
        throw createAbortError(opts.signal);
      }
      if (Date.now() >= hardDeadline) {
        await this.terminateHandle();
        throw new TimeoutError(
          `code execution timed out after ${timeoutSec}s`,
          undefined,
          undefined,
          "TIMEOUT",
        );
      }

      const gotData = await this.drainOutput(
        handle,
        parser,
        onFrame,
        pushStdout,
        pushStderr,
        shouldStop,
      );
      if (done || workerTimedOut) break;
      if (this._closed) {
        throw new CodewireError(0, "codewire: code context was closed during execution");
      }
      if (opts.signal?.aborted) {
        await this.terminateHandle();
        throw createAbortError(opts.signal);
      }
      if (Date.now() >= hardDeadline) {
        await this.terminateHandle();
        throw new TimeoutError(
          `code execution timed out after ${timeoutSec}s`,
          undefined,
          undefined,
          "TIMEOUT",
        );
      }

      if (gotData) {
        pollMs = INITIAL_POLL_MS;
        idlePolls = 0;
        continue;
      }

      idlePolls++;
      if (idlePolls === 1 || idlePolls % STATUS_CHECK_POLL_STRIDE === 0) {
        const status = await handle.status();
        if (isTerminalSessionState(status.state)) {
          await this.drainOutput(
            handle,
            parser,
            onFrame,
            pushStdout,
            pushStderr,
            () => done || workerTimedOut,
          );
          parser.flushRaw(pushStdout);
          if (done || workerTimedOut) break;
          await this.terminateHandle();
          const detail =
            stderrChunks.join("").trim() ||
            status.statusMessage ||
            `session transitioned to ${status.state}`;
          throw new CodewireError(
            0,
            `code interpreter (${this.language}) exited unexpectedly (exit ${status.exitCode ?? "unknown"}): ${detail}`,
          );
        }
      }

      const remaining = hardDeadline - Date.now();
      if (remaining <= 0) {
        await this.terminateHandle();
        throw new TimeoutError(
          `code execution timed out after ${timeoutSec}s`,
          undefined,
          undefined,
          "TIMEOUT",
        );
      }

      try {
        await sleepCancellable(Math.min(pollMs, remaining), opts.signal);
      } catch (abortErr) {
        await this.terminateHandle();
        throw abortErr;
      }
      pollMs = Math.min(MAX_POLL_MS, pollMs * 2);
    }

    if (workerTimedOut) {
      throw new TimeoutError(timeoutMessage, undefined, undefined, "TIMEOUT");
    }

    const mainResult = results.find((entry) => entry.isMainResult);
    return {
      language: this.language,
      contextId: this._id,
      executionCount,
      text: mainResult?.text,
      stdout: stdoutChunks.join(""),
      stderr: stderrChunks.join(""),
      logs: {
        stdout: stdoutChunks,
        stderr: stderrChunks,
      },
      results,
      error: execError,
    };
  }

  private async drainOutput(
    handle: CommandHandle,
    parser: FrameStreamParser,
    onFrame: (frame: WorkerFrameEvent) => void,
    onRawStdout: (text: string) => void,
    onStderr: (text: string) => void,
    shouldStop: () => boolean,
  ): Promise<boolean> {
    let receivedAny = false;
    while (!shouldStop()) {
      const beforeCursor = this.cursor;
      const page = await handle.readOutput({
        offset: this.cursor,
        allowHistoryGap: true,
      });
      let stoppedEarly = false;
      for (const chunk of page.chunks) {
        receivedAny = true;
        if (chunk.stream === "stderr") {
          const text = this.stderrDecoder.decode(chunk.data, { stream: true });
          if (text.length > 0) onStderr(text);
        } else {
          const text = this.stdoutDecoder.decode(chunk.data, { stream: true });
          if (text.length > 0) parser.feed(text, onFrame, onRawStdout);
        }
        this.cursor = chunk.nextOffset;
        if (shouldStop()) {
          stoppedEarly = true;
          break;
        }
      }
      if (!stoppedEarly && page.nextOffset > this.cursor) {
        this.cursor = page.nextOffset;
      }
      const advanced = this.cursor > beforeCursor;
      if (stoppedEarly || !advanced || page.chunks.length === 0 || page.eof || shouldStop()) {
        return receivedAny;
      }
    }
    return receivedAny;
  }

  private async writeStdinChunked(handle: CommandHandle, text: string): Promise<void> {
    const bytes = textEncoder.encode(text);
    for (let offset = 0; offset < bytes.byteLength; offset += STDIN_CHUNK_BYTES) {
      await handle.sendStdin(bytes.subarray(offset, offset + STDIN_CHUNK_BYTES));
    }
  }

  private async terminateHandle(): Promise<void> {
    const current = this.handle;
    this.handle = null;
    this.parser = null;
    this.cursor = 0n;
    if (!current) return;
    try {
      await current.kill();
    } catch {
      // Session may already be stopped or Sandbox deleted; cleanup is best-effort.
    }
  }
}

/** @internal Manages default and explicit `CodeContext` instances owned by a `Sandbox`. */
export class SandboxCodeInterpreter {
  private readonly defaultContexts = new Map<NormalizedCodeLanguage, CodeContext>();
  private readonly contexts = new Set<CodeContext>();

  constructor(
    private readonly commands: SandboxCommands,
    private readonly sandboxId: string,
  ) {}

  async createContext(opts: CodeContextOptions = {}): Promise<CodeContext> {
    const language = normalizeCodeLanguage(opts.language);
    const context = new CodeContext(this.commands, this.sandboxId, language, {
      cwd: opts.cwd,
      env: opts.env,
      onDispose: (ctx) => this.unregister(ctx),
    });
    this.contexts.add(context);
    try {
      await context.initialize(opts.requestTimeout);
    } catch (error) {
      this.contexts.delete(context);
      context.invalidateLocal();
      throw error;
    }
    return context;
  }

  async runCode(code: string, opts: RunCodeOptions = {}): Promise<CodeExecution> {
    if (typeof code !== "string") {
      throw new Error("codewire: code must be a string");
    }
    if (opts.context) {
      if (opts.context.environmentId !== this.sandboxId) {
        throw new Error("codewire: code context belongs to a different sandbox");
      }
      if (opts.language !== undefined) {
        const requested = normalizeCodeLanguage(opts.language);
        if (requested !== opts.context.language) {
          throw new Error(
            `codewire: language "${requested}" does not match context language "${opts.context.language}"`,
          );
        }
      }
      return opts.context.run(code, opts);
    }

    const language = normalizeCodeLanguage(opts.language);
    let context = this.defaultContexts.get(language);
    if (!context || context.closed) {
      context = new CodeContext(this.commands, this.sandboxId, language, {
        cwd: opts.cwd,
        onDispose: (ctx) => this.unregister(ctx),
      });
      this.defaultContexts.set(language, context);
      this.contexts.add(context);
    }
    return context.run(code, opts);
  }

  listContexts(): CodeContext[] {
    return [...this.contexts].filter((ctx) => !ctx.closed && ctx.id !== "");
  }

  async destroyContext(contextOrId: CodeContext | string): Promise<void> {
    const target =
      typeof contextOrId === "string"
        ? [...this.contexts].find((ctx) => ctx.id === contextOrId)
        : contextOrId;
    if (!target) {
      throw new CodewireError(404, `code context "${String(contextOrId)}" not found`);
    }
    if (target.environmentId !== this.sandboxId) {
      throw new Error("codewire: code context belongs to a different sandbox");
    }
    await target.close();
  }

  async closeAll(): Promise<void> {
    const active = [...this.contexts];
    this.defaultContexts.clear();
    this.contexts.clear();
    await Promise.all(active.map((ctx) => ctx.close()));
  }

  clearLocalState(): void {
    for (const ctx of this.contexts) {
      ctx.invalidateLocal();
    }
    this.defaultContexts.clear();
    this.contexts.clear();
  }

  private unregister(ctx: CodeContext): void {
    this.contexts.delete(ctx);
    if (this.defaultContexts.get(ctx.language) === ctx) {
      this.defaultContexts.delete(ctx.language);
    }
  }
}

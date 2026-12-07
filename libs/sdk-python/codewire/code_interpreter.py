"""Stateful Python and JavaScript/TypeScript code interpreter for Codewire Sandboxes."""

from __future__ import annotations

import codecs
import json
import math
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from codewire.errors import (
    CancelledError,
    CodewireError,
    NotFoundError,
    TimeoutError as CodewireTimeoutError,
)

if TYPE_CHECKING:
    from codewire.sandbox import CommandHandle, SandboxCommands

_STDIN_CHUNK_BYTES = 32 * 1024
_DEFAULT_EXEC_TIMEOUT_SEC = 60.0
_DEFAULT_READY_TIMEOUT_SEC = 30.0
_INITIAL_POLL_SEC = 0.020
_MAX_POLL_SEC = 0.150
_WORKER_TIMEOUT_GRACE_SEC = 2.0
_STATUS_CHECK_POLL_STRIDE = 4

_TERMINAL_SESSION_STATES = frozenset({"exited", "stopped", "failed", "interrupted"})

CodeLanguage = Literal["python", "py", "javascript", "js", "typescript", "ts"]
NormalizedCodeLanguage = Literal["python", "javascript", "typescript"]


@dataclass(frozen=True)
class ExecutionResult:
    """Structured result item emitted by evaluating a cell or calling ``display(...)``."""

    is_main_result: bool
    text: str | None = None
    html: str | None = None
    markdown: str | None = None
    svg: str | None = None
    png: str | None = None
    jpeg: str | None = None
    json: Any = None
    extra: dict[str, Any] | None = None


@dataclass(frozen=True)
class ExecutionError:
    """Structured uncaught error reported by executed code."""

    name: str
    value: str
    traceback: str


@dataclass(frozen=True)
class ExecutionLogs:
    """Captured stdout and stderr chunk arrays for a single execution."""

    stdout: list[str]
    stderr: list[str]


@dataclass(frozen=True)
class CodeExecution:
    """Outcome of a single ``sandbox.run_code(...)`` or ``context.run(...)`` call."""

    language: NormalizedCodeLanguage
    context_id: str
    execution_count: int
    text: str | None
    stdout: str
    stderr: str
    logs: ExecutionLogs
    results: list[ExecutionResult]
    error: ExecutionError | None = None


def normalize_code_language(language: str = "python") -> NormalizedCodeLanguage:
    """Normalize a ``CodeLanguage`` alias (``py``, ``js``, ``ts``) to its canonical name."""
    if not isinstance(language, str):
        raise TypeError("codewire: language must be a string")
    normalized = language.strip().lower()
    if normalized in ("python", "py"):
        return "python"
    if normalized in ("javascript", "js"):
        return "javascript"
    if normalized in ("typescript", "ts"):
        return "typescript"
    raise ValueError(
        f'codewire: unsupported language "{language}" '
        '(expected "python", "javascript", or "typescript")'
    )


def _validate_positive_number(value: float, field: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"codewire: {field} must be a positive number")
    return float(value)


def _result_from_frame(raw: Mapping[str, Any]) -> ExecutionResult:
    extra_raw = raw.get("extra")
    return ExecutionResult(
        is_main_result=bool(raw.get("isMainResult", False)),
        text=raw["text"] if isinstance(raw.get("text"), str) else None,
        html=raw["html"] if isinstance(raw.get("html"), str) else None,
        markdown=raw["markdown"] if isinstance(raw.get("markdown"), str) else None,
        svg=raw["svg"] if isinstance(raw.get("svg"), str) else None,
        png=raw["png"] if isinstance(raw.get("png"), str) else None,
        jpeg=raw["jpeg"] if isinstance(raw.get("jpeg"), str) else None,
        json=raw["json"] if "json" in raw else None,
        extra=dict(extra_raw) if isinstance(extra_raw, Mapping) else None,
    )


# Persistent Python 3 stateful interpreter worker.
# Reads JSON-line requests from its private stdin handle and emits nonce-framed
# JSON events on its private stdout handle so user code output and input() calls
# cannot interfere with the control channel.
_PYTHON_WORKER_SCRIPT = "\n".join(
    (
        r"import ast, base64, builtins, io, json, os, signal, sys, traceback",
        r"_token = os.environ.pop('CW_CODE_INTERPRETER_TOKEN', '')",
        r"_fs = '\x1e__CWCI_' + _token + '__:'",
        r"_fe = '\x1f\n'",
        r"_pin = sys.stdin",
        r"_pout = sys.stdout",
        r"def _emit(obj):",
        r"    _pout.write(_fs + json.dumps(obj, ensure_ascii=True) + _fe)",
        r"    _pout.flush()",
        r"class _CellTimeout(BaseException):",
        r"    pass",
        r"class _Writer:",
        r"    def __init__(self, name, rid):",
        r"        self._n = name",
        r"        self._r = rid",
        r"        self.encoding = 'utf-8'",
        r"    def write(self, data):",
        r"        if not isinstance(data, str):",
        r"            data = str(data)",
        r"        if data:",
        r"            _emit({'type': self._n, 'id': self._r, 'data': data})",
        r"        return len(data)",
        r"    def flush(self):",
        r"        pass",
        r"    def isatty(self):",
        r"        return False",
        r"    def fileno(self):",
        r"        raise io.UnsupportedOperation('fileno')",
        r"def _fmt(val, is_main):",
        r"    res = {'isMainResult': bool(is_main)}",
        r"    try:",
        r"        res['text'] = repr(val)",
        r"    except Exception:",
        r"        try:",
        r"            res['text'] = str(val)",
        r"        except Exception:",
        r"            res['text'] = '<' + type(val).__name__ + ' object>'",
        r"    for attr, key, is_bin in (('_repr_html_', 'html', False), ('_repr_markdown_', 'markdown', False), ('_repr_svg_', 'svg', False), ('_repr_png_', 'png', True), ('_repr_jpeg_', 'jpeg', True)):",
        r"        fn = getattr(val, attr, None)",
        r"        if callable(fn):",
        r"            try:",
        r"                out = fn()",
        r"                if isinstance(out, tuple) and out:",
        r"                    out = out[0]",
        r"                if is_bin and isinstance(out, (bytes, bytearray)):",
        r"                    out = base64.b64encode(bytes(out)).decode('ascii')",
        r"                if isinstance(out, str):",
        r"                    res[key] = out",
        r"            except Exception:",
        r"                pass",
        r"    fn_j = getattr(val, '_repr_json_', None)",
        r"    if callable(fn_j):",
        r"        try:",
        r"            out = fn_j()",
        r"            if isinstance(out, tuple) and out:",
        r"                out = out[0]",
        r"            json.dumps(out)",
        r"            res['json'] = out",
        r"        except Exception:",
        r"            pass",
        r"    return res",
        r"_cur_id = None",
        r"def _display(*objs):",
        r"    if _cur_id is None:",
        r"        return",
        r"    for obj in objs:",
        r"        _emit({'type': 'result', 'id': _cur_id, 'result': _fmt(obj, False)})",
        r"_ns = {'__name__': '__main__', '__doc__': None, '__package__': None, '__builtins__': builtins, 'display': _display}",
        r"_count = 0",
        r"_has_alarm = hasattr(signal, 'SIGALRM') and hasattr(signal, 'setitimer')",
        r"def _on_alarm(signum, frame):",
        r"    raise _CellTimeout('code execution timed out')",
        r"if _has_alarm:",
        r"    signal.signal(signal.SIGALRM, _on_alarm)",
        r"_emit({'type': 'ready', 'language': 'python', 'runtimeVersion': '.'.join(map(str, sys.version_info[:3]))})",
        r"for _raw in _pin:",
        r"    _line = _raw.strip()",
        r"    if not _line:",
        r"        continue",
        r"    try:",
        r"        _req = json.loads(_line)",
        r"    except Exception:",
        r"        continue",
        r"    if _req.get('type') == 'close':",
        r"        break",
        r"    if _req.get('type') != 'exec':",
        r"        continue",
        r"    _rid = _req.get('id')",
        r"    _code = _req.get('code', '')",
        r"    _tms = _req.get('timeoutMs')",
        r"    _env = _req.get('env') or {}",
        r"    _cwd = _req.get('cwd')",
        r"    _count += 1",
        r"    _cur_id = _rid",
        r"    _old_out, _old_err, _old_in = sys.stdout, sys.stderr, sys.stdin",
        r"    _saved_env = {}",
        r"    _saved_cwd = None",
        r"    _timed_out = False",
        r"    try:",
        r"        if isinstance(_cwd, str) and _cwd:",
        r"            _saved_cwd = os.getcwd()",
        r"            os.chdir(_cwd)",
        r"        for _k, _v in _env.items():",
        r"            _saved_env[_k] = os.environ.get(_k)",
        r"            os.environ[str(_k)] = str(_v)",
        r"        sys.stdout = _Writer('stdout', _rid)",
        r"        sys.stderr = _Writer('stderr', _rid)",
        r"        sys.stdin = io.StringIO('')",
        r"        if _has_alarm and isinstance(_tms, (int, float)) and _tms > 0:",
        r"            signal.setitimer(signal.ITIMER_REAL, float(_tms) / 1000.0)",
        r"        _tree = ast.parse(_code, filename='<cell>', mode='exec')",
        r"        _last = None",
        r"        if _tree.body and isinstance(_tree.body[-1], ast.Expr):",
        r"            _last = _tree.body.pop()",
        r"        if _tree.body:",
        r"            exec(compile(_tree, '<cell>', 'exec'), _ns)",
        r"        if _last is not None:",
        r"            _expr = ast.Expression(_last.value)",
        r"            ast.fix_missing_locations(_expr)",
        r"            _val = eval(compile(_expr, '<cell>', 'eval'), _ns)",
        r"            if _val is not None:",
        r"                _ns['_'] = _val",
        r"                _emit({'type': 'result', 'id': _rid, 'result': _fmt(_val, True)})",
        r"    except _CellTimeout as _exc:",
        r"        _timed_out = True",
        r"        _emit({'type': 'timeout', 'id': _rid, 'message': str(_exc)})",
        r"    except BaseException as _exc:",
        r"        if isinstance(_exc, SyntaxError):",
        r"            _tb = ''.join(traceback.format_exception(type(_exc), _exc, None))",
        r"        else:",
        r"            _tbo = _exc.__traceback__",
        r"            while _tbo is not None and _tbo.tb_frame.f_code.co_filename != '<cell>':",
        r"                _tbo = _tbo.tb_next",
        r"            _tb = ''.join(traceback.format_exception(type(_exc), _exc, _tbo or _exc.__traceback__))",
        r"        _emit({'type': 'error', 'id': _rid, 'name': type(_exc).__name__, 'value': str(_exc), 'traceback': _tb})",
        r"    finally:",
        r"        if _has_alarm:",
        r"            signal.setitimer(signal.ITIMER_REAL, 0)",
        r"        if _saved_cwd is not None:",
        r"            try:",
        r"                os.chdir(_saved_cwd)",
        r"            except Exception:",
        r"                pass",
        r"        for _k, _prev in _saved_env.items():",
        r"            if _prev is None:",
        r"                os.environ.pop(_k, None)",
        r"            else:",
        r"                os.environ[_k] = _prev",
        r"        sys.stdout, sys.stderr, sys.stdin = _old_out, _old_err, _old_in",
        r"        _cur_id = None",
        r"    if not _timed_out:",
        r"        _emit({'type': 'done', 'id': _rid, 'executionCount': _count})",
    )
)

# Persistent Node.js stateful interpreter worker for JavaScript and TypeScript.
# Uses a dedicated vm.Context for persistent lexical/global state across calls
# and a nonce-framed stdout channel isolated from user console/process output.
_JS_WORKER_SCRIPT = "\n".join(
    (
        r"const vm = require('node:vm');",
        r"const util = require('node:util');",
        r"const path = require('node:path');",
        r"const mod = require('node:module');",
        r"const stream = require('node:stream');",
        r"const { Console } = require('node:console');",
        r"const token = process.env.CW_CODE_INTERPRETER_TOKEN || '';",
        r"delete process.env.CW_CODE_INTERPRETER_TOKEN;",
        r"const FS = '\x1e__CWCI_' + token + '__:';",
        r"const FE = '\x1f\n';",
        r"const protoWrite = process.stdout.write.bind(process.stdout);",
        r"const origEmitWarning = process.emitWarning.bind(process);",
        r"process.emitWarning = (warning, ...args) => {",
        r"  const msg = typeof warning === 'string' ? warning : (warning && warning.message) || '';",
        r"  if (msg.includes('stripTypeScriptTypes')) return;",
        r"  return origEmitWarning(warning, ...args);",
        r"};",
        r"function emit(obj) { protoWrite(FS + JSON.stringify(obj) + FE); }",
        r"let activeId = null;",
        r"let execCount = 0;",
        r"function makeWriter(name) {",
        r"  return new stream.Writable({",
        r"    write(chunk, encoding, cb) {",
        r"      const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);",
        r"      if (text.length > 0 && activeId !== null) emit({ type: name, id: activeId, data: text });",
        r"      cb();",
        r"    },",
        r"  });",
        r"}",
        r"const userStdout = makeWriter('stdout');",
        r"const userStderr = makeWriter('stderr');",
        r"const userConsole = new Console({ stdout: userStdout, stderr: userStderr, colorMode: false });",
        r"const userProcess = new Proxy(process, {",
        r"  get(target, prop) {",
        r"    if (prop === 'stdout') return userStdout;",
        r"    if (prop === 'stderr') return userStderr;",
        r"    if (prop === 'stdin') return stream.Readable.from([]);",
        r"    if (prop === 'exit') return (code = 0) => { const e = new Error('process.exit(' + code + ')'); e.name = 'ProcessExit'; e.code = code; throw e; };",
        r"    const v = Reflect.get(target, prop);",
        r"    return typeof v === 'function' ? v.bind(target) : v;",
        r"  },",
        r"});",
        r"function fmt(val, isMain) {",
        r"  const res = { isMainResult: Boolean(isMain) };",
        r"  try {",
        r"    res.text = typeof val === 'string' ? val : util.inspect(val, { depth: 4, colors: false });",
        r"  } catch {",
        r"    res.text = Object.prototype.toString.call(val);",
        r"  }",
        r"  if (val && (typeof val === 'object' || typeof val === 'function')) {",
        r"    for (const [m, k] of [['_repr_html_', 'html'], ['_repr_markdown_', 'markdown'], ['_repr_svg_', 'svg'], ['_repr_png_', 'png'], ['_repr_jpeg_', 'jpeg']]) {",
        r"      if (typeof val[m] === 'function') {",
        r"        try {",
        r"          let out = val[m]();",
        r"          if (Buffer.isBuffer(out)) out = out.toString('base64');",
        r"          if (typeof out === 'string') res[k] = out;",
        r"        } catch {}",
        r"      }",
        r"    }",
        r"    if (typeof val._repr_json_ === 'function') {",
        r"      try {",
        r"        const out = val._repr_json_();",
        r"        JSON.stringify(out);",
        r"        res.json = out;",
        r"      } catch {}",
        r"    }",
        r"  }",
        r"  return res;",
        r"}",
        r"const sandboxRequire = mod.createRequire(path.join(process.cwd(), 'index.js'));",
        r"const sandboxGlobal = {",
        r"  console: userConsole, process: userProcess, require: sandboxRequire,",
        r"  display: (...objs) => { if (activeId !== null) for (const o of objs) emit({ type: 'result', id: activeId, result: fmt(o, false) }); },",
        r"  Buffer, URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, AbortSignal,",
        r"  setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate,",
        r"  queueMicrotask, structuredClone,",
        r"  fetch: globalThis.fetch, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,",
        r"  crypto: globalThis.crypto, performance: globalThis.performance,",
        r"  __filename: path.join(process.cwd(), 'index.js'), __dirname: process.cwd(),",
        r"};",
        r"sandboxGlobal.global = sandboxGlobal;",
        r"sandboxGlobal.globalThis = sandboxGlobal;",
        r"const vmCtx = vm.createContext(sandboxGlobal);",
        r"async function handleExec(req) {",
        r"  const rid = req.id;",
        r"  const tms = typeof req.timeoutMs === 'number' && req.timeoutMs > 0 ? Math.ceil(req.timeoutMs) : undefined;",
        r"  const env = req.env && typeof req.env === 'object' ? req.env : {};",
        r"  const reqCwd = typeof req.cwd === 'string' && req.cwd.length > 0 ? req.cwd : undefined;",
        r"  const savedEnv = Object.create(null);",
        r"  let savedCwd;",
        r"  execCount += 1;",
        r"  activeId = rid;",
        r"  let timedOut = false;",
        r"  const startedAt = Date.now();",
        r"  try {",
        r"    if (reqCwd !== undefined) {",
        r"      savedCwd = process.cwd();",
        r"      process.chdir(reqCwd);",
        r"    }",
        r"    for (const [k, v] of Object.entries(env)) {",
        r"      savedEnv[k] = Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined;",
        r"      process.env[k] = String(v);",
        r"    }",
        r"    let source = String(req.code ?? '');",
        r"    if (req.language === 'typescript') {",
        r"      if (typeof mod.stripTypeScriptTypes !== 'function') {",
        r"        const e = new Error('TypeScript execution requires Node.js >= 22.13 with module.stripTypeScriptTypes');",
        r"        e.name = 'UnsupportedRuntimeError';",
        r"        throw e;",
        r"      }",
        r"      source = mod.stripTypeScriptTypes(source, { mode: 'strip' });",
        r"    }",
        r"    const runOpts = tms !== undefined ? { filename: '<cell>', timeout: tms, breakOnSigint: true } : { filename: '<cell>' };",
        r"    let val;",
        r"    try {",
        r"      val = vm.runInContext(source, vmCtx, runOpts);",
        r"    } catch (err) {",
        r"      if (err && err.name === 'SyntaxError' && /await is only valid/i.test(String(err.message))) {",
        r"        try {",
        r"          val = vm.runInContext('(async () => { return (\n' + source + '\n); })()', vmCtx, runOpts);",
        r"        } catch (exprErr) {",
        r"          if (exprErr && exprErr.name === 'SyntaxError') {",
        r"            val = vm.runInContext('(async () => {\n' + source + '\n})()', vmCtx, runOpts);",
        r"          } else {",
        r"            throw exprErr;",
        r"          }",
        r"        }",
        r"      } else {",
        r"        throw err;",
        r"      }",
        r"    }",
        r"    if (val && (typeof val === 'object' || typeof val === 'function') && typeof val.then === 'function') {",
        r"      if (tms !== undefined) {",
        r"        const remaining = Math.max(1, tms - (Date.now() - startedAt));",
        r"        let timer;",
        r"        try {",
        r"          val = await Promise.race([val, new Promise((_, rej) => { timer = setTimeout(() => { const e = new Error('code execution timed out'); e.code = 'ERR_SCRIPT_EXECUTION_TIMEOUT'; rej(e); }, remaining); })]);",
        r"        } finally {",
        r"          clearTimeout(timer);",
        r"        }",
        r"      } else {",
        r"        val = await val;",
        r"      }",
        r"    }",
        r"    if (val !== undefined) {",
        r"      sandboxGlobal._ = val;",
        r"      emit({ type: 'result', id: rid, result: fmt(val, true) });",
        r"    }",
        r"  } catch (err) {",
        r"    if (err && err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {",
        r"      timedOut = true;",
        r"      emit({ type: 'timeout', id: rid, message: String(err.message || 'code execution timed out') });",
        r"    } else {",
        r"      const name = err && typeof err === 'object' && err.name ? String(err.name) : typeof err;",
        r"      const value = err && typeof err === 'object' && err.message !== undefined ? String(err.message) : String(err);",
        r"      const tb = err && typeof err === 'object' && err.stack ? String(err.stack) : name + ': ' + value;",
        r"      emit({ type: 'error', id: rid, name, value, traceback: tb });",
        r"    }",
        r"  } finally {",
        r"    if (savedCwd !== undefined) {",
        r"      try { process.chdir(savedCwd); } catch {}",
        r"    }",
        r"    for (const [k, prev] of Object.entries(savedEnv)) {",
        r"      if (prev === undefined) delete process.env[k];",
        r"      else process.env[k] = prev;",
        r"    }",
        r"    activeId = null;",
        r"  }",
        r"  if (!timedOut) emit({ type: 'done', id: rid, executionCount: execCount });",
        r"}",
        r"let buf = '';",
        r"const queue = [];",
        r"let busy = false;",
        r"async function drainQueue() {",
        r"  if (busy) return;",
        r"  busy = true;",
        r"  try {",
        r"    while (queue.length > 0) {",
        r"      const req = queue.shift();",
        r"      if (req.type === 'close') { process.exit(0); }",
        r"      if (req.type === 'exec') { await handleExec(req); }",
        r"    }",
        r"  } finally {",
        r"    busy = false;",
        r"  }",
        r"}",
        r"process.stdin.setEncoding('utf8');",
        r"process.stdin.on('data', (chunk) => {",
        r"  buf += chunk;",
        r"  let idx;",
        r"  while ((idx = buf.indexOf('\n')) !== -1) {",
        r"    const line = buf.slice(0, idx).trim();",
        r"    buf = buf.slice(idx + 1);",
        r"    if (!line) continue;",
        r"    try { queue.push(JSON.parse(line)); } catch {}",
        r"  }",
        r"  void drainQueue();",
        r"});",
        r"process.stdin.on('end', () => { process.exit(0); });",
        r"emit({ type: 'ready', language: process.env.CW_CODE_INTERPRETER_LANG || 'javascript', runtimeVersion: process.versions.node });",
    )
)


def _worker_command_for(language: NormalizedCodeLanguage) -> list[str]:
    if language == "python":
        return ["python3", "-u", "-c", _PYTHON_WORKER_SCRIPT]
    return ["node", "-e", _JS_WORKER_SCRIPT]


def _trailing_prefix_length(text: str, prefix: str) -> int:
    max_check = min(len(text), len(prefix) - 1)
    for length in range(max_check, 0, -1):
        if text.endswith(prefix[:length]):
            return length
    return 0


class _FrameStreamParser:
    def __init__(self, token: str) -> None:
        self._frame_start = f"\x1e__CWCI_{token}__:"
        self._frame_end = "\x1f\n"
        self._buffer = ""

    def feed(
        self,
        chunk: str,
        on_frame: Callable[[dict[str, Any]], None],
        on_raw_stdout: Callable[[str], None],
    ) -> None:
        self._buffer += chunk
        while self._buffer:
            start_idx = self._buffer.find(self._frame_start)
            if start_idx == -1:
                keep = _trailing_prefix_length(self._buffer, self._frame_start)
                safe_len = len(self._buffer) - keep
                if safe_len > 0:
                    on_raw_stdout(self._buffer[:safe_len])
                    self._buffer = self._buffer[safe_len:]
                return
            if start_idx > 0:
                on_raw_stdout(self._buffer[:start_idx])
                self._buffer = self._buffer[start_idx:]
            payload_start = len(self._frame_start)
            end_idx = self._buffer.find(self._frame_end, payload_start)
            if end_idx == -1:
                return
            raw_json = self._buffer[payload_start:end_idx]
            self._buffer = self._buffer[end_idx + len(self._frame_end) :]
            try:
                parsed = json.loads(raw_json)
            except Exception:
                continue
            if isinstance(parsed, dict) and isinstance(parsed.get("type"), str):
                on_frame(parsed)

    def flush_raw(self, on_raw_stdout: Callable[[str], None]) -> None:
        if self._buffer and not self._buffer.startswith(self._frame_start):
            on_raw_stdout(self._buffer)
            self._buffer = ""


def _wait_cancellable(
    seconds: float,
    cancel: threading.Event | None,
    closed_event: threading.Event,
) -> None:
    if closed_event.is_set():
        return
    if cancel is not None and cancel.is_set():
        raise CancelledError("code execution was cancelled")
    if seconds <= 0:
        return
    if cancel is None:
        closed_event.wait(timeout=seconds)
        return
    if cancel.wait(timeout=seconds):
        raise CancelledError("code execution was cancelled")


class CodeContext:
    """Persistent stateful interpreter context backed by a durable Sandbox session."""

    def __init__(
        self,
        commands: SandboxCommands,
        sandbox_id: str,
        language: NormalizedCodeLanguage,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        on_dispose: Callable[[CodeContext], None] | None = None,
    ) -> None:
        self._commands = commands
        self._sandbox_id = sandbox_id
        self.language: NormalizedCodeLanguage = language
        self.cwd = cwd
        self._initial_env = dict(env) if env is not None else None
        self._on_dispose = on_dispose

        self._exec_lock = threading.Lock()
        self._handle_lock = threading.Lock()
        self._closed_event = threading.Event()

        self._handle: CommandHandle | None = None
        self._parser: _FrameStreamParser | None = None
        self._stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._cursor = 0
        self._request_seq = 0
        self._closed = False
        self._runtime_version: str | None = None
        self._id = ""

    @property
    def id(self) -> str:
        """Durable session ID backing this context."""
        return self._id

    @property
    def environment_id(self) -> str:
        """Underlying Sandbox ID that owns this context."""
        return self._sandbox_id

    @property
    def runtime_version(self) -> str | None:
        """Interpreter runtime version reported on startup (e.g. ``'3.12.7'`` or ``'22.14.0'``)."""
        return self._runtime_version

    @property
    def closed(self) -> bool:
        """True after ``close()`` or ``sandbox.destroy_code_context(...)`` has terminated this context."""
        return self._closed

    def _initialize(self, request_timeout: float | None = None) -> None:
        timeout_sec = (
            _validate_positive_number(request_timeout, "request_timeout")
            if request_timeout is not None
            else _DEFAULT_READY_TIMEOUT_SEC
        )
        with self._exec_lock:
            if self._closed:
                raise CodewireError(0, "codewire: code context is closed")
            self._launch_worker(timeout_sec)

    def run(
        self,
        code: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        on_result: Callable[[ExecutionResult], Any] | None = None,
        on_error: Callable[[ExecutionError], Any] | None = None,
    ) -> CodeExecution:
        """Execute code in this persistent context, preserving state across calls."""
        if not isinstance(code, str):
            raise TypeError("codewire: code must be a string")
        timeout_sec = (
            _validate_positive_number(timeout, "timeout")
            if timeout is not None
            else _DEFAULT_EXEC_TIMEOUT_SEC
        )
        if cancel is not None and cancel.is_set():
            raise CancelledError("code execution was cancelled")

        with self._exec_lock:
            if self._closed:
                raise CodewireError(0, "codewire: code context is closed")
            if cancel is not None and cancel.is_set():
                raise CancelledError("code execution was cancelled")
            if self._handle is None or self._parser is None:
                self._launch_worker(_DEFAULT_READY_TIMEOUT_SEC, cancel=cancel)
            return self._execute_in_worker(
                code,
                timeout_sec,
                cwd=cwd,
                env=env,
                cancel=cancel,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                on_result=on_result,
                on_error=on_error,
            )

    def restart(self, *, request_timeout: float | None = None) -> None:
        """Stop the underlying interpreter process and launch a fresh isolated runtime."""
        timeout_sec = (
            _validate_positive_number(request_timeout, "request_timeout")
            if request_timeout is not None
            else _DEFAULT_READY_TIMEOUT_SEC
        )
        with self._exec_lock:
            if self._closed:
                raise CodewireError(0, "codewire: code context is closed")
            self._terminate_handle()
            self._launch_worker(timeout_sec)

    def close(self) -> None:
        """Stop the underlying durable interpreter session and release this context."""
        if self._closed:
            return
        self._closed = True
        self._closed_event.set()
        if self._on_dispose is not None:
            self._on_dispose(self)
        self._terminate_handle()

    def _invalidate_local(self) -> None:
        """Mark locally closed without issuing an RPC (used after sandbox stop/delete)."""
        self._closed = True
        self._closed_event.set()
        with self._handle_lock:
            self._handle = None
            self._parser = None
            self._cursor = 0

    def __enter__(self) -> CodeContext:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"<CodeContext id={self._id!r} language={self.language!r} "
            f"closed={self._closed!r}>"
        )

    def _launch_worker(
        self,
        timeout_sec: float,
        *,
        cancel: threading.Event | None = None,
    ) -> None:
        token = secrets.token_hex(16)
        env: dict[str, str] = dict(self._initial_env or {})
        env["CW_CODE_INTERPRETER_TOKEN"] = token
        env["CW_CODE_INTERPRETER_LANG"] = self.language

        handle = self._commands.run(
            _worker_command_for(self.language),
            background=True,
            cwd=self.cwd,
            env=env,
        )
        parser = _FrameStreamParser(token)
        with self._handle_lock:
            self._handle = handle
            self._parser = parser
            self._stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            self._stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            self._cursor = 0
            self._id = handle.session_id

        deadline = time.monotonic() + timeout_sec
        ready = False
        startup_stderr: list[str] = []
        poll_sec = _INITIAL_POLL_SEC
        idle_polls = 0

        def on_frame(frame: dict[str, Any]) -> None:
            nonlocal ready
            if frame.get("type") == "ready":
                ready = True
                version = frame.get("runtimeVersion")
                if isinstance(version, str) and version:
                    self._runtime_version = version

        def on_stderr(err_text: str) -> None:
            startup_stderr.append(err_text)

        def should_stop() -> bool:
            return (
                ready
                or self._closed
                or (cancel is not None and cancel.is_set())
                or time.monotonic() >= deadline
            )

        try:
            while not ready:
                if self._closed:
                    raise CodewireError(0, "codewire: code context was closed during startup")
                if cancel is not None and cancel.is_set():
                    raise CancelledError("code execution was cancelled")
                if time.monotonic() >= deadline:
                    raise CodewireTimeoutError(
                        f"code interpreter ({self.language}) did not become ready within {timeout_sec:g}s",
                        reason="TIMEOUT",
                    )

                got_data = self._drain_output(
                    handle,
                    parser,
                    on_frame,
                    lambda _text: None,
                    on_stderr,
                    should_stop,
                )
                if ready:
                    return
                if self._closed:
                    raise CodewireError(0, "codewire: code context was closed during startup")
                if cancel is not None and cancel.is_set():
                    raise CancelledError("code execution was cancelled")
                if time.monotonic() >= deadline:
                    raise CodewireTimeoutError(
                        f"code interpreter ({self.language}) did not become ready within {timeout_sec:g}s",
                        reason="TIMEOUT",
                    )

                if got_data:
                    poll_sec = _INITIAL_POLL_SEC
                    idle_polls = 0
                    continue

                idle_polls += 1
                if idle_polls == 1 or idle_polls % _STATUS_CHECK_POLL_STRIDE == 0:
                    status = handle.status()
                    if status.state in _TERMINAL_SESSION_STATES:
                        self._drain_output(
                            handle,
                            parser,
                            on_frame,
                            lambda _text: None,
                            on_stderr,
                            lambda: ready,
                        )
                        tail_err = self._stderr_decoder.decode(b"", final=True)
                        if tail_err:
                            on_stderr(tail_err)
                        if ready:
                            return
                        detail = (
                            "".join(startup_stderr).strip()
                            or status.status_message
                            or f"state {status.state}"
                        )
                        exit_label = (
                            str(status.exit_code)
                            if status.exit_code is not None
                            else "unknown"
                        )
                        raise CodewireError(
                            0,
                            f"code interpreter ({self.language}) failed to start "
                            f"(exit {exit_label}): {detail}",
                        )

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CodewireTimeoutError(
                        f"code interpreter ({self.language}) did not become ready within {timeout_sec:g}s",
                        reason="TIMEOUT",
                    )
                _wait_cancellable(min(poll_sec, remaining), cancel, self._closed_event)
                poll_sec = min(_MAX_POLL_SEC, poll_sec * 2)
        except Exception:
            self._terminate_handle()
            raise

    def _execute_in_worker(
        self,
        code: str,
        timeout_sec: float,
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        cancel: threading.Event | None,
        on_stdout: Callable[[str], Any] | None,
        on_stderr: Callable[[str], Any] | None,
        on_result: Callable[[ExecutionResult], Any] | None,
        on_error: Callable[[ExecutionError], Any] | None,
    ) -> CodeExecution:
        handle = self._handle
        parser = self._parser
        if handle is None or parser is None:
            raise CodewireError(0, "codewire: code context worker is not running")

        self._request_seq += 1
        req_id = self._request_seq
        timeout_ms = math.ceil(timeout_sec * 1000)
        request_obj: dict[str, Any] = {
            "type": "exec",
            "id": req_id,
            "language": self.language,
            "code": code,
            "timeoutMs": timeout_ms,
        }
        if env is not None:
            request_obj["env"] = dict(env)
        if cwd is not None:
            request_obj["cwd"] = cwd
        payload = json.dumps(request_obj, separators=(",", ":")) + "\n"

        self._write_stdin_chunked(handle, payload)

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        results: list[ExecutionResult] = []
        exec_error: ExecutionError | None = None
        done = False
        worker_timed_out = False
        timeout_message = f"code execution timed out after {timeout_sec:g}s"
        execution_count = req_id

        def push_stdout(text: str) -> None:
            if not text:
                return
            stdout_chunks.append(text)
            if on_stdout is not None:
                on_stdout(text)

        def push_stderr(text: str) -> None:
            if not text:
                return
            stderr_chunks.append(text)
            if on_stderr is not None:
                on_stderr(text)

        def on_frame(frame: dict[str, Any]) -> None:
            nonlocal exec_error, done, worker_timed_out, timeout_message, execution_count
            if frame.get("id") != req_id:
                return
            ftype = frame.get("type")
            if ftype == "stdout":
                data = frame.get("data")
                if isinstance(data, str):
                    push_stdout(data)
            elif ftype == "stderr":
                data = frame.get("data")
                if isinstance(data, str):
                    push_stderr(data)
            elif ftype == "result":
                raw_result = frame.get("result")
                if isinstance(raw_result, Mapping):
                    parsed = _result_from_frame(raw_result)
                    results.append(parsed)
                    if on_result is not None:
                        on_result(parsed)
            elif ftype == "error":
                exec_error = ExecutionError(
                    name=str(frame.get("name") or "Error"),
                    value=str(frame.get("value") if frame.get("value") is not None else ""),
                    traceback=str(
                        frame.get("traceback") if frame.get("traceback") is not None else ""
                    ),
                )
                if on_error is not None:
                    on_error(exec_error)
            elif ftype == "timeout":
                worker_timed_out = True
                msg = frame.get("message")
                if isinstance(msg, str) and msg:
                    timeout_message = msg
            elif ftype == "done":
                done = True
                count = frame.get("executionCount")
                if isinstance(count, int) and not isinstance(count, bool):
                    execution_count = count

        # Give the in-worker soft timeout (SIGALRM / V8 timeout) a short grace window
        # to cleanly interrupt and preserve state before escalating to a session kill.
        hard_deadline = time.monotonic() + timeout_sec + _WORKER_TIMEOUT_GRACE_SEC
        poll_sec = _INITIAL_POLL_SEC
        idle_polls = 0

        def should_stop() -> bool:
            return (
                done
                or worker_timed_out
                or self._closed
                or (cancel is not None and cancel.is_set())
                or time.monotonic() >= hard_deadline
            )

        while not done and not worker_timed_out:
            if self._closed:
                raise CodewireError(0, "codewire: code context was closed during execution")
            if cancel is not None and cancel.is_set():
                self._terminate_handle()
                raise CancelledError("code execution was cancelled")
            if time.monotonic() >= hard_deadline:
                self._terminate_handle()
                raise CodewireTimeoutError(
                    f"code execution timed out after {timeout_sec:g}s",
                    reason="TIMEOUT",
                )

            got_data = self._drain_output(
                handle,
                parser,
                on_frame,
                push_stdout,
                push_stderr,
                should_stop,
            )
            if done or worker_timed_out:
                break
            if self._closed:
                raise CodewireError(0, "codewire: code context was closed during execution")
            if cancel is not None and cancel.is_set():
                self._terminate_handle()
                raise CancelledError("code execution was cancelled")
            if time.monotonic() >= hard_deadline:
                self._terminate_handle()
                raise CodewireTimeoutError(
                    f"code execution timed out after {timeout_sec:g}s",
                    reason="TIMEOUT",
                )

            if got_data:
                poll_sec = _INITIAL_POLL_SEC
                idle_polls = 0
                continue

            idle_polls += 1
            if idle_polls == 1 or idle_polls % _STATUS_CHECK_POLL_STRIDE == 0:
                status = handle.status()
                if status.state in _TERMINAL_SESSION_STATES:
                    self._drain_output(
                        handle,
                        parser,
                        on_frame,
                        push_stdout,
                        push_stderr,
                        lambda: done or worker_timed_out,
                    )
                    tail_out = self._stdout_decoder.decode(b"", final=True)
                    if tail_out:
                        parser.feed(tail_out, on_frame, push_stdout)
                    tail_err = self._stderr_decoder.decode(b"", final=True)
                    if tail_err:
                        push_stderr(tail_err)
                    parser.flush_raw(push_stdout)
                    if done or worker_timed_out:
                        break
                    self._terminate_handle()
                    detail = (
                        "".join(stderr_chunks).strip()
                        or status.status_message
                        or f"session transitioned to {status.state}"
                    )
                    exit_label = (
                        str(status.exit_code)
                        if status.exit_code is not None
                        else "unknown"
                    )
                    raise CodewireError(
                        0,
                        f"code interpreter ({self.language}) exited unexpectedly "
                        f"(exit {exit_label}): {detail}",
                    )

            remaining = hard_deadline - time.monotonic()
            if remaining <= 0:
                self._terminate_handle()
                raise CodewireTimeoutError(
                    f"code execution timed out after {timeout_sec:g}s",
                    reason="TIMEOUT",
                )

            try:
                _wait_cancellable(min(poll_sec, remaining), cancel, self._closed_event)
            except CancelledError:
                self._terminate_handle()
                raise
            poll_sec = min(_MAX_POLL_SEC, poll_sec * 2)

        if worker_timed_out:
            raise CodewireTimeoutError(timeout_message, reason="TIMEOUT")

        main_result = next((entry for entry in results if entry.is_main_result), None)
        return CodeExecution(
            language=self.language,
            context_id=self._id,
            execution_count=execution_count,
            text=main_result.text if main_result is not None else None,
            stdout="".join(stdout_chunks),
            stderr="".join(stderr_chunks),
            logs=ExecutionLogs(stdout=stdout_chunks, stderr=stderr_chunks),
            results=results,
            error=exec_error,
        )

    def _drain_output(
        self,
        handle: CommandHandle,
        parser: _FrameStreamParser,
        on_frame: Callable[[dict[str, Any]], None],
        on_raw_stdout: Callable[[str], None],
        on_stderr: Callable[[str], None],
        should_stop: Callable[[], bool],
    ) -> bool:
        received_any = False
        while not should_stop():
            before_cursor = self._cursor
            page = handle.read_output(offset=self._cursor, allow_history_gap=True)
            stopped_early = False
            for chunk in page.chunks:
                received_any = True
                if chunk.stream == "stderr":
                    text = self._stderr_decoder.decode(chunk.data, final=False)
                    if text:
                        on_stderr(text)
                else:
                    text = self._stdout_decoder.decode(chunk.data, final=False)
                    if text:
                        parser.feed(text, on_frame, on_raw_stdout)
                self._cursor = chunk.next_offset
                if should_stop():
                    stopped_early = True
                    break
            if not stopped_early and page.next_offset > self._cursor:
                self._cursor = page.next_offset
            advanced = self._cursor > before_cursor
            if stopped_early or not advanced or not page.chunks or page.eof or should_stop():
                return received_any
        return received_any

    @staticmethod
    def _write_stdin_chunked(handle: CommandHandle, text: str) -> None:
        raw = text.encode("utf-8")
        for offset in range(0, len(raw), _STDIN_CHUNK_BYTES):
            handle.send_stdin(raw[offset : offset + _STDIN_CHUNK_BYTES])

    def _terminate_handle(self) -> None:
        with self._handle_lock:
            current = self._handle
            self._handle = None
            self._parser = None
            self._cursor = 0
        if current is None:
            return
        try:
            current.kill()
        except Exception:
            # Session may already be stopped or Sandbox deleted; cleanup is best-effort.
            pass


class _SandboxCodeInterpreter:
    """Manages default and explicit ``CodeContext`` instances owned by a ``Sandbox``."""

    def __init__(self, commands: SandboxCommands, sandbox_id: str) -> None:
        self._commands = commands
        self._sandbox_id = sandbox_id
        self._lock = threading.Lock()
        self._default_contexts: dict[NormalizedCodeLanguage, CodeContext] = {}
        self._contexts: set[CodeContext] = set()

    def create_context(
        self,
        *,
        language: CodeLanguage = "python",
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        request_timeout: float | None = None,
    ) -> CodeContext:
        normalized = normalize_code_language(language)
        context = CodeContext(
            self._commands,
            self._sandbox_id,
            normalized,
            cwd=cwd,
            env=env,
            on_dispose=self._unregister,
        )
        with self._lock:
            self._contexts.add(context)
        try:
            context._initialize(request_timeout)
        except Exception:
            with self._lock:
                self._contexts.discard(context)
            context._invalidate_local()
            raise
        return context

    def run_code(
        self,
        code: str,
        *,
        language: CodeLanguage | None = None,
        context: CodeContext | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
        on_result: Callable[[ExecutionResult], Any] | None = None,
        on_error: Callable[[ExecutionError], Any] | None = None,
    ) -> CodeExecution:
        if not isinstance(code, str):
            raise TypeError("codewire: code must be a string")
        if context is not None:
            if context.environment_id != self._sandbox_id:
                raise ValueError("codewire: code context belongs to a different sandbox")
            if language is not None:
                requested = normalize_code_language(language)
                if requested != context.language:
                    raise ValueError(
                        f'codewire: language "{requested}" does not match context language "{context.language}"'
                    )
            return context.run(
                code,
                cwd=cwd,
                env=env,
                timeout=timeout,
                cancel=cancel,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                on_result=on_result,
                on_error=on_error,
            )

        normalized = normalize_code_language(language if language is not None else "python")
        with self._lock:
            target = self._default_contexts.get(normalized)
            if target is None or target.closed:
                target = CodeContext(
                    self._commands,
                    self._sandbox_id,
                    normalized,
                    cwd=cwd,
                    on_dispose=self._unregister,
                )
                self._default_contexts[normalized] = target
                self._contexts.add(target)
        return target.run(
            code,
            cwd=cwd,
            env=env,
            timeout=timeout,
            cancel=cancel,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            on_result=on_result,
            on_error=on_error,
        )

    def list_contexts(self) -> list[CodeContext]:
        with self._lock:
            return [ctx for ctx in self._contexts if not ctx.closed and ctx.id != ""]

    def destroy_context(self, context_or_id: CodeContext | str) -> None:
        if isinstance(context_or_id, str):
            with self._lock:
                target = next(
                    (ctx for ctx in self._contexts if ctx.id == context_or_id),
                    None,
                )
            if target is None:
                raise NotFoundError(f'code context "{context_or_id}" not found')
        elif isinstance(context_or_id, CodeContext):
            target = context_or_id
        else:
            raise TypeError("codewire: context must be a CodeContext or session ID string")

        if target.environment_id != self._sandbox_id:
            raise ValueError("codewire: code context belongs to a different sandbox")
        target.close()

    def close_all(self) -> None:
        with self._lock:
            active = list(self._contexts)
            self._default_contexts.clear()
            self._contexts.clear()
        for ctx in active:
            ctx.close()

    def clear_local_state(self) -> None:
        with self._lock:
            active = list(self._contexts)
            self._default_contexts.clear()
            self._contexts.clear()
        for ctx in active:
            ctx._invalidate_local()

    def _unregister(self, ctx: CodeContext) -> None:
        with self._lock:
            self._contexts.discard(ctx)
            if self._default_contexts.get(ctx.language) is ctx:
                self._default_contexts.pop(ctx.language, None)

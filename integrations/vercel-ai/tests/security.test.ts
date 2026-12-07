import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CodewireSandboxError,
  OutputLimitExceededError,
  PathTraversalError,
} from "../src/errors.ts";
import {
  enforceOutputCap,
  normalizeCommandInput,
  readStreamWithLimit,
  resolveSandboxPath,
  shellJoin,
  shellQuote,
  sliceTextLines,
  truncateUtf8,
  validateEnvMap,
  validateHeaders,
  validatePort,
  validatePorts,
  validateSafeEntryName,
} from "../src/security.ts";

describe("security: path confinement and entry validation", () => {
  it("resolves safe relative and absolute paths inside allowed roots", () => {
    assert.equal(resolveSandboxPath("src/index.ts", "/workspace", ["/workspace"]), "/workspace/src/index.ts");
    assert.equal(resolveSandboxPath("./a/../b/file.txt", "/workspace", ["/workspace"]), "/workspace/b/file.txt");
    assert.equal(resolveSandboxPath("/workspace/sub/", "/workspace", ["/workspace"]), "/workspace/sub");
    assert.equal(resolveSandboxPath(".", "/workspace", ["/workspace"]), "/workspace");
    assert.equal(
      resolveSandboxPath("/tmp/scratch.txt", "/workspace", ["/workspace", "/tmp"]),
      "/tmp/scratch.txt",
    );
  });

  it("refuses path traversal escaping allowed roots", () => {
    for (const bad of [
      "../etc/passwd",
      "a/../../etc/shadow",
      "/etc/passwd",
      "/workspace-other/secret",
      "/workspace/../root/.ssh/id_rsa",
    ]) {
      assert.throws(
        () => resolveSandboxPath(bad, "/workspace", ["/workspace"]),
        PathTraversalError,
        `expected traversal rejection for ${bad}`,
      );
    }
  });

  it("refuses empty paths, NUL bytes, control chars, and backslashes", () => {
    for (const bad of ["", "   ", "foo\x00bar", "foo\nbar", "foo\rbar", "..\\..\\etc\\passwd", "a\\b"]) {
      assert.throws(
        () => resolveSandboxPath(bad, "/workspace", ["/workspace"]),
        PathTraversalError,
      );
    }
  });

  it("validates remote directory entry names strictly", () => {
    assert.equal(validateSafeEntryName("README.md"), "README.md");
    assert.equal(validateSafeEntryName(".env.example"), ".env.example");
    for (const bad of ["", ".", "..", "a/b", "../x", "a\\b", "bad\x00name", "bad\nname"]) {
      assert.throws(() => validateSafeEntryName(bad), PathTraversalError);
    }
  });
});

describe("security: POSIX argument quoting and command normalization", () => {
  it("quotes shell metacharacters safely without executing substitutions", () => {
    assert.equal(shellQuote("simple-arg_1.txt"), "simple-arg_1.txt");
    assert.equal(shellQuote(""), "''");
    assert.equal(shellQuote("hello world"), "'hello world'");
    assert.equal(shellQuote("it's"), "'it'\\''s'");
    assert.equal(shellQuote("$(rm -rf /)"), "'$(rm -rf /)'");
    assert.equal(shellQuote("`id`; cat /etc/passwd"), "'`id`; cat /etc/passwd'");
    assert.equal(
      shellJoin(["grep", "-F", "a'b $(whoami)", "my file.txt"]),
      "grep -F 'a'\\''b $(whoami)' 'my file.txt'",
    );
  });

  it("rejects NUL bytes in shellQuote and command inputs", () => {
    assert.throws(() => shellQuote("abc\x00def"), CodewireSandboxError);
    assert.throws(() => normalizeCommandInput(""), CodewireSandboxError);
    assert.throws(() => normalizeCommandInput("echo\x00hi"), CodewireSandboxError);
    assert.throws(() => normalizeCommandInput([]), CodewireSandboxError);
    assert.throws(() => normalizeCommandInput(["ls"], ["-la"]), CodewireSandboxError);
    assert.deepEqual(normalizeCommandInput("git", ["status", "--short"]), ["git", "status", "--short"]);
    assert.deepEqual(normalizeCommandInput(["node", "-v"]), ["node", "-v"]);
    assert.equal(normalizeCommandInput("echo hello"), "echo hello");
  });
});

describe("security: UTF-8 byte caps, stream limits, and line slicing", () => {
  it("truncates multi-byte UTF-8 cleanly without corrupting code points", () => {
    const text = "a😀b"; // 'a' (1) + '😀' (4) + 'b' (1) = 6 bytes
    assert.equal(truncateUtf8(text, 6), "a😀b");
    assert.equal(truncateUtf8(text, 5), "a😀");
    assert.equal(truncateUtf8(text, 4), "a");
    assert.equal(truncateUtf8(text, 2), "a");
    assert.equal(truncateUtf8(text, 1), "a");
    assert.equal(truncateUtf8(text, 0), "");
  });

  it("enforces combined stdout + stderr output byte caps", () => {
    const ok = enforceOutputCap("hello", "world", 10, "throw");
    assert.deepEqual(ok, { stdout: "hello", stderr: "world" });

    assert.throws(
      () => enforceOutputCap("123456", "78901", 10, "throw"),
      (err: unknown) => {
        assert.ok(err instanceof OutputLimitExceededError);
        assert.equal(err.limitBytes, 10);
        assert.equal(err.actualBytes, 11);
        assert.equal(err.truncatedStdout, "123456");
        assert.equal(err.truncatedStderr, "7890");
        return true;
      },
    );

    const truncated = enforceOutputCap("123456", "78901", 10, "truncate");
    assert.deepEqual(truncated, { stdout: "123456", stderr: "7890" });
  });

  it("aborts streaming reads as soon as maxBytes is exceeded", async () => {
    let chunksPulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        controller.enqueue(new Uint8Array([1, 2, 3, 4]));
      },
    });
    await assert.rejects(
      () => readStreamWithLimit(stream, 6),
      OutputLimitExceededError,
    );
    assert.ok(chunksPulled <= 3, "stream should cancel immediately once cap exceeded");
  });

  it("slices 1-based inclusive text lines and rejects invalid bounds", () => {
    const content = "l1\nl2\nl3\nl4";
    assert.equal(sliceTextLines(content, 2, 3), "l2\nl3");
    assert.equal(sliceTextLines(content, 3), "l3\nl4");
    assert.equal(sliceTextLines(content, undefined, 2), "l1\nl2");
    assert.throws(() => sliceTextLines(content, 0, 2), CodewireSandboxError);
    assert.throws(() => sliceTextLines(content, 3, 2), CodewireSandboxError);
  });
});

describe("security: env, port, and header validation", () => {
  it("validates env maps, ports, and HTTP headers", () => {
    assert.deepEqual(validateEnvMap({ FOO: "bar" }), { FOO: "bar" });
    assert.throws(() => validateEnvMap({ "BAD=KEY": "1" }), CodewireSandboxError);
    assert.throws(() => validateEnvMap({ "": "1" }), CodewireSandboxError);
    assert.throws(() => validateEnvMap({ OK: "bad\x00val" }), CodewireSandboxError);

    assert.equal(validatePort(3000), 3000);
    assert.deepEqual(validatePorts([4000, 3000, 4000]), [4000, 3000]);
    for (const bad of [0, -1, 65536, 3.14, Number.NaN]) {
      assert.throws(() => validatePort(bad), CodewireSandboxError);
    }

    assert.deepEqual(validateHeaders({ "X-Sandbox-Token": "abc" }), { "X-Sandbox-Token": "abc" });
    assert.throws(() => validateHeaders({ "Bad Header": "1" }), CodewireSandboxError);
    assert.throws(() => validateHeaders({ "X-Test": "a\r\nb" }), CodewireSandboxError);
  });
});

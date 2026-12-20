import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assertTarballSelfContained,
  buildPublishedPackageJson,
  inlineProtoSchemas,
  loadTypeScript,
} from "./inline-proto.mjs";

const SDK_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(SDK_DIR, "../..");
const PROTO_DIR = path.join(REPO_ROOT, "packages", "codewire-proto-ts");
const ts = loadTypeScript(SDK_DIR);

function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function makeFixtureTrees(root) {
  const packageDir = path.join(root, "pkg");
  const protoDistDir = path.join(root, "proto-dist");
  const protoRoot = path.join(root, "proto-root");

  for (const dir of [
    path.join(packageDir, "dist", "esm", "sub"),
    path.join(packageDir, "dist", "cjs", "sub"),
    path.join(protoDistDir, "esm", "gen", "codewire", "v1"),
    path.join(protoDistDir, "cjs", "gen", "codewire", "v1"),
    protoRoot,
  ]) {
    fs.mkdirSync(dir, { recursive: true });
  }

  fs.writeFileSync(path.join(protoRoot, "LICENSE-APACHE"), "Apache-2.0\n");
  for (const format of ["esm", "cjs"]) {
    fs.writeFileSync(path.join(protoDistDir, format, "package.json"), `{"type":"${format === "esm" ? "module" : "commonjs"}"}\n`);
    fs.writeFileSync(path.join(protoDistDir, format, "index.js"), "export const Root = 1;\n");
    fs.writeFileSync(path.join(protoDistDir, format, "index.d.ts"), "export declare const Root: number;\n");
    fs.writeFileSync(path.join(protoDistDir, format, "gen", "codewire", "v1", "env_pb.js"), "export const Env = 2;\n");
    fs.writeFileSync(path.join(protoDistDir, format, "gen", "codewire", "v1", "env_pb.d.ts"), "export declare const Env: number;\n");
  }

  return { packageDir, protoDistDir, protoRoot };
}

test("inlineProtoSchemas rewrites ESM, CJS, nested, and declaration specifiers without touching comments or strings", () => {
  withTempDir("cw-sdk-inline-unit-", (root) => {
    const { packageDir, protoDistDir, protoRoot } = makeFixtureTrees(root);
    fs.writeFileSync(
      path.join(packageDir, "dist", "esm", "index.js"),
      [
        'import { Root } from "@codewire/proto-ts";',
        'export { Env } from "@codewire/proto-ts/gen/codewire/v1/env_pb";',
        'const label = "@codewire/proto-ts"; // "@codewire/proto-ts"',
        'export const load = () => import("@codewire/proto-ts/gen/codewire/v1/env_pb");',
        "export { Root, label };",
        "",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(packageDir, "dist", "esm", "sub", "nested.d.ts"),
      [
        'import type { Env } from "@codewire/proto-ts/gen/codewire/v1/env_pb";',
        'export type Ref = import("@codewire/proto-ts").Root;',
        "export declare const e: typeof Env;",
        "",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(packageDir, "dist", "cjs", "index.js"),
      [
        'const r = require("@codewire/proto-ts");',
        'const e = require("@codewire/proto-ts/gen/codewire/v1/env_pb");',
        "module.exports = { r, e };",
        "",
      ].join("\n"),
    );

    const rewrites = inlineProtoSchemas({ packageDir, protoDistDir, protoRoot, ts });
    assert.equal(rewrites, 7);

    const esmIndex = fs.readFileSync(path.join(packageDir, "dist", "esm", "index.js"), "utf8");
    assert.match(esmIndex, /from "\.\/_proto\/index\.js"/);
    assert.match(esmIndex, /from "\.\/_proto\/gen\/codewire\/v1\/env_pb\.js"/);
    assert.match(esmIndex, /import\("\.\/_proto\/gen\/codewire\/v1\/env_pb\.js"\)/);
    assert.match(esmIndex, /const label = "@codewire\/proto-ts"; \/\/ "@codewire\/proto-ts"/);

    const nestedDts = fs.readFileSync(path.join(packageDir, "dist", "esm", "sub", "nested.d.ts"), "utf8");
    assert.match(nestedDts, /from "\.\.\/_proto\/gen\/codewire\/v1\/env_pb\.js"/);
    assert.match(nestedDts, /import\("\.\.\/_proto\/index\.js"\)\.Root/);

    const cjsIndex = fs.readFileSync(path.join(packageDir, "dist", "cjs", "index.js"), "utf8");
    assert.match(cjsIndex, /require\("\.\/_proto\/index\.js"\)/);
    assert.match(cjsIndex, /require\("\.\/_proto\/gen\/codewire\/v1\/env_pb\.js"\)/);

    assert.equal(fs.existsSync(path.join(packageDir, "dist", "esm", "_proto", "package.json")), false);
    assert.equal(fs.existsSync(path.join(packageDir, "dist", "cjs", "_proto", "package.json")), false);
    assert.equal(fs.existsSync(path.join(packageDir, "LICENSE-APACHE")), true);
  });
});

test("inlineProtoSchemas refuses missing private schemas and path traversal", () => {
  withTempDir("cw-sdk-inline-reject-", (root) => {
    const { packageDir, protoDistDir, protoRoot } = makeFixtureTrees(root);
    fs.writeFileSync(
      path.join(packageDir, "dist", "esm", "index.js"),
      'import { Admin } from "@codewire/proto-ts/gen/codewire/admin/v1/admin_pb";\n',
    );
    assert.throws(
      () => inlineProtoSchemas({ packageDir, protoDistDir, protoRoot, ts }),
      /no compiled public schema/,
    );

    fs.writeFileSync(
      path.join(packageDir, "dist", "esm", "index.js"),
      'import { Secret } from "@codewire/proto-ts/../secret";\n',
    );
    assert.throws(
      () => inlineProtoSchemas({ packageDir, protoDistDir, protoRoot, ts }),
      /unsupported @codewire\/proto-ts specifier/,
    );
  });
});

test("buildPublishedPackageJson strips @codewire/proto-ts and rejects remaining unpublished deps", () => {
  const protoPackage = { dependencies: { "@bufbuild/protobuf": "2.12.1" } };
  const sdkPackage = {
    name: "@codewire/sdk",
    version: "0.2.3",
    scripts: { build: "node scripts/build.mjs" },
    devDependencies: { typescript: "5.9.3" },
    bundleDependencies: ["@codewire/proto-ts"],
    dependencies: {
      "@bufbuild/protobuf": "2.12.1",
      "@codewire/proto-ts": "file:../../packages/codewire-proto-ts",
      "@connectrpc/connect": "2.1.2",
    },
  };

  const published = buildPublishedPackageJson({ sdkPackage, protoPackage });
  assert.equal(published.scripts, undefined);
  assert.equal(published.devDependencies, undefined);
  assert.equal(published.bundleDependencies, undefined);
  assert.equal(published.bundledDependencies, undefined);
  assert.deepEqual(published.dependencies, {
    "@bufbuild/protobuf": "2.12.1",
    "@connectrpc/connect": "2.1.2",
  });
  assert.ok(published.files.includes("LICENSE-APACHE"));

  assert.throws(
    () =>
      buildPublishedPackageJson({
        sdkPackage: {
          ...sdkPackage,
          dependencies: {
            ...sdkPackage.dependencies,
            "@codewire/internal-helper": "0.1.0",
          },
        },
        protoPackage,
      }),
    /unpublished workspace package: @codewire\/internal-helper/,
  );

  assert.throws(
    () =>
      buildPublishedPackageJson({
        sdkPackage: {
          ...sdkPackage,
          dependencies: {
            ...sdkPackage.dependencies,
            "some-local-pkg": "file:../local",
          },
        },
        protoPackage,
      }),
    /local specifier for some-local-pkg/,
  );
});

test("assertTarballSelfContained rejects tarballs with unpublished @codewire/* deps or unrewritten imports", () => {
  withTempDir("cw-sdk-tarball-reject-", (root) => {
    const pkgDir = path.join(root, "bad-dep");
    fs.mkdirSync(path.join(pkgDir, "dist", "esm"), { recursive: true });
    fs.writeFileSync(
      path.join(pkgDir, "package.json"),
      JSON.stringify({
        name: "@codewire/sdk",
        version: "0.0.0-test",
        files: ["dist"],
        dependencies: { "@codewire/proto-ts": "0.0.0-test" },
      }),
    );
    fs.writeFileSync(path.join(pkgDir, "dist", "esm", "index.js"), "export const ok = true;\n");
    execFileSync("npm", ["pack", "--silent", "--pack-destination", root], { cwd: pkgDir, stdio: "pipe" });
    const badDepTarball = path.join(root, "codewire-sdk-0.0.0-test.tgz");
    assert.throws(
      () => assertTarballSelfContained(badDepTarball, { ts }),
      /unpublished workspace package: @codewire\/proto-ts/,
    );

    const pkgDir2 = path.join(root, "bad-import");
    fs.mkdirSync(path.join(pkgDir2, "dist", "esm"), { recursive: true });
    fs.writeFileSync(
      path.join(pkgDir2, "package.json"),
      JSON.stringify({
        name: "@codewire/sdk",
        version: "0.0.1-test",
        files: ["dist"],
        dependencies: { "@bufbuild/protobuf": "2.12.1" },
      }),
    );
    fs.writeFileSync(
      path.join(pkgDir2, "dist", "esm", "index.js"),
      'export { BadRequestSchema } from "@codewire/proto-ts";\n',
    );
    execFileSync("npm", ["pack", "--silent", "--pack-destination", root], { cwd: pkgDir2, stdio: "pipe" });
    const badImportTarball = path.join(root, "codewire-sdk-0.0.1-test.tgz");
    assert.throws(
      () => assertTarballSelfContained(badImportTarball, { ts }),
      /still references unpublished package @codewire\/proto-ts/,
    );
  });
});

test("npm pack of @codewire/sdk ships zero unpublished @codewire/* dependencies and loads without @codewire/proto-ts", () => {
  withTempDir("cw-sdk-pack-real-", (root) => {
    const protoDistDir = path.join(root, "proto-dist");
    const stageDir = path.join(root, "package");
    fs.mkdirSync(stageDir, { recursive: true });

    // Build SDK dist and public-only proto dist.
    execFileSync("node", [path.join(SDK_DIR, "scripts", "build.mjs")], { cwd: SDK_DIR, stdio: "pipe" });
    execFileSync(
      "node",
      [path.join(PROTO_DIR, "scripts", "build.mjs"), "--public-only", "--out-dir", protoDistDir],
      { cwd: PROTO_DIR, stdio: "pipe" },
    );

    fs.cpSync(path.join(SDK_DIR, "dist"), path.join(stageDir, "dist"), { recursive: true });
    for (const file of ["LICENSE", "README.md", "CHANGELOG.md"]) {
      fs.copyFileSync(path.join(SDK_DIR, file), path.join(stageDir, file));
    }

    const sdkPackage = JSON.parse(fs.readFileSync(path.join(SDK_DIR, "package.json"), "utf8"));
    const protoPackage = JSON.parse(fs.readFileSync(path.join(PROTO_DIR, "package.json"), "utf8"));
    const rewrites = inlineProtoSchemas({
      packageDir: stageDir,
      protoDistDir,
      protoRoot: PROTO_DIR,
      ts,
    });
    assert.ok(rewrites > 0, "expected @codewire/proto-ts imports to be rewritten");

    const published = buildPublishedPackageJson({ sdkPackage, protoPackage });
    fs.writeFileSync(path.join(stageDir, "package.json"), `${JSON.stringify(published, null, 2)}\n`);

    execFileSync("npm", ["pack", "--silent", "--pack-destination", root], { cwd: stageDir, stdio: "pipe" });
    const tarball = path.join(root, `codewire-sdk-${sdkPackage.version}.tgz`);
    assert.ok(fs.existsSync(tarball), `expected packed tarball at ${tarball}`);

    const { packageJson, files } = assertTarballSelfContained(tarball, { ts });
    assert.equal(packageJson.name, "@codewire/sdk");
    assert.equal(packageJson.version, sdkPackage.version);
    for (const dep of Object.keys(packageJson.dependencies ?? {})) {
      assert.equal(dep.startsWith("@codewire/"), false, `unexpected @codewire/* dependency: ${dep}`);
    }
    assert.ok(files.includes("dist/esm/_proto/index.js"));
    assert.ok(files.includes("dist/cjs/_proto/index.js"));
    assert.ok(files.includes("LICENSE-APACHE"));

    // Extract tarball into an isolated runtime directory whose node_modules
    // contains ONLY the public npm runtime dependencies (no @codewire/proto-ts).
    const runtimeDir = path.join(root, "isolated-runtime");
    const sdkInstallDir = path.join(runtimeDir, "node_modules", "@codewire", "sdk");
    fs.mkdirSync(sdkInstallDir, { recursive: true });
    execFileSync("tar", ["-xzf", tarball, "-C", sdkInstallDir, "--strip-components=1"], { stdio: "pipe" });
    for (const scope of ["@bufbuild", "@connectrpc"]) {
      fs.symlinkSync(
        path.join(SDK_DIR, "node_modules", scope),
        path.join(runtimeDir, "node_modules", scope),
      );
    }

    execFileSync(
      "node",
      [
        "--input-type=module",
        "-e",
        'const sdk = await import("@codewire/sdk"); const c = new sdk.Codewire({ apiKey: "cw_example", baseUrl: "https://codewire.example" }); if (!c.sandboxes || !c.environments) process.exit(1); c.close();',
      ],
      { cwd: runtimeDir, stdio: "pipe" },
    );
    execFileSync(
      "node",
      [
        "-e",
        'const sdk = require("@codewire/sdk"); const c = new sdk.Codewire({ apiKey: "cw_example", baseUrl: "https://codewire.example" }); if (!c.sandboxes || !c.environments) process.exit(1); c.close();',
      ],
      { cwd: runtimeDir, stdio: "pipe" },
    );
  });
});

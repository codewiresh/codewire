#!/usr/bin/env node
// Inlines compiled public @codewire/proto-ts schemas into a staged @codewire/sdk
// package directory, rewrites all @codewire/proto-ts imports to relative paths,
// strips unpublished workspace dependencies from the published package.json,
// and verifies packed tarballs are self-contained.
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROTO_PKG = "@codewire/proto-ts";
const PROTO_SUBDIR = "_proto";
const FORBIDDEN_SPEC_PREFIXES = ["file:", "workspace:", "link:"];
const SDK_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function loadTypeScript(sdkDir = SDK_DIR) {
  return createRequire(path.join(sdkDir, "package.json"))("typescript");
}

function walkFiles(dir, { skipDirs = new Set() } = {}) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (skipDirs.has(path.resolve(full))) continue;
      out.push(...walkFiles(full, { skipDirs }));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function toPosixRelative(fromDir, targetFile) {
  let rel = path.relative(fromDir, targetFile).split(path.sep).join("/");
  if (!rel.startsWith(".")) rel = `./${rel}`;
  return rel;
}

function isProtoSpecifier(spec) {
  return spec === PROTO_PKG || spec.startsWith(`${PROTO_PKG}/`);
}

function collectModuleSpecifierLiterals(ts, sourceFile) {
  const literals = [];
  const visit = (node) => {
    let literal;
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      literal = node.moduleSpecifier;
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length === 1
    ) {
      literal = node.arguments[0];
    } else if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "require" &&
      node.arguments.length === 1
    ) {
      literal = node.arguments[0];
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument)
    ) {
      literal = node.argument.literal;
    }
    if (literal && ts.isStringLiteral(literal)) {
      literals.push(literal);
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return literals;
}

function resolveProtoTarget(specifier, protoTreeDir, { isDts, file }) {
  let subpath;
  if (specifier === PROTO_PKG) {
    subpath = "index.js";
  } else {
    const rawSub = specifier.slice(PROTO_PKG.length + 1);
    if (
      !rawSub ||
      rawSub.includes("\\") ||
      rawSub.startsWith("/") ||
      rawSub.split("/").some((segment) => !segment || segment === "." || segment === "..")
    ) {
      throw new Error(`${file}: unsupported ${PROTO_PKG} specifier: ${specifier}`);
    }
    subpath = rawSub.endsWith(".js") ? rawSub : `${rawSub}.js`;
  }
  const resolvedRoot = path.resolve(protoTreeDir);
  const jsTarget = path.resolve(resolvedRoot, subpath);
  if (jsTarget !== resolvedRoot && !jsTarget.startsWith(`${resolvedRoot}${path.sep}`)) {
    throw new Error(`${file}: ${specifier} escapes ${resolvedRoot}`);
  }
  if (!fs.existsSync(jsTarget)) {
    throw new Error(`${file}: ${specifier} has no compiled public schema at ${jsTarget}`);
  }
  if (isDts) {
    const dtsTarget = jsTarget.replace(/\.js$/, ".d.ts");
    if (!fs.existsSync(dtsTarget)) {
      throw new Error(`${file}: ${specifier} has no declaration file at ${dtsTarget}`);
    }
  }
  return jsTarget;
}

export function rewriteProtoSpecifiersInTree(ts, treeDir, protoSubdirName = PROTO_SUBDIR) {
  const protoTreeDir = path.resolve(treeDir, protoSubdirName);
  const files = walkFiles(treeDir, { skipDirs: new Set([protoTreeDir]) }).filter(
    (file) => file.endsWith(".js") || file.endsWith(".d.ts"),
  );
  let rewrittenCount = 0;
  for (const file of files) {
    const isDts = file.endsWith(".d.ts");
    const source = fs.readFileSync(file, "utf8");
    const parsed = ts.createSourceFile(
      file,
      source,
      ts.ScriptTarget.ES2022,
      true,
      isDts ? ts.ScriptKind.TS : ts.ScriptKind.JS,
    );
    const edits = [];
    for (const literal of collectModuleSpecifierLiterals(ts, parsed)) {
      if (!isProtoSpecifier(literal.text)) continue;
      const target = resolveProtoTarget(literal.text, protoTreeDir, { isDts, file });
      const rel = toPosixRelative(path.dirname(file), target);
      edits.push({ start: literal.getStart(parsed), end: literal.end, text: JSON.stringify(rel) });
    }
    if (edits.length > 0) {
      let rewritten = source;
      for (const edit of edits.sort((a, b) => b.start - a.start)) {
        rewritten = rewritten.slice(0, edit.start) + edit.text + rewritten.slice(edit.end);
      }
      fs.writeFileSync(file, rewritten, "utf8");
      rewrittenCount += edits.length;
    }
  }
  return rewrittenCount;
}

export function inlineProtoSchemas({ packageDir, protoDistDir, protoRoot, ts = loadTypeScript() }) {
  let totalRewrites = 0;
  for (const format of ["esm", "cjs"]) {
    const srcTree = path.join(protoDistDir, format);
    const formatDir = path.join(packageDir, "dist", format);
    const dstTree = path.join(formatDir, PROTO_SUBDIR);
    if (!fs.existsSync(srcTree)) {
      throw new Error(`missing compiled proto ${format} directory: ${srcTree}`);
    }
    fs.rmSync(dstTree, { recursive: true, force: true });
    fs.cpSync(srcTree, dstTree, { recursive: true });
    // Parent dist/{esm,cjs}/package.json already declares the module type.
    fs.rmSync(path.join(dstTree, "package.json"), { force: true });
    totalRewrites += rewriteProtoSpecifiersInTree(ts, formatDir, PROTO_SUBDIR);
  }
  const apacheLicense = path.join(protoRoot, "LICENSE-APACHE");
  if (fs.existsSync(apacheLicense)) {
    fs.copyFileSync(apacheLicense, path.join(packageDir, "LICENSE-APACHE"));
  }
  return totalRewrites;
}

export function buildPublishedPackageJson({ sdkPackage, protoPackage }) {
  const runtime = protoPackage?.dependencies?.["@bufbuild/protobuf"];
  if (!runtime || sdkPackage?.dependencies?.["@bufbuild/protobuf"] !== runtime) {
    throw new Error("the SDK and its schemas pin different @bufbuild/protobuf versions");
  }
  const published = { ...sdkPackage };
  delete published.scripts;
  delete published.devDependencies;
  delete published.bundleDependencies;
  delete published.bundledDependencies;
  published.files = ["dist", "README.md", "CHANGELOG.md", "LICENSE-APACHE"];

  const dependencies = { ...sdkPackage.dependencies };
  delete dependencies[PROTO_PKG];
  published.dependencies = dependencies;

  assertCleanManifest(published);
  return published;
}

export function assertCleanManifest(manifest) {
  if (
    (Array.isArray(manifest.bundleDependencies) && manifest.bundleDependencies.length > 0) ||
    (Array.isArray(manifest.bundledDependencies) && manifest.bundledDependencies.length > 0)
  ) {
    throw new Error("published package.json must not declare bundleDependencies/bundledDependencies");
  }
  for (const section of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = manifest[section];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, version] of Object.entries(deps)) {
      if (name.startsWith("@codewire/")) {
        throw new Error(`published package.json ${section} contains unpublished workspace package: ${name}`);
      }
      if (typeof version === "string" && FORBIDDEN_SPEC_PREFIXES.some((prefix) => version.startsWith(prefix))) {
        throw new Error(`published package.json ${section} contains local specifier for ${name}: ${version}`);
      }
    }
  }
}

export function assertTarballSelfContained(tarballPath, { ts = loadTypeScript() } = {}) {
  const work = fs.mkdtempSync(path.join(tmpdir(), "cw-sdk-tarball-verify-"));
  try {
    execFileSync("tar", ["-xzf", tarballPath, "-C", work], { stdio: "pipe" });
    const pkgRoot = path.join(work, "package");
    const manifestPath = path.join(pkgRoot, "package.json");
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`tarball ${tarballPath} is missing package/package.json`);
    }
    const packageJson = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    assertCleanManifest(packageJson);

    const files = walkFiles(pkgRoot).map((file) => path.relative(pkgRoot, file).split(path.sep).join("/"));
    for (const rel of files) {
      if (rel === "node_modules" || rel.startsWith("node_modules/") || rel.includes("/node_modules/")) {
        throw new Error(`tarball must not ship nested node_modules: ${rel}`);
      }
      if (/\/gen\/codewire\/(admin|console|internal|testing)\//.test(`/${rel}`)) {
        throw new Error(`tarball carries private schema: ${rel}`);
      }
      if (/\.test\.|^dist\/(esm|cjs)\/(test|e2e)\./.test(rel)) {
        throw new Error(`tarball carries test file: ${rel}`);
      }
      if (rel.endsWith(".ts") && !rel.endsWith(".d.ts")) {
        throw new Error(`tarball carries raw .ts source file: ${rel}`);
      }
    }

    const distFiles = files.filter(
      (rel) => rel.startsWith("dist/") && (rel.endsWith(".js") || rel.endsWith(".d.ts")),
    );
    for (const rel of distFiles) {
      const full = path.join(pkgRoot, rel);
      const isDts = rel.endsWith(".d.ts");
      const source = fs.readFileSync(full, "utf8");
      const parsed = ts.createSourceFile(
        full,
        source,
        ts.ScriptTarget.ES2022,
        true,
        isDts ? ts.ScriptKind.TS : ts.ScriptKind.JS,
      );
      for (const literal of collectModuleSpecifierLiterals(ts, parsed)) {
        if (literal.text.startsWith("@codewire/")) {
          throw new Error(`tarball ${rel} still references unpublished package ${literal.text}`);
        }
      }
    }
    return { packageJson, files };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--package-dir" || flag === "--proto-dist" || flag === "--sdk-dir" || flag === "--proto-dir" || flag === "--verify-tarball") {
      const value = argv[++i];
      if (!value) throw new Error(`${flag} requires a value`);
      args[flag] = path.resolve(value);
    } else {
      throw new Error(`unknown argument: ${flag}`);
    }
  }
  return args;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = parseCliArgs(process.argv.slice(2));
  const sdkDir = args["--sdk-dir"] ?? SDK_DIR;
  const ts = loadTypeScript(sdkDir);
  if (args["--verify-tarball"]) {
    assertTarballSelfContained(args["--verify-tarball"], { ts });
  } else {
    const packageDir = args["--package-dir"];
    const protoDistDir = args["--proto-dist"];
    const protoRoot = args["--proto-dir"];
    if (!packageDir || !protoDistDir || !protoRoot) {
      throw new Error("usage: inline-proto.mjs --package-dir DIR --proto-dist DIR --proto-dir DIR [--sdk-dir DIR]");
    }
    const sdkPackage = JSON.parse(fs.readFileSync(path.join(sdkDir, "package.json"), "utf8"));
    const protoPackage = JSON.parse(fs.readFileSync(path.join(protoRoot, "package.json"), "utf8"));
    const rewrites = inlineProtoSchemas({ packageDir, protoDistDir, protoRoot, ts });
    if (rewrites === 0) {
      throw new Error("expected @codewire/proto-ts imports in compiled SDK dist, found none");
    }
    const published = buildPublishedPackageJson({ sdkPackage, protoPackage });
    fs.writeFileSync(path.join(packageDir, "package.json"), `${JSON.stringify(published, null, 2)}\n`, "utf8");
  }
}

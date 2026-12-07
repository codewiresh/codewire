#!/usr/bin/env node
// Compiles @codewire/proto-ts to dual ESM (dist/esm) and CJS (dist/cjs) with
// TypeScript declarations and Node-valid .js relative import extensions.
import * as fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROTO_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(PROTO_DIR, "../..");
const SDK_DIR = path.join(REPO_ROOT, "libs", "sdk-ts");

function loadTypeScript() {
  for (const anchor of [
    path.join(PROTO_DIR, "package.json"),
    path.join(SDK_DIR, "package.json"),
    path.join(REPO_ROOT, "package.json"),
  ]) {
    if (!fs.existsSync(anchor)) continue;
    try {
      return createRequire(anchor)("typescript");
    } catch {
      // Try next workspace anchor.
    }
  }
  throw new Error("cannot locate typescript module for @codewire/proto-ts build");
}

function parseArgs(argv) {
  let publicOnly = false;
  let outDir = path.join(PROTO_DIR, "dist");
  const syncDirs = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--public-only") {
      publicOnly = true;
    } else if (arg === "--out-dir") {
      const value = argv[++i];
      if (!value) throw new Error("--out-dir requires a path");
      outDir = path.resolve(value);
    } else if (arg === "--sync-into") {
      const value = argv[++i];
      if (!value) throw new Error("--sync-into requires a path");
      syncDirs.push(path.resolve(value));
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return { publicOnly, outDir, syncDirs };
}

function walkFiles(dir, suffix) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, suffix));
    } else if (entry.isFile() && entry.name.endsWith(suffix)) {
      out.push(full);
    }
  }
  return out;
}

function collectSources(srcDir, publicOnly) {
  if (!publicOnly) {
    return walkFiles(srcDir, ".ts");
  }
  return [
    path.join(srcDir, "index.ts"),
    ...walkFiles(path.join(srcDir, "gen", "codewire", "v1"), ".ts"),
    ...walkFiles(path.join(srcDir, "gen", "codewire", "bridge"), ".ts"),
    ...walkFiles(path.join(srcDir, "gen", "google", "rpc"), ".ts"),
  ];
}

function qualifyRelativeImports(ts, rootDir) {
  const jsFiles = new Set(walkFiles(rootDir, ".js"));
  const allFiles = [...jsFiles, ...walkFiles(rootDir, ".d.ts")];
  for (const file of allFiles) {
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
    const visit = (node) => {
      let literal;
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
        literal = node.moduleSpecifier;
      } else if (
        ts.isCallExpression(node) &&
        node.expression.kind === ts.SyntaxKind.ImportKeyword &&
        node.arguments.length === 1 &&
        ts.isStringLiteral(node.arguments[0])
      ) {
        literal = node.arguments[0];
      } else if (
        ts.isImportTypeNode(node) &&
        ts.isLiteralTypeNode(node.argument) &&
        ts.isStringLiteral(node.argument.literal)
      ) {
        literal = node.argument.literal;
      }
      if (literal && ts.isStringLiteral(literal)) {
        const spec = literal.text;
        if (spec.startsWith(".") && !spec.endsWith(".js")) {
          const qualified = `${spec}.js`;
          const target = path.resolve(path.dirname(file), qualified);
          if (!jsFiles.has(target)) {
            throw new Error(`${file}: relative import ${spec} has no compiled module at ${target}`);
          }
          edits.push({ start: literal.getStart(parsed), end: literal.end, text: JSON.stringify(qualified) });
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(parsed);
    if (edits.length > 0) {
      let rewritten = source;
      for (const edit of edits.sort((a, b) => b.start - a.start)) {
        rewritten = rewritten.slice(0, edit.start) + edit.text + rewritten.slice(edit.end);
      }
      fs.writeFileSync(file, rewritten, "utf8");
    }
  }
}

function formatDiagnostics(ts, diagnostics) {
  return ts.formatDiagnostics(diagnostics, {
    getCurrentDirectory: () => PROTO_DIR,
    getCanonicalFileName: (file) => file,
    getNewLine: () => "\n",
  });
}

function main() {
  const { publicOnly, outDir, syncDirs } = parseArgs(process.argv.slice(2));
  const ts = loadTypeScript();
  const srcDir = path.join(PROTO_DIR, "src");
  const sourceFiles = collectSources(srcDir, publicOnly);
  if (sourceFiles.length === 0) {
    throw new Error(`no TypeScript sources found under ${srcDir}`);
  }

  const esmDir = path.join(outDir, "esm");
  const cjsDir = path.join(outDir, "cjs");
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(esmDir, { recursive: true });
  fs.mkdirSync(cjsDir, { recursive: true });

  const options = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    declaration: true,
    outDir: esmDir,
    rootDir: srcDir,
    strict: true,
    esModuleInterop: true,
    skipLibCheck: true,
    isolatedModules: true,
    noEmitOnError: true,
    typeRoots: [],
  };

  // Allow external imports (@bufbuild/protobuf) to resolve from libs/sdk-ts/node_modules
  // when root workspace node_modules is not installed (e.g. standalone sdk-ts CI/release).
  const sdkDepAnchor = fs.existsSync(path.join(SDK_DIR, "node_modules", "@bufbuild", "protobuf"))
    ? path.join(SDK_DIR, "src", "__proto_build__.ts")
    : null;
  const host = ts.createCompilerHost(options);
  const resolutionCache = ts.createModuleResolutionCache(PROTO_DIR, (file) => file, options);
  host.resolveModuleNames = (names, containingFile) =>
    names.map((name) => {
      const direct = ts.resolveModuleName(name, containingFile, options, host, resolutionCache).resolvedModule;
      if (direct || name.startsWith(".") || !sdkDepAnchor) return direct;
      return ts.resolveModuleName(name, sdkDepAnchor, options, host, resolutionCache).resolvedModule;
    });

  const program = ts.createProgram(sourceFiles, options, host);
  const diagnostics = ts.getPreEmitDiagnostics(program);
  if (diagnostics.length > 0) {
    throw new Error(`@codewire/proto-ts compilation failed:\n${formatDiagnostics(ts, diagnostics)}`);
  }
  const emitResult = program.emit();
  if (emitResult.emitSkipped || emitResult.diagnostics.length > 0) {
    throw new Error(`@codewire/proto-ts emit failed:\n${formatDiagnostics(ts, emitResult.diagnostics)}`);
  }

  qualifyRelativeImports(ts, esmDir);

  // Emit CommonJS modules and copy qualified declarations beside them.
  for (const sourceFile of sourceFiles) {
    const rel = path.relative(srcDir, sourceFile);
    const relNoExt = rel.slice(0, -3);
    const cjsFile = path.join(cjsDir, `${relNoExt}.js`);
    const esmDts = path.join(esmDir, `${relNoExt}.d.ts`);
    const cjsDts = path.join(cjsDir, `${relNoExt}.d.ts`);
    fs.mkdirSync(path.dirname(cjsFile), { recursive: true });
    const transpiled = ts.transpileModule(fs.readFileSync(sourceFile, "utf8"), {
      fileName: sourceFile,
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.CommonJS,
        esModuleInterop: true,
        isolatedModules: true,
      },
      reportDiagnostics: true,
    });
    if (transpiled.diagnostics && transpiled.diagnostics.length > 0) {
      throw new Error(`@codewire/proto-ts CJS transpile failed:\n${formatDiagnostics(ts, transpiled.diagnostics)}`);
    }
    fs.writeFileSync(cjsFile, transpiled.outputText, "utf8");
    fs.copyFileSync(esmDts, cjsDts);
  }

  fs.writeFileSync(path.join(esmDir, "package.json"), '{"type":"module","sideEffects":false}\n', "utf8");
  fs.writeFileSync(path.join(cjsDir, "package.json"), '{"type":"commonjs","sideEffects":false}\n', "utf8");

  const realProtoDir = fs.realpathSync(PROTO_DIR);
  const realOutDir = fs.realpathSync(outDir);
  for (const syncDir of syncDirs) {
    if (!fs.existsSync(syncDir)) continue;
    const realSyncDir = fs.realpathSync(syncDir);
    if (realSyncDir === realProtoDir) continue;
    const targetDist = path.join(realSyncDir, "dist");
    if (path.resolve(targetDist) === realOutDir) continue;
    fs.rmSync(targetDist, { recursive: true, force: true });
    fs.cpSync(outDir, targetDist, { recursive: true });
    fs.copyFileSync(path.join(PROTO_DIR, "package.json"), path.join(realSyncDir, "package.json"));
  }
}

main();

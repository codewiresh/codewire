#!/usr/bin/env node
// Compiles @codewire/ai-sdk-sandbox to dual ESM (dist/esm) and CJS (dist/cjs)
// with TypeScript declarations, rewriting relative .ts specifiers to .js.
import * as fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function loadTypeScript() {
  const probeRoots = [
    path.join(PKG_DIR, "package.json"),
    path.resolve(PKG_DIR, "../../package.json"),
    path.resolve(PKG_DIR, "../../libs/sdk-ts/package.json"),
  ];
  for (const manifest of probeRoots) {
    if (!fs.existsSync(manifest)) continue;
    try {
      return createRequire(manifest)("typescript");
    } catch {
      // Try next candidate.
    }
  }
  throw new Error(
    "typescript compiler not found; install devDependencies before running build",
  );
}

function walkSources(dir) {
  const out = [];
  for (const entry of fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSources(full));
    } else if (
      entry.isFile() &&
      entry.name.endsWith(".ts") &&
      !entry.name.endsWith(".d.ts")
    ) {
      out.push(full);
    }
  }
  return out;
}

function formatDiagnostics(ts, diagnostics) {
  return ts.formatDiagnostics(diagnostics, {
    getCurrentDirectory: () => PKG_DIR,
    getCanonicalFileName: (file) => file,
    getNewLine: () => "\n",
  });
}

function main() {
  const ts = loadTypeScript();
  const srcDir = path.join(PKG_DIR, "src");
  const distDir = path.join(PKG_DIR, "dist");
  const esmDir = path.join(distDir, "esm");
  const cjsDir = path.join(distDir, "cjs");
  const sourceFiles = walkSources(srcDir);
  if (sourceFiles.length === 0) {
    throw new Error(`no TypeScript sources found under ${srcDir}`);
  }

  const configPath = path.join(PKG_DIR, "tsconfig.json");
  const config = ts.parseConfigFileTextToJson(
    configPath,
    fs.readFileSync(configPath, "utf8"),
  );
  if (config.error) {
    throw new Error(
      `malformed tsconfig.json:\n${formatDiagnostics(ts, [config.error])}`,
    );
  }
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, PKG_DIR);
  if (parsed.errors.length > 0) {
    throw new Error(
      `invalid tsconfig.json:\n${formatDiagnostics(ts, parsed.errors)}`,
    );
  }

  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(esmDir, { recursive: true });
  fs.mkdirSync(cjsDir, { recursive: true });

  const esmOptions = {
    ...parsed.options,
    outDir: esmDir,
    rootDir: srcDir,
    declaration: true,
    isolatedModules: true,
    rewriteRelativeImportExtensions: true,
    noEmit: false,
    noEmitOnError: true,
  };
  const program = ts.createProgram(sourceFiles, esmOptions);
  const diagnostics = ts.getPreEmitDiagnostics(program);
  if (diagnostics.length > 0) {
    throw new Error(
      `@codewire/ai-sdk-sandbox compilation failed:\n${formatDiagnostics(ts, diagnostics)}`,
    );
  }
  const emitResult = program.emit();
  if (emitResult.emitSkipped || emitResult.diagnostics.length > 0) {
    throw new Error(
      `@codewire/ai-sdk-sandbox emit failed:\n${formatDiagnostics(ts, emitResult.diagnostics)}`,
    );
  }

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
        rewriteRelativeImportExtensions: true,
      },
      reportDiagnostics: true,
    });
    if (transpiled.diagnostics && transpiled.diagnostics.length > 0) {
      throw new Error(
        `@codewire/ai-sdk-sandbox CJS transpile failed:\n${formatDiagnostics(ts, transpiled.diagnostics)}`,
      );
    }
    fs.writeFileSync(cjsFile, transpiled.outputText, "utf8");
    fs.copyFileSync(esmDts, cjsDts);
  }

  fs.writeFileSync(
    path.join(esmDir, "package.json"),
    '{"type":"module"}\n',
    "utf8",
  );
  fs.writeFileSync(
    path.join(cjsDir, "package.json"),
    '{"type":"commonjs"}\n',
    "utf8",
  );
  console.log(
    `Built @codewire/ai-sdk-sandbox (${sourceFiles.length} modules -> dist/esm + dist/cjs)`,
  );
}

main();

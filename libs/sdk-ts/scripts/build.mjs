#!/usr/bin/env node
// Compiles @codewire/sdk to dual ESM (dist/esm) and CJS (dist/cjs) with
// TypeScript declarations, excluding unit/e2e test files.
import * as fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SDK_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ts = createRequire(path.join(SDK_DIR, "package.json"))("typescript");

function isTestFile(file) {
  const base = path.basename(file);
  return base === "test.ts" || base === "e2e.ts" || base.endsWith(".test.ts");
}

function walkSources(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSources(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts") && !entry.name.endsWith(".d.ts") && !isTestFile(full)) {
      out.push(full);
    }
  }
  return out;
}

function formatDiagnostics(diagnostics) {
  return ts.formatDiagnostics(diagnostics, {
    getCurrentDirectory: () => SDK_DIR,
    getCanonicalFileName: (file) => file,
    getNewLine: () => "\n",
  });
}

function main() {
  const srcDir = path.join(SDK_DIR, "src");
  const distDir = path.join(SDK_DIR, "dist");
  const esmDir = path.join(distDir, "esm");
  const cjsDir = path.join(distDir, "cjs");
  const sourceFiles = walkSources(srcDir);
  if (sourceFiles.length === 0) {
    throw new Error(`no TypeScript sources found under ${srcDir}`);
  }

  const configPath = path.join(SDK_DIR, "tsconfig.json");
  const config = ts.parseConfigFileTextToJson(configPath, fs.readFileSync(configPath, "utf8"));
  if (config.error) {
    throw new Error(`malformed tsconfig.json:\n${formatDiagnostics([config.error])}`);
  }
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, SDK_DIR);
  if (parsed.errors.length > 0) {
    throw new Error(`invalid tsconfig.json:\n${formatDiagnostics(parsed.errors)}`);
  }

  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(esmDir, { recursive: true });
  fs.mkdirSync(cjsDir, { recursive: true });

  const options = {
    ...parsed.options,
    outDir: esmDir,
    rootDir: srcDir,
    declaration: true,
    isolatedModules: true,
    noEmit: false,
    noEmitOnError: true,
  };
  const program = ts.createProgram(sourceFiles, options);
  const diagnostics = ts.getPreEmitDiagnostics(program);
  if (diagnostics.length > 0) {
    throw new Error(`@codewire/sdk compilation failed:\n${formatDiagnostics(diagnostics)}`);
  }
  const emitResult = program.emit();
  if (emitResult.emitSkipped || emitResult.diagnostics.length > 0) {
    throw new Error(`@codewire/sdk emit failed:\n${formatDiagnostics(emitResult.diagnostics)}`);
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
      },
      reportDiagnostics: true,
    });
    if (transpiled.diagnostics && transpiled.diagnostics.length > 0) {
      throw new Error(`@codewire/sdk CJS transpile failed:\n${formatDiagnostics(transpiled.diagnostics)}`);
    }
    fs.writeFileSync(cjsFile, transpiled.outputText, "utf8");
    fs.copyFileSync(esmDts, cjsDts);
  }

  fs.writeFileSync(path.join(esmDir, "package.json"), '{"type":"module"}\n', "utf8");
  fs.writeFileSync(path.join(cjsDir, "package.json"), '{"type":"commonjs"}\n', "utf8");
}

main();

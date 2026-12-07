#!/usr/bin/env node
// TypeScript SDK unit-test coverage collector using Node's built-in V8
// coverage (NODE_V8_COVERAGE) and Source Map v3 mapping back to libs/sdk-ts/src/*.ts.
// Zero external dependencies beyond libs/sdk-ts's existing TypeScript compiler.
import * as fs from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { qualifyGeneratedImports, runSuite } from "../../libs/sdk-ts/scripts/run-tests.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const SDK_DIR = path.join(REPO_ROOT, "libs", "sdk-ts");
const PROTO_DIR = path.join(REPO_ROOT, "packages", "codewire-proto-ts");
const SUITES = [
  "test.js",
  "mesh.test.js",
  "cw-runtime.test.js",
  "platform-agents.test.js",
  "desktop.test.js",
];

const require = createRequire(path.join(SDK_DIR, "package.json"));
const ts = require("typescript");

const VLQ_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const VLQ_LOOKUP = new Map([...VLQ_CHARS].map((c, i) => [c, i]));

function decodeVlqSegment(segment) {
  const values = [];
  let index = 0;
  while (index < segment.length) {
    let result = 0;
    let shift = 0;
    let continuation = true;
    while (continuation) {
      if (index >= segment.length) throw new Error("Truncated VLQ segment");
      const digit = VLQ_LOOKUP.get(segment[index++]);
      if (digit === undefined) throw new Error(`Invalid VLQ character in source map`);
      continuation = (digit & 32) !== 0;
      result += (digit & 31) << shift;
      shift += 5;
    }
    const negative = (result & 1) === 1;
    const value = result >> 1;
    values.push(negative ? -value : value);
  }
  return values;
}

function decodeSourceMap(rawMap, mapDir) {
  const map = JSON.parse(rawMap);
  const sources = (map.sources ?? []).map((src) => path.resolve(mapDir, src));
  const lines = map.mappings.split(";");
  const segments = [];
  let sourceIdx = 0;
  let origLine = 0;
  let origCol = 0;
  for (let genLine = 0; genLine < lines.length; genLine++) {
    const lineStr = lines[genLine];
    if (!lineStr) continue;
    let genCol = 0;
    for (const part of lineStr.split(",")) {
      if (!part) continue;
      const fields = decodeVlqSegment(part);
      genCol += fields[0];
      if (fields.length >= 4) {
        sourceIdx += fields[1];
        origLine += fields[2];
        origCol += fields[3];
        segments.push({
          genLine,
          genCol,
          source: sources[sourceIdx],
          origLine: origLine + 1,
        });
      }
    }
  }
  return segments;
}

function lineOffsets(text) {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) offsets.push(i + 1);
  }
  return offsets;
}

async function listFiles(dir, suffix) {
  const out = [];
  async function walk(current) {
    const entries = await fs.readdir(current, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile() && entry.name.endsWith(suffix)) {
        out.push(full);
      }
    }
  }
  await walk(dir);
  return out;
}

function isMeasuredTsSource(filePath) {
  const base = path.basename(filePath);
  if (!base.endsWith(".ts") || base.endsWith(".d.ts")) return false;
  if (base === "test.ts" || base === "e2e.ts" || base.endsWith(".test.ts")) return false;
  return true;
}

function isMeasuredJsOutput(filePath) {
  const base = path.basename(filePath);
  if (!base.endsWith(".js")) return false;
  if (base === "test.js" || base === "e2e.js" || base.endsWith(".test.js")) return false;
  return true;
}

async function compileWithSourceMaps(workDir) {
  const sdkSource = path.join(SDK_DIR, "src");
  const protoSource = path.join(PROTO_DIR, "src");
  const sourceFiles = [
    ...(await listFiles(sdkSource, ".ts")),
    ...(await listFiles(protoSource, ".ts")),
  ];
  const configFile = path.join(SDK_DIR, "tsconfig.json");
  const config = ts.parseConfigFileTextToJson(configFile, await fs.readFile(configFile, "utf8"));
  if (config.error) throw new Error("Malformed SDK tsconfig.json");
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, SDK_DIR);
  const protoPackage = JSON.parse(await fs.readFile(path.join(PROTO_DIR, "package.json"), "utf8"));

  const paths = {};
  const exportsMap = {};
  for (const [key, target] of Object.entries(protoPackage.exports)) {
    let sourceTarget;
    if (typeof target === "string") {
      sourceTarget = target;
    } else if (target && typeof target === "object" && typeof target.import?.default === "string") {
      const match = /^\.\/dist\/esm\/([A-Za-z0-9_/*.-]+)\.js$/.exec(target.import.default);
      if (!match) throw new Error(`Unsupported @codewire/proto-ts export target for ${key}`);
      sourceTarget = `./src/${match[1]}.ts`;
    } else {
      throw new Error(`Unsupported @codewire/proto-ts export entry for ${key}`);
    }
    paths[key === "." ? "@codewire/proto-ts" : "@codewire/proto-ts/" + key.slice(2)] = [
      path.resolve(PROTO_DIR, sourceTarget),
    ];
    exportsMap[key] = sourceTarget.slice(0, -3) + ".js";
  }

  const sourceRoot = REPO_ROOT;
  const emitted = path.join(workDir, "emitted");
  await fs.mkdir(emitted, { recursive: true, mode: 0o700 });

  const options = {
    ...parsed.options,
    rootDir: sourceRoot,
    outDir: emitted,
    paths,
    noEmit: false,
    noEmitOnError: true,
    declaration: false,
    declarationMap: false,
    sourceMap: true,
    inlineSourceMap: false,
    incremental: false,
    composite: false,
    tsBuildInfoFile: undefined,
  };

  const emittedFiles = new Map();
  const host = ts.createCompilerHost(options);
  host.getCurrentDirectory = () => SDK_DIR;
  const resolutionCache = ts.createModuleResolutionCache(SDK_DIR, (f) => f, options);
  host.resolveModuleNames = (names, containingFile) =>
    names.map((name) => {
      const issuer =
        containingFile.startsWith(protoSource + path.sep) && !name.startsWith(".")
          ? path.join(sdkSource, "__generated_dependencies__.ts")
          : containingFile;
      return ts.resolveModuleName(name, issuer, options, host, resolutionCache).resolvedModule;
    });
  host.writeFile = (file, contents) => {
    emittedFiles.set(path.resolve(file), contents);
  };

  const program = ts.createProgram(sourceFiles, options, host);
  const diagnostics = ts.getPreEmitDiagnostics(program);
  if (diagnostics.length > 0) {
    throw new Error(
      "SDK TypeScript compilation failed:\n" +
        ts.formatDiagnostics(diagnostics, {
          getCurrentDirectory: () => process.cwd(),
          getCanonicalFileName: (f) => f,
          getNewLine: () => "\n",
        })
    );
  }
  const emitResult = program.emit();
  if (emitResult.emitSkipped || emitResult.diagnostics.length > 0) {
    throw new Error("SDK TypeScript emit failed");
  }

  for (const [file, contents] of emittedFiles) {
    await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    await fs.writeFile(file, contents, { mode: 0o600 });
  }

  const emittedProto = path.join(emitted, path.relative(sourceRoot, PROTO_DIR));
  await qualifyGeneratedImports(path.join(emittedProto, "src"));
  await fs.writeFile(path.join(emitted, "package.json"), '{"type":"module"}\n', { mode: 0o600 });
  await fs.writeFile(
    path.join(emittedProto, "package.json"),
    JSON.stringify({ name: "@codewire/proto-ts", type: "module", exports: exportsMap }) + "\n",
    { mode: 0o600 }
  );

  const modules = path.join(emitted, "node_modules");
  await fs.mkdir(path.join(modules, "@codewire"), { recursive: true, mode: 0o700 });
  await fs.symlink(emittedProto, path.join(modules, "@codewire", "proto-ts"), "dir");
  const sdkPackage = JSON.parse(await fs.readFile(path.join(SDK_DIR, "package.json"), "utf8"));
  for (const name of Object.keys(sdkPackage.dependencies ?? {})) {
    if (name === "@codewire/proto-ts") continue;
    const dest = path.join(modules, name);
    await fs.mkdir(path.dirname(dest), { recursive: true, mode: 0o700 });
    await fs.symlink(await fs.realpath(path.join(SDK_DIR, "node_modules", name)), dest, "dir");
  }

  const sdkOutput = path.join(emitted, path.relative(sourceRoot, SDK_DIR), "src");
  const suites = SUITES.map((name) => path.join(sdkOutput, name));
  return { sdkOutput, suites };
}

function buildOffsetCounts(jsLength, scriptEntries) {
  const maxCounts = new Int32Array(jsLength);
  for (const entry of scriptEntries) {
    const runCounts = new Int32Array(jsLength);
    // V8 reports nested function ranges from outermost to innermost; sorting
    // by wider range first ensures inner counts override outer ones.
    const allRanges = [];
    for (const fn of entry.functions ?? []) {
      for (const range of fn.ranges ?? []) {
        allRanges.push(range);
      }
    }
    allRanges.sort((a, b) => {
      const spanDiff = b.endOffset - b.startOffset - (a.endOffset - a.startOffset);
      if (spanDiff !== 0) return spanDiff;
      return a.startOffset - b.startOffset;
    });
    for (const range of allRanges) {
      const start = Math.max(0, Math.min(jsLength, range.startOffset));
      const end = Math.max(start, Math.min(jsLength, range.endOffset));
      runCounts.fill(range.count, start, end);
    }
    for (let i = 0; i < jsLength; i++) {
      if (runCounts[i] > maxCounts[i]) maxCounts[i] = runCounts[i];
    }
  }
  return maxCounts;
}

function toLcov(files) {
  const lines = [];
  for (const file of files) {
    lines.push("TN:");
    lines.push(`SF:${file.path}`);
    for (const [lineNo, count] of file.lineHits) {
      lines.push(`DA:${lineNo},${count}`);
    }
    lines.push(`LF:${file.lines_total}`);
    lines.push(`LH:${file.lines_covered}`);
    lines.push("end_of_record");
  }
  return lines.join("\n") + (lines.length ? "\n" : "");
}

async function main() {
  const outDir = process.argv[2];
  if (!outDir) {
    console.error("usage: coverage-sdk-ts.mjs <output-dir>");
    process.exit(2);
  }
  await fs.mkdir(outDir, { recursive: true });

  const workDir = await fs.mkdtemp(path.join(tmpdir(), "codewire-sdk-ts-cov-"));
  try {
    const { sdkOutput, suites } = await compileWithSourceMaps(workDir);
    const home = path.join(workDir, "home");
    const temp = path.join(workDir, "temp");
    const v8Dir = path.join(workDir, "v8");
    await fs.mkdir(home, { mode: 0o700 });
    await fs.mkdir(temp, { mode: 0o700 });
    await fs.mkdir(v8Dir, { mode: 0o700 });

    const environment = {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: home,
      TMPDIR: temp,
      LC_ALL: "C.UTF-8",
      TZ: "UTC",
      NODE_V8_COVERAGE: v8Dir,
    };

    for (const suite of suites) {
      await runSuite(suite, { cwd: SDK_DIR, environment, stdio: "inherit" });
    }

    // Collect V8 coverage per emitted JS URL.
    const byUrl = new Map();
    for (const name of await fs.readdir(v8Dir)) {
      if (!name.endsWith(".json")) continue;
      const data = JSON.parse(await fs.readFile(path.join(v8Dir, name), "utf8"));
      for (const script of data.result ?? []) {
        if (!script.url || !script.url.startsWith("file://")) continue;
        const list = byUrl.get(script.url) ?? [];
        list.push(script);
        byUrl.set(script.url, list);
      }
    }

    const sdkSrcDir = path.join(SDK_DIR, "src");
    const fileLines = new Map(); // relTsPath -> Map<lineNo, count>

    const emittedJsFiles = (await listFiles(sdkOutput, ".js")).filter(isMeasuredJsOutput);
    for (const jsFile of emittedJsFiles) {
      const mapFile = jsFile + ".map";
      let rawMap;
      try {
        rawMap = await fs.readFile(mapFile, "utf8");
      } catch {
        continue;
      }
      const jsSource = await fs.readFile(jsFile, "utf8");
      const offsets = lineOffsets(jsSource);
      const url = pathToFileURL(jsFile).href;
      const entries = byUrl.get(url) ?? [];
      const counts = buildOffsetCounts(jsSource.length, entries);
      const segments = decodeSourceMap(rawMap, path.dirname(mapFile));

      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        if (!seg.source.startsWith(sdkSrcDir + path.sep) || !isMeasuredTsSource(seg.source)) {
          continue;
        }
        const rel = path.relative(REPO_ROOT, seg.source);
        let hits = fileLines.get(rel);
        if (!hits) {
          hits = new Map();
          fileLines.set(rel, hits);
        }
        const lineStart = offsets[seg.genLine] ?? jsSource.length;
        const offset = Math.min(jsSource.length - 1, lineStart + seg.genCol);
        const nextSeg = segments[i + 1];
        const nextLineEnd =
          seg.genLine + 1 < offsets.length ? offsets[seg.genLine + 1] : jsSource.length;
        const segEnd =
          nextSeg && nextSeg.genLine === seg.genLine
            ? Math.min(nextLineEnd, lineStart + nextSeg.genCol)
            : nextLineEnd;
        let segHit = 0;
        for (let pos = offset; pos < segEnd && pos < counts.length; pos++) {
          if (counts[pos] > segHit) segHit = counts[pos];
        }
        const prev = hits.get(seg.origLine) ?? 0;
        if (segHit > prev || !hits.has(seg.origLine)) {
          hits.set(seg.origLine, Math.max(prev, segHit));
        }
      }
    }

    const files = [];
    let totalLines = 0;
    let totalCovered = 0;
    for (const rel of [...fileLines.keys()].sort()) {
      const hitsMap = fileLines.get(rel);
      const sortedHits = [...hitsMap.entries()].sort((a, b) => a[0] - b[0]);
      const linesTotal = sortedHits.length;
      const linesCovered = sortedHits.filter(([, c]) => c > 0).length;
      totalLines += linesTotal;
      totalCovered += linesCovered;
      files.push({
        path: rel,
        lines_covered: linesCovered,
        lines_total: linesTotal,
        line_percent: linesTotal > 0 ? Number(((linesCovered / linesTotal) * 100).toFixed(2)) : 100.0,
        lineHits: sortedHits,
      });
    }

    await fs.writeFile(path.join(outDir, "lcov.info"), toLcov(files), "utf8");
    const summary = {
      component: "sdk-ts",
      lines_covered: totalCovered,
      lines_total: totalLines,
      line_percent: totalLines > 0 ? Number(((totalCovered / totalLines) * 100).toFixed(2)) : 0.0,
      files: files.map(({ lineHits, ...rest }) => rest),
    };
    await fs.writeFile(path.join(outDir, "summary.json"), JSON.stringify(summary, null, 2) + "\n", "utf8");
  } finally {
    await fs.rm(workDir, { recursive: true, force: true });
  }
}

await main();

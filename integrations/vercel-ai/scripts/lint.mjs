#!/usr/bin/env node
// Offline zero-dependency linter for @codewire/ai-sdk-sandbox.
// Checks manifest integrity, erasable TypeScript constraints, import hygiene,
// and basic formatting invariants without requiring node_modules or network access.
import * as fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

function check(condition, message) {
  if (!condition) {
    failures.push(message);
  }
}

function hasConstructorParameterProperty(source) {
  const ctorRe = /\bconstructor\s*\(/g;
  let match;
  while ((match = ctorRe.exec(source)) !== null) {
    let idx = match.index + match[0].length;
    let parenDepth = 1;
    let braceDepth = 0;
    let bracketDepth = 0;
    let topLevel = "";
    while (idx < source.length && parenDepth > 0) {
      const ch = source[idx];
      if (ch === "(") parenDepth += 1;
      else if (ch === ")") parenDepth -= 1;
      else if (ch === "{") braceDepth += 1;
      else if (ch === "}") braceDepth -= 1;
      else if (ch === "[") bracketDepth += 1;
      else if (ch === "]") bracketDepth -= 1;
      else if (parenDepth === 1 && braceDepth === 0 && bracketDepth === 0) {
        topLevel += ch;
      }
      idx += 1;
    }
    for (const param of topLevel.split(",")) {
      if (/^\s*(?:public|private|protected|readonly)\s+[A-Za-z_$]/.test(param)) {
        return true;
      }
    }
  }
  return false;
}

function walkFiles(dir, extensions) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "node_modules" || entry.name === "dist") continue;
      out.push(...walkFiles(full, extensions));
    } else if (
      entry.isFile() &&
      extensions.some((ext) => entry.name.endsWith(ext))
    ) {
      out.push(full);
    }
  }
  return out;
}

const pkg = JSON.parse(
  fs.readFileSync(path.join(PKG_DIR, "package.json"), "utf8"),
);
check(pkg.name === "@codewire/ai-sdk-sandbox", "package.json: unexpected name");
check(pkg.license === "MIT", "package.json: license must be MIT");
check(pkg.type === "module", "package.json: type must be module");
check(
  pkg.exports?.["."]?.import?.default === "./dist/esm/index.js" &&
    pkg.exports?.["."]?.require?.default === "./dist/cjs/index.js",
  "package.json: dual ESM/CJS exports must point at dist/esm and dist/cjs",
);

const tsconfig = JSON.parse(
  fs.readFileSync(path.join(PKG_DIR, "tsconfig.json"), "utf8"),
);
check(
  tsconfig.compilerOptions?.strict === true,
  "tsconfig.json: strict must be true",
);
check(
  tsconfig.compilerOptions?.erasableSyntaxOnly === true,
  "tsconfig.json: erasableSyntaxOnly must be true",
);

const licensePath = path.join(PKG_DIR, "LICENSE");
check(fs.existsSync(licensePath), "LICENSE file is missing");

const tsFiles = [
  ...walkFiles(path.join(PKG_DIR, "src"), [".ts"]),
  ...walkFiles(path.join(PKG_DIR, "tests"), [".ts"]),
  ...walkFiles(path.join(PKG_DIR, "examples"), [".ts"]),
];
const mjsFiles = walkFiles(path.join(PKG_DIR, "scripts"), [".mjs"]);

for (const file of [...tsFiles, ...mjsFiles]) {
  const rel = path.relative(PKG_DIR, file);
  const content = fs.readFileSync(file, "utf8");
  check(!content.includes("\r\n"), `${rel}: CRLF line endings refused`);
  check(
    content.length === 0 || content.endsWith("\n"),
    `${rel}: file must end with a trailing newline`,
  );
  const lines = content.split("\n");
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (/[ \t]+$/.test(line)) {
      failures.push(`${rel}:${idx + 1}: trailing whitespace`);
    }
  }

  if (file.endsWith(".ts")) {
    check(
      !/^\s*(?:export\s+)?(?:const\s+)?enum\s+/m.test(content),
      `${rel}: TypeScript enum is not erasable syntax`,
    );
    check(
      !/^\s*(?:export\s+)?namespace\s+/m.test(content),
      `${rel}: TypeScript namespace is not erasable syntax`,
    );
    check(
      !hasConstructorParameterProperty(content),
      `${rel}: constructor parameter properties are not erasable syntax`,
    );
    check(
      !/\b(?:eval|new\s+Function)\s*\(/.test(content),
      `${rel}: dynamic code evaluation is forbidden`,
    );

    const importMatches = content.matchAll(
      /\b(?:import|export)\s+(?:type\s+)?[\s\S]*?\s+from\s+["']([^"']+)["']/g,
    );
    for (const match of importMatches) {
      const specifier = match[1];
      if (!specifier.startsWith(".")) continue;
      check(
        specifier.endsWith(".ts"),
        `${rel}: relative import ${JSON.stringify(specifier)} must use explicit .ts extension`,
      );
      const target = path.resolve(path.dirname(file), specifier);
      const relTarget = path.relative(PKG_DIR, target);
      check(
        !relTarget.startsWith("..") && !path.isAbsolute(relTarget),
        `${rel}: relative import escapes package root: ${specifier}`,
      );
      check(
        fs.existsSync(target),
        `${rel}: relative import target does not exist: ${specifier}`,
      );
    }
  }
}

if (failures.length > 0) {
  for (const failure of failures) {
    console.error(`lint: ${failure}`);
  }
  process.exit(1);
}

console.log(
  `lint: OK (${tsFiles.length} TypeScript files, ${mjsFiles.length} scripts)`,
);

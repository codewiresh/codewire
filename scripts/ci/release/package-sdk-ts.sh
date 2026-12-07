#!/usr/bin/env bash
# Pack the TypeScript SDK (@codewire/sdk) as one self-contained npm tarball.
#
# usage: package-sdk-ts.sh OUTDIR
#
# The SDK imports its Connect-RPC schemas from the private workspace package
# @codewire/proto-ts. This script compiles @codewire/sdk and only the public
# schemas it reaches (codewire/v1, codewire/bridge and google/rpc) to dual
# ESM/CJS JavaScript and declarations, gives every ESM relative import its .js
# extension, and bundles the compiled schemas inside the SDK's tarball, so
# `npm install @codewire/sdk` needs nothing that is not on npm and ships zero
# raw .ts files in node_modules. It then installs the tarball into isolated
# ESM and CJS projects and verifies plain Node ESM, Node CJS, tsx, and
# TypeScript nodenext type-checking so a broken tarball is never written.
set -euo pipefail

fail() {
  printf '[package-sdk-ts] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ $# -eq 1 ]] || {
  printf 'usage: package-sdk-ts.sh OUTDIR\n' >&2
  exit 2
}
root="$(cd "$(dirname "$0")/../../.." && pwd)"
mkdir -p "$1"
outdir="$(cd "$1" && pwd)"
sdk="$root/libs/sdk-ts"
proto="$root/packages/codewire-proto-ts"

work="$(mktemp -d "${TMPDIR:-/tmp}/codewire-sdk-ts-package.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

version="$(node -p 'require(process.argv[1]).version' "$sdk/package.json")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "SDK version is not MAJOR.MINOR.PATCH: $version"

(cd "$sdk" && npm ci --silent --install-links --ignore-scripts --no-audit --no-fund && rm -rf dist && npm run --silent build)
tsc="$sdk/node_modules/.bin/tsc"
tsx="$sdk/node_modules/.bin/tsx"

# Compile only the public schemas (codewire/v1, codewire/bridge, google/rpc);
# admin, console, internal and testing never ship.
node "$proto/scripts/build.mjs" --public-only --out-dir "$work/proto/dist"

package="$work/package"
bundled="$package/node_modules/@codewire/proto-ts"
mkdir -p "$bundled"
cp -R "$sdk/dist" "$sdk/LICENSE" "$sdk/README.md" "$sdk/CHANGELOG.md" "$package/"
# The SDK's own tests never ship.
find "$package/dist" -type f \( -name '*.test.*' -o -name 'test.*' -o -name 'e2e.*' \) -delete
cp -R "$work/proto/dist" "$proto/LICENSE" "$proto/LICENSE-APACHE" "$bundled/"

node - "$sdk/package.json" "$proto/package.json" "$package/package.json" "$bundled/package.json" "$version" <<'JS'
const fs = require("node:fs");
const [sdkPath, protoPath, packagePath, bundledPath, version] = process.argv.slice(2);
const sdk = JSON.parse(fs.readFileSync(sdkPath, "utf8"));
const proto = JSON.parse(fs.readFileSync(protoPath, "utf8"));
const runtime = proto.dependencies["@bufbuild/protobuf"];
if (sdk.dependencies["@bufbuild/protobuf"] !== runtime) {
  throw new Error("the SDK and its schemas pin different @bufbuild/protobuf versions");
}
const dual = (rel) => ({
  import: { types: `./dist/esm/${rel}.d.ts`, default: `./dist/esm/${rel}.js` },
  require: { types: `./dist/cjs/${rel}.d.ts`, default: `./dist/cjs/${rel}.js` },
});
fs.writeFileSync(bundledPath, `${JSON.stringify({
  name: proto.name,
  version,
  description: "Connect-RPC schemas bundled with @codewire/sdk",
  license: proto.license,
  type: "module",
  main: "./dist/cjs/index.js",
  module: "./dist/esm/index.js",
  types: "./dist/esm/index.d.ts",
  exports: {
    ".": dual("index"),
    "./gen/codewire/v1/*": dual("gen/codewire/v1/*"),
    "./gen/codewire/bridge/v1/*": dual("gen/codewire/bridge/v1/*"),
    "./gen/google/rpc/*": dual("gen/google/rpc/*"),
  },
  dependencies: { "@bufbuild/protobuf": runtime },
}, null, 2)}\n`);
const published = { ...sdk };
delete published.scripts;
delete published.devDependencies;
published.files = ["dist", "README.md", "CHANGELOG.md"];
published.dependencies = { ...sdk.dependencies, "@codewire/proto-ts": version };
published.bundleDependencies = ["@codewire/proto-ts"];
fs.writeFileSync(packagePath, `${JSON.stringify(published, null, 2)}\n`);
JS

(cd "$package" && npm pack --silent --pack-destination "$work" >/dev/null)
tarball="$work/codewire-sdk-$version.tgz"
[[ -f "$tarball" ]] || fail "npm pack wrote no codewire-sdk-$version.tgz"
tar -tzf "$tarball" >"$work/contents"
if grep -E '/gen/codewire/(admin|console|internal|testing)/|\.test\.|/dist/(esm|cjs)/(test|e2e)\.' "$work/contents"; then
  fail 'the tarball carries a private schema package or a test'
fi
if grep -E '\.ts$' "$work/contents" | grep -vE '\.d\.ts$'; then
  fail 'the tarball carries raw .ts source files'
fi
for required in \
  'package/dist/esm/index.js' \
  'package/dist/esm/index.d.ts' \
  'package/dist/esm/package.json' \
  'package/dist/cjs/index.js' \
  'package/dist/cjs/index.d.ts' \
  'package/dist/cjs/package.json' \
  'package/node_modules/@codewire/proto-ts/dist/esm/index.js' \
  'package/node_modules/@codewire/proto-ts/dist/esm/package.json' \
  'package/node_modules/@codewire/proto-ts/dist/cjs/index.js' \
  'package/node_modules/@codewire/proto-ts/dist/cjs/package.json'; do
  grep -qx "$required" "$work/contents" || fail "the tarball is missing $required"
done

# ESM consumer: plain Node ESM, Node CJS require(), tsx, and TypeScript nodenext.
consumer_esm="$work/consumer-esm"
mkdir -p "$consumer_esm"
printf '{"name":"consumer-esm","private":true,"type":"module"}\n' >"$consumer_esm/package.json"
(cd "$consumer_esm" && npm install --silent --ignore-scripts --no-audit --no-fund "$tarball")
# shellcheck disable=SC2016 # the module source is JavaScript, not shell.
(cd "$consumer_esm" && CODEWIRE_API_KEY="cw_example" node --input-type=module -e '
const warnings = [];
process.on("warning", (w) => warnings.push(w));
const sdk = await import("@codewire/sdk");
for (const name of ["Codewire", "CodewireError", "Sandbox", "Sandboxes", "Environment"]) {
  if (typeof sdk[name] !== "function") throw new Error(`@codewire/sdk ESM exports no ${name}`);
}
const client = new sdk.Codewire({ apiKey: process.env.CODEWIRE_API_KEY, baseUrl: "https://codewire.example" });
if (!client.sandboxes || !client.environments) throw new Error("missing sandboxes or environments client");
client.close();
await new Promise((r) => setImmediate(r));
if (warnings.some((w) => w.code === "CODEWIRE_SETTINGS")) {
  throw new Error(`unexpected CODEWIRE_SETTINGS warning for identical key: ${warnings[0].message}`);
}
')
# shellcheck disable=SC2016 # the module source is JavaScript, not shell.
(cd "$consumer_esm" && node -e '
const sdk = require("@codewire/sdk");
for (const name of ["Codewire", "CodewireError", "Sandbox", "Sandboxes", "Environment"]) {
  if (typeof sdk[name] !== "function") throw new Error(`@codewire/sdk CJS exports no ${name}`);
}
const client = new sdk.Codewire({ apiKey: "cw_example", baseUrl: "https://codewire.example" });
if (!client.sandboxes || !client.environments) throw new Error("missing sandboxes or environments client");
client.close();
')
cat >"$consumer_esm/consumer.mts" <<'TS'
import { Codewire, CodewireError, Sandbox } from "@codewire/sdk";
export const client: Codewire = new Codewire({ apiKey: "cw_example" });
export const isError = (value: unknown): value is CodewireError => value instanceof CodewireError;
export const hasSandboxes = typeof Sandbox.create === "function" && Boolean(client.sandboxes);
client.close();
TS
(cd "$consumer_esm" && "$tsx" consumer.mts)
(cd "$consumer_esm" && "$tsx" -e 'import { Codewire, Sandbox } from "@codewire/sdk"; const c = new Codewire({ apiKey: "cw_example" }); if (!c.sandboxes || typeof Sandbox.create !== "function") process.exit(1); c.close();')
"$tsc" --noEmit --strict --module nodenext --moduleResolution nodenext --target ES2022 \
  --skipLibCheck --types node --typeRoots "$sdk/node_modules/@types" "$consumer_esm/consumer.mts"

# CJS consumer: plain Node require(), tsx, and TypeScript nodenext (.cts).
consumer_cjs="$work/consumer-cjs"
mkdir -p "$consumer_cjs"
printf '{"name":"consumer-cjs","private":true,"type":"commonjs"}\n' >"$consumer_cjs/package.json"
(cd "$consumer_cjs" && npm install --silent --ignore-scripts --no-audit --no-fund "$tarball")
# shellcheck disable=SC2016 # the module source is JavaScript, not shell.
(cd "$consumer_cjs" && node -e '
const sdk = require("@codewire/sdk");
const client = new sdk.Codewire({ apiKey: "cw_example", baseUrl: "https://codewire.example" });
if (!client.sandboxes || !client.environments) throw new Error("missing sandboxes or environments client");
client.close();
')
cat >"$consumer_cjs/consumer.cts" <<'TS'
import { Codewire, CodewireError, Sandbox } from "@codewire/sdk";
export const client: Codewire = new Codewire({ apiKey: "cw_example" });
export const isError = (value: unknown): value is CodewireError => value instanceof CodewireError;
export const hasSandboxes = typeof Sandbox.create === "function" && Boolean(client.sandboxes);
client.close();
TS
(cd "$consumer_cjs" && "$tsx" consumer.cts)
"$tsc" --noEmit --strict --module nodenext --moduleResolution nodenext --target ES2022 \
  --skipLibCheck --types node --typeRoots "$sdk/node_modules/@types" "$consumer_cjs/consumer.cts"

cp "$tarball" "$outdir/"
printf '[package-sdk-ts] wrote %s\n' "$outdir/codewire-sdk-$version.tgz"

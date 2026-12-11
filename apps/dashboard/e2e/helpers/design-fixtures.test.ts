import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import "@playwright/test";
import type playwrightConfig from "../../playwright.config";
import {
  designFixtureSpecPattern,
  designFixtureSpecs,
  designOriginAwareApplicationSpecs,
} from "./design-fixtures";

const e2e = new URL("../", import.meta.url);
const specs = readdirSync(e2e).filter((name) => name.endsWith(".ssr.ts")).sort();
const source = (name: string) => readFileSync(new URL(name, e2e), "utf8");

test("every spec that reads the design origin is classified exactly once", () => {
  const listed = new Set<string>([...designFixtureSpecs, ...designOriginAwareApplicationSpecs]);
  assert.equal(listed.size, designFixtureSpecs.length + designOriginAwareApplicationSpecs.length);
  for (const name of listed) assert.ok(specs.includes(name), `${name} does not exist`);
  const readers = specs.filter((name) => source(name).includes("CODEWIRE_DESIGN_ORIGIN"));
  assert.deepEqual(readers, [...listed].sort());
});

test("fixture specs never navigate relative to the dashboard application", () => {
  for (const name of designFixtureSpecs) {
    assert.doesNotMatch(source(name), /\.goto\(\s*["'`]\//, `${name} navigates to an application path`);
  }
});

test("the fixture pattern selects exactly the listed specs", () => {
  const selected = specs.filter((name) => designFixtureSpecPattern.test(`/repo/apps/dashboard/e2e/${name}`));
  assert.deepEqual(selected, [...designFixtureSpecs].sort());
  assert.ok(!designFixtureSpecPattern.test("/repo/apps/dashboard/e2e/xssr-dashboard.resize.ssr.ts"));
});

test("every fixture spec fails at once when its page loses a script (#3043)", () => {
  for (const name of designFixtureSpecs) {
    assert.match(source(name), /^import \{[^}]*\btest\b[^}]*\} from "\.\/helpers\/fixture-test";$/m, `${name} takes test from helpers/fixture-test`);
    assert.doesNotMatch(source(name), /from "@playwright\/test"/, `${name} bypasses helpers/fixture-test`);
  }
});

test("fixture specs take screenshots only in CSS pixels, through artifactScreenshot (#4452)", () => {
  for (const name of designFixtureSpecs) {
    assert.doesNotMatch(source(name), /\.screenshot\(/, `${name} takes a screenshot without artifactScreenshot`);
  }
});

test("the verification selector keeps exactly the fixture specs out of Kind", () => {
  const selector = readFileSync(new URL("../../../../scripts/ci/select/select-verification.sh", import.meta.url), "utf8");
  const named = [...selector.matchAll(/apps\/dashboard\/e2e\/(ssr-dashboard\.[\w.-]+\.ssr\.ts)/g)].map((match) => match[1]);
  assert.deepEqual(named.sort(), [...designFixtureSpecs].sort());
});

test("fixture specs stay stateless so design-fixtures projects can run fullyParallel", () => {
  for (const name of designFixtureSpecs) {
    assert.doesNotMatch(
      source(name),
      /\btest\.(?:describe\.serial|beforeAll|afterAll)\b/,
      `${name} shares state across tests and cannot run fullyParallel`,
    );
  }
});

test("Playwright discovery stays inside apps/dashboard/e2e and never walks target/ (#6573)", async () => {
  const e2eDir = path.resolve(fileURLToPath(e2e));
  const repoTargetDir = path.resolve(e2eDir, "../../../target");
  const previousOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  process.env.CODEWIRE_DESIGN_ORIGIN = "http://127.0.0.1:4174";
  let config: typeof playwrightConfig;
  try {
    const configUrl = new URL("../../playwright.config.ts", import.meta.url).href;
    const loaded = await import(configUrl) as { default: typeof playwrightConfig };
    config = loaded.default;
  } finally {
    if (previousOrigin === undefined) delete process.env.CODEWIRE_DESIGN_ORIGIN;
    else process.env.CODEWIRE_DESIGN_ORIGIN = previousOrigin;
  }
  assert.equal(path.resolve(config.testDir ?? ""), e2eDir);
  const projectNames = (config.projects ?? []).map((project) => project.name);
  assert.ok(projectNames.includes("design-fixtures-desktop"));
  assert.ok(projectNames.includes("design-fixtures-mobile"));
  for (const project of config.projects ?? []) {
    const projectTestDir = path.resolve(project.testDir ?? config.testDir ?? "");
    assert.equal(projectTestDir, e2eDir, `project ${project.name} walks outside apps/dashboard/e2e`);
    assert.ok(
      path.relative(projectTestDir, repoTargetDir).startsWith(".."),
      `project ${project.name} testDir encompasses target/`,
    );
  }
});

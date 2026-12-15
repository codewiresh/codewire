import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { formatSccacheSummary } from "./lib.mjs";

export function runPost({ env = process.env, execFile = execFileSync, stdout = process.stdout } = {}) {
  if (env.STATE_SCCACHE_ENABLED !== "true") {
    return;
  }
  try {
    const stats = execFile("sccache", ["--show-stats"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 10_000,
    });
    stdout.write(`${stats}\n`);
    const summary = formatSccacheSummary(stats);
    if (summary && env.GITHUB_STEP_SUMMARY) {
      appendFileSync(env.GITHUB_STEP_SUMMARY, `${summary}\n`, { encoding: "utf8" });
    }
  } catch {
    // Non-fatal: sccache server may not have been started during the job.
  }
  try {
    execFile("sccache", ["--stop-server"], {
      stdio: "ignore",
      timeout: 5_000,
    });
  } catch {
    // Non-fatal.
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runPost();
}

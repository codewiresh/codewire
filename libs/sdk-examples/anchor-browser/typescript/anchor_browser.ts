// Runs an Anchor Browser web task from a locked Codewire sandbox whose
// ANCHORBROWSER_API_KEY stays outside the VM behind Codewire's front-door proxy.
//
// Reads CODEWIRE_API_KEY (or CODEWIRE_JWT_TOKEN), CODEWIRE_ORGANIZATION_ID, and
// ANCHORBROWSER_API_KEY (or ANCHOR_API_KEY on the first run to store the secret).
// Set CODEWIRE_ANCHOR_SNAPSHOT to boot directly from a warm snapshot with the
// Anchor SDK preinstalled.
//
//   npm start

import { setTimeout as delay } from "node:timers/promises";
import { Codewire } from "@codewire/sdk";

const secretProject = process.env.CODEWIRE_SECRET_PROJECT?.trim() || "anchor";
const networkPolicy = process.env.CODEWIRE_NETWORK_POLICY?.trim() || "anchor-only";

const taskScript = `
import { client, Sessions, Tools } from "anchorbrowser";

client.setConfig({ auth: () => process.env.ANCHORBROWSER_API_KEY });

const session = await Sessions.createSession({
  body: { session: { timeout: { max_duration: 10, idle_timeout: 3 } } },
});
try {
  const result = await Tools.performWebTask({
    query: { sessionId: session.data.id },
    body: {
      prompt: "Return the title and price of the first three books",
      url: "https://books.toscrape.com",
    },
  });
  console.log(result.data.result);
} finally {
  await Sessions.deleteSession({ path: { session_id: session.data.id } });
  console.log("anchor session ended");
}
`;

async function ensureAnchorSecret(client: Codewire): Promise<void> {
  const projects = await client.secretProjects.list();
  const project =
    projects.find((item) => item.name === secretProject) ??
    (await client.secretProjects.create({ name: secretProject }));

  const apiKey =
    process.env.ANCHORBROWSER_API_KEY?.trim() ||
    process.env.ANCHOR_API_KEY?.trim();
  if (apiKey) {
    await client.secretProjects.setSecret(project.id, {
      key: "ANCHORBROWSER_API_KEY",
      value: apiKey,
      binding: {
        hosts: ["api.anchorbrowser.io"],
        presentation: {
          kind: "header",
          headers: ["anchor-api-key"],
          scheme: "none",
        },
      },
    });
    return;
  }

  const existing = await client.secretProjects.listSecrets(project.id);
  if (!existing.some((secret) => secret.key === "ANCHORBROWSER_API_KEY")) {
    throw new Error(
      `ANCHORBROWSER_API_KEY is not stored in secret project "${secretProject}"; export ANCHORBROWSER_API_KEY on the first run`,
    );
  }
}

async function ensureAnchorPolicy(client: Codewire): Promise<void> {
  const policies = await client.networkPolicies.list();
  if (policies.some((policy) => policy.name === networkPolicy)) {
    return;
  }
  await client.networkPolicies.create(networkPolicy, [
    { target: "api.anchorbrowser.io", ports: [443] },
    { target: "connect.anchorbrowser.io", ports: [443] },
  ]);
}

async function lockSandboxToAnchor(client: Codewire, sandboxId: string): Promise<string> {
  const deadline = Date.now() + 15_000;
  while (true) {
    const status = await client.networkPolicies.select(sandboxId, networkPolicy);
    if (status.enforcement === "failed_closed") {
      throw new Error(`network policy failed closed: ${status.failure_code ?? "unknown"}`);
    }
    if (
      (status.enforcement !== "enforcing" && status.enforcement !== "unconfirmed") ||
      Date.now() >= deadline
    ) {
      return status.enforcement;
    }
    await delay(500);
  }
}

async function runAnchorTask(): Promise<void> {
  const snapshotId = process.env.CODEWIRE_ANCHOR_SNAPSHOT?.trim() || undefined;
  const client = new Codewire({ timeout: 300_000 });
  try {
    await ensureAnchorSecret(client);
    await ensureAnchorPolicy(client);

    const sandbox = await client.sandboxes.create({
      name: "typescript-sdk-anchor-browser",
      ...(snapshotId
        ? { snapshot: snapshotId, networkPolicy }
        : { image: "workspace" }),
      secrets: secretProject,
      timeout: 600,
    });
    console.log("created", sandbox.id);
    try {
      if (!snapshotId) {
        await sandbox.commands.run(
          "mkdir -p /home/codewire/anchor && cd /home/codewire/anchor && npm init -y >/dev/null && npm install --no-audit --no-fund anchorbrowser@^1",
          { timeout: 300, check: true },
        );
      }
      const enforcement = await lockSandboxToAnchor(client, sandbox.id);

      await sandbox.files.write("/home/codewire/anchor/task.mjs", taskScript);
      const result = await sandbox.commands.run(["node", "task.mjs"], {
        cwd: "/home/codewire/anchor",
        timeout: 300,
        check: true,
      });
      process.stdout.write(result.stdout);

      const probe = await sandbox.commands.run(
        ["curl", "-fsS", "--max-time", "8", "-o", "/dev/null", "https://example.org"],
        { timeout: 20 },
      );
      if (enforcement === "enforced" && probe.exitCode === 0) {
        throw new Error("expected https://example.org to be blocked by policy");
      }
      console.log(`example.org blocked (curl exit ${probe.exitCode})`);
    } finally {
      await sandbox.delete();
      console.log("deleted", sandbox.id);
    }
  } finally {
    client.close();
  }
}

runAnchorTask().catch((error: unknown) => {
  console.error(
    "anchor-browser example failed:",
    error instanceof Error ? error.message : error,
  );
  process.exit(1);
});

/**
 * Minimal quickstart demonstrating `@codewire/ai-sdk-sandbox` with Vercel AI SDK
 * `HarnessAgent` and tool-safe `.restricted()` sandbox sessions.
 *
 * Run against live Codewire:
 *   export CODEWIRE_API_KEY="<your-api-key>"
 *   node examples/quickstart.ts
 */
import {
  createCodewireNetworkSandboxSession,
  type HarnessV1NetworkSandboxSession,
  type HarnessV1SandboxTemplate,
} from "../src/index.ts";

/**
 * Structural stand-in matching `@ai-sdk/harness/agent`'s `HarnessAgent`.
 * In your application, replace this with:
 *
 *   import { HarnessAgent } from "@ai-sdk/harness/agent";
 *   import { claudeCode } from "@ai-sdk/harness-claude-code";
 *   const agent = new HarnessAgent({ harness: claudeCode, model: "claude-sonnet-4-6" });
 */
interface HarnessAgentLike {
  getSandboxTemplate(): Promise<HarnessV1SandboxTemplate>;
  createSession(opts: {
    sandboxSession: HarnessV1NetworkSandboxSession;
  }): Promise<{ destroy(): Promise<void> }>;
}

export async function runWithHarnessAgent(agent: HarnessAgentLike): Promise<void> {
  const sandboxSession = await createCodewireNetworkSandboxSession({
    runtime: "node24",
    ports: [4000],
    networkPolicy: "web",
    resources: { cpu: 2, memoryMb: 4096, diskGb: 20 },
    template: await agent.getSandboxTemplate(),
  });

  const agentSession = await agent.createSession({ sandboxSession });
  try {
    // Pass the tool-safe restricted view to agent/tool invocations:
    const toolSandbox = sandboxSession.restricted();
    await toolSandbox.writeTextFile({
      path: "hello.mjs",
      content: 'console.log("Hello from Codewire + Vercel AI SDK");\n',
    });

    const result = await toolSandbox.run({ command: ["node", "hello.mjs"] });
    process.stdout.write(result.stdout);

    const preview = await sandboxSession.getPortEndpoint({
      port: 4000,
      protocol: "wss",
    });
    process.stdout.write(`Bridge endpoint: ${preview.url}\n`);
  } finally {
    await agentSession.destroy();
    await sandboxSession.destroy();
  }
}

async function main(): Promise<void> {
  const demoAgent: HarnessAgentLike = {
    async getSandboxTemplate() {
      return {
        id: "quickstart-node24",
        ports: [4000],
        files: {
          "README.sandbox.md": "# Codewire Vercel AI SDK Sandbox\n",
        },
      };
    },
    async createSession() {
      return {
        async destroy() {},
      };
    },
  };

  await runWithHarnessAgent(demoAgent);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await main();
}

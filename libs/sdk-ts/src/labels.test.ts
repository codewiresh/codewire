import assert from "node:assert/strict";
import { create, toBinary } from "@bufbuild/protobuf";
import { BadRequestSchema } from "@codewire/proto-ts";
import { Codewire, CodewireError } from "./index.js";

/** Labels through the real Connect JSON codec against a fake HTTP boundary. */
export async function runLabelTests(): Promise<void> {
  const calls: { method: string; body: Record<string, any> }[] = [];
  const environment = (id: string, labels?: Record<string, string>) => ({
    id, orgId: "org-one", type: "sandbox", state: "ENVIRONMENT_STATE_RUNNING",
    stateChangedAt: "2026-11-22T10:00:00Z", createdAt: "2026-11-22T10:00:00Z",
    sourceSelection: {}, ...(labels ? { labels } : {}),
  });
  const refusal = "an environment has at most 64 labels; this would leave 65";
  const cw = new Codewire({
    apiKey: "synthetic-opaque-oauth", baseUrl: "https://sdk.example.test", orgId: "org-one",
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      const method = url.pathname.split("/").at(-1)!;
      const body = request.method === "GET" ? JSON.parse(url.searchParams.get("message") ?? "{}") : await request.json();
      calls.push({ method, body });
      const response = (value: object, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
      if (method === "CreateEnvironment") return response({ environment: environment("env-a", body.labels) });
      if (method === "ListEnvironments") {
        return response({ environments: [environment("env-a", { team: "search", job: "nightly" }), environment("env-b")] });
      }
      if (method === "UpdateEnvironmentLabels" && body.environmentId === "refused") {
        const detail = toBinary(BadRequestSchema, create(BadRequestSchema, {
          fieldViolations: [{ field: "labels", description: refusal }],
        }));
        return response({
          code: "invalid_argument", message: "validation failed",
          details: [{ type: "google.rpc.BadRequest", value: Buffer.from(detail).toString("base64") }],
        }, 400);
      }
      if (method === "UpdateEnvironmentLabels") return response({ labels: body.replace ? body.set : { team: "billing" } });
      throw new Error(`unexpected ${method}`);
    },
  });

  const created = await cw.environments.create({
    project_spec: { schema_version: 1, working_directory: "/workspace" },
    labels: { team: "search", job: "nightly" },
  });
  assert.deepEqual(calls.at(-1)!.body.labels, { team: "search", job: "nightly" });
  assert.deepEqual(created.labels, { team: "search", job: "nightly" });

  // No filter and an empty one send none; a filter is sent as given.
  for (const params of [undefined, {}, { labels: {} }]) {
    const listed = await cw.environments.list(params);
    assert.equal(calls.at(-1)!.body.labels, undefined);
    assert.deepEqual(listed.map((env) => env.labels), [{ team: "search", job: "nightly" }, {}]);
  }
  await cw.environments.list({ labels: { team: "search", job: "nightly" } });
  assert.deepEqual(calls.at(-1)!.body.labels, { team: "search", job: "nightly" });

  const replaced = await cw.environments.updateLabels("env-b", { set: { team: "search" }, replace: true });
  assert.deepEqual(calls.at(-1)!.body, {
    orgId: "org-one", environmentId: "env-b", set: { team: "search" }, replace: true,
  });
  assert.deepEqual(replaced, { team: "search" });
  const changed = await cw.environments.updateLabels("env-b", { set: { team: "billing" }, remove: ["owner"] });
  assert.deepEqual(calls.at(-1)!.body.remove, ["owner"]);
  assert.deepEqual(changed, { team: "billing" });

  const error = await cw.environments.updateLabels("refused", { set: { k65: "v" } }).then(
    () => assert.fail("an over-limit change is refused"),
    (error: unknown) => error,
  );
  assert.ok(error instanceof CodewireError);
  assert.equal(error.status, 400);
  assert.deepEqual(error.violations, [{ field: "labels", description: refusal }]);
  console.log("labels: ok");
}

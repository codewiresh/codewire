import assert from "node:assert/strict";
import { Codewire } from "./index.js";

/** One-call personal profile binding through the real Connect JSON codec. */
export async function runProfileBindingTests(): Promise<void> {
  const calls: { method: string; auth: string | null; body: Record<string, any> }[] = [];
  const fakeFetch: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const method = url.pathname.split("/").at(-1)!;
    const body = await request.json();
    calls.push({ method, auth: request.headers.get("authorization"), body });
    const response = (value: object, status = 200) =>
      new Response(JSON.stringify(value), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    if (method === "GetAccessProfile") {
      return response({
        accessProfile: {
          id: "11111111-1111-1111-1111-111111111111",
          name: "work",
          revision: "9",
          entries: [],
          isDefault: false,
        },
      });
    }
    if (method === "CreateEnvironment") {
      return response({
        environment: {
          id: "env-bound",
          orgId: "org-one",
          type: "sandbox",
          state: "ENVIRONMENT_STATE_RUNNING",
          stateChangedAt: "2026-11-26T10:00:00Z",
          createdAt: "2026-11-26T10:00:00Z",
          sourceSelection: {
            credentials: { profile: body.projectSpec.credentials.profile },
            profileRevision: body.expectedProfileRevision,
          },
        },
      });
    }
    throw new Error(`unexpected ${method}`);
  };

  const apiKeyClient = new Codewire({
    apiKey: "cw_synthetic",
    organizationId: "org-one",
    apiUrl: "https://sdk.example.test",
    fetch: fakeFetch,
  });
  await assert.rejects(
    () =>
      apiKeyClient.environments.create({
        profile: "work",
        confirm_personal_credentials: true,
        project_spec: { schema_version: 1, working_directory: "/workspace" },
      }),
    /CODEWIRE_JWT_TOKEN.*cw auth token/,
  );

  const tokenClient = new Codewire({
    jwtToken: "ut_synthetic",
    organizationId: "org-one",
    apiUrl: "https://sdk.example.test",
    fetch: fakeFetch,
  });
  await assert.rejects(
    () =>
      tokenClient.environments.create({
        profile: "work",
        project_spec: { schema_version: 1, working_directory: "/workspace" },
      }),
    /confirm_personal_credentials/,
  );
  await assert.rejects(
    () =>
      tokenClient.environments.create({
        profile: "local:work",
        confirm_personal_credentials: true,
        project_spec: { schema_version: 1, working_directory: "/workspace" },
      }),
    /local credential profiles/,
  );
  await assert.rejects(
    () =>
      tokenClient.environments.create({
        profile: "work",
        expected_profile_revision: 3n,
        confirm_personal_credentials: true,
        project_spec: { schema_version: 1, working_directory: "/workspace" },
      }),
    /do not set project_spec\.credentials or expected_profile_revision/,
  );
  assert.equal(calls.length, 0, "all refusals happen before any request");

  const env = await tokenClient.environments.create({
    name: "bound-agent",
    profile: "work",
    confirm_personal_credentials: true,
    project_spec: { schema_version: 1, image: "workspace", working_directory: "/workspace" },
  });
  assert.equal(env.id, "env-bound");
  assert.equal(calls.length, 2);
  assert.equal(calls[0].method, "GetAccessProfile");
  assert.equal(calls[0].auth, "Bearer ut_synthetic");
  assert.equal(calls[0].body.name, "work");
  assert.equal(calls[1].method, "CreateEnvironment");
  assert.equal(calls[1].body.projectSpec.credentials.profile, "platform:id:11111111-1111-1111-1111-111111111111");
  assert.equal(calls[1].body.expectedProfileRevision, "9");
  assert.equal(calls[1].body.confirmPersonalCredentials, true);

  // Explicit id:<uuid> selector also resolves by accessProfileId.
  calls.length = 0;
  await tokenClient.environments.create({
    profile: "id:11111111-1111-1111-1111-111111111111",
    confirm_personal_credentials: true,
    project_spec: { schema_version: 1, working_directory: "/workspace" },
  });
  assert.equal(calls[0].method, "GetAccessProfile");
  assert.equal(calls[0].body.accessProfileId, "11111111-1111-1111-1111-111111111111");
  console.log("profile-binding: ok");
}

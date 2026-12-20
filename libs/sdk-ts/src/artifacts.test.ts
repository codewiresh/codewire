import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import {
  ArtifactRenderKind,
  ArtifactSummarySchema,
  ArtifactVersionInfoSchema,
  ArtifactVisibility,
  DownloadArtifactVersionResponseSchema,
} from "@codewire/proto-ts/gen/codewire/v1/artifact_pb";
import { Artifacts } from "./artifacts.js";
import type { ArtifactClient } from "./transport.js";
import { CodewireError } from "./types.js";

let count = 0;
async function test(name: string, run: () => Promise<void>) {
  await run();
  count++;
  console.log(`ok ${count} - ${name}`);
}

const sha256 = (data: Uint8Array | string) =>
  createHash("sha256").update(data).digest("hex");

const sampleSummary = (visibility = ArtifactVisibility.PRIVATE) =>
  create(ArtifactSummarySchema, {
    id: "art_1",
    orgId: "org_test",
    creatorUserId: "usr_1",
    creatorDisplayName: "Ada",
    title: "Report",
    visibility,
    latestVersion: 2,
    latestFilename: "report.md",
    latestContentType: "text/markdown",
    latestRenderKind: ArtifactRenderKind.MARKDOWN,
    latestSizeBytes: 11n,
    latestPublisherLabel: "sdk-ts",
    sourceEnvironmentId: "env_1",
    sourceEnvironmentName: "dev",
    createdAt: timestampFromDate(new Date("2026-12-19T10:00:00Z")),
    updatedAt: timestampFromDate(new Date("2026-12-19T10:05:00Z")),
  });

const sampleVersion = (digest: string, sizeBytes = 11n) =>
  create(ArtifactVersionInfoSchema, {
    id: "ver_2",
    artifactId: "art_1",
    versionNumber: 2,
    filename: "report.md",
    contentType: "text/markdown",
    renderKind: ArtifactRenderKind.MARKDOWN,
    sizeBytes,
    sha256: digest,
    sourceEnvironmentId: "env_1",
    sourceEnvironmentName: "dev",
    sourceSessionId: "ses_1",
    publisherLabel: "sdk-ts",
    createdByUserId: "usr_1",
    createdByDisplayName: "Ada",
    createdAt: timestampFromDate(new Date("2026-12-19T10:05:00Z")),
    committedAt: timestampFromDate(new Date("2026-12-19T10:05:01Z")),
    viewerPath: "/a/art_1/2",
  });

await test("list, get, updateVisibility, sendToSandbox, and delete round-trip", async () => {
  const seen: string[] = [];
  const digest = sha256("hello world");
  const client = {
    async listArtifacts(req: { orgId: string; sourceEnvironmentId: string; limit: number }) {
      seen.push("list");
      assert.deepEqual(req, { orgId: "org_test", sourceEnvironmentId: "env_1", limit: 25 });
      return { artifacts: [sampleSummary()] };
    },
    async getArtifactVersion(req: { artifactId: string; versionNumber: number }) {
      seen.push("get");
      assert.deepEqual(req, { artifactId: "art_1", versionNumber: 2 });
      const ver = sampleVersion(digest);
      return {
        artifact: sampleSummary(),
        version: ver,
        versions: [ver],
        canShare: true,
        orgName: "Acme",
        orgSlug: "acme",
      };
    },
    async updateArtifactVisibility(req: { artifactId: string; visibility: ArtifactVisibility }) {
      seen.push("visibility");
      assert.equal(req.artifactId, "art_1");
      assert.equal(req.visibility, ArtifactVisibility.ORG_MEMBERS);
      return { artifact: sampleSummary(ArtifactVisibility.ORG_MEMBERS) };
    },
    async sendArtifactToSandbox(req: {
      artifactId: string;
      versionNumber: number;
      targetEnvironmentId: string;
      destinationPath: string;
    }) {
      seen.push("send");
      assert.deepEqual(req, {
        artifactId: "art_1",
        versionNumber: 2,
        targetEnvironmentId: "env_dest",
        destinationPath: "/workspace/out.md",
      });
      return {
        targetEnvironmentId: "env_dest",
        destinationPath: "/workspace/out.md",
        bytesWritten: 11n,
        sha256: digest,
      };
    },
    async deleteArtifact(req: { artifactId: string }) {
      seen.push("delete");
      assert.deepEqual(req, { artifactId: "art_1" });
      return {};
    },
  } as unknown as ArtifactClient;

  const artifacts = new Artifacts(client, "org_test");
  const listed = await artifacts.list({ sourceEnvironmentId: "env_1", limit: 25 });
  assert.equal(listed.length, 1);
  assert.equal(listed[0]?.visibility, "private");
  assert.equal(listed[0]?.latestRenderKind, "markdown");
  assert.equal(listed[0]?.createdAt, "2026-12-19T10:00:00.000Z");

  const detail = await artifacts.get("art_1", { version: 2 });
  assert.equal(detail.canShare, true);
  assert.equal(detail.orgSlug, "acme");
  assert.equal(detail.version.viewerPath, "/a/art_1/2");

  const updated = await artifacts.updateVisibility("art_1", "org_members");
  assert.equal(updated.visibility, "org_members");

  const sent = await artifacts.sendToSandbox("art_1", "env_dest", {
    version: 2,
    destinationPath: "/workspace/out.md",
  });
  assert.equal(sent.bytesWritten, 11n);
  assert.equal(sent.destinationPath, "/workspace/out.md");

  await artifacts.delete("art_1");
  assert.deepEqual(seen, ["list", "get", "visibility", "send", "delete"]);
});

await test("upload chunks bytes according to maxChunkBytes and verifies SHA-256", async () => {
  const payload = "0123456789abcdef";
  const digest = sha256(payload);
  const chunks: Array<{ offset: bigint; text: string }> = [];

  const client = {
    async beginArtifactUpload(req: {
      orgId: string;
      filename: string;
      title: string;
      expectedSizeBytes: bigint;
      publisherLabel: string;
    }) {
      assert.equal(req.orgId, "org_test");
      assert.equal(req.filename, "data.txt");
      assert.equal(req.title, "Data");
      assert.equal(req.expectedSizeBytes, 16n);
      assert.equal(req.publisherLabel, "sdk-ts");
      return {
        uploadId: "upl_1",
        artifactId: "art_1",
        versionNumber: 1,
        maxChunkBytes: 6,
      };
    },
    async uploadArtifactChunk(req: { uploadId: string; offset: bigint; data: Uint8Array }) {
      assert.equal(req.uploadId, "upl_1");
      chunks.push({ offset: req.offset, text: new TextDecoder().decode(req.data) });
      return { uploadId: req.uploadId, bytesReceived: req.offset + BigInt(req.data.byteLength) };
    },
    async completeArtifactUpload(req: { uploadId: string; expectedSha256: string }) {
      assert.equal(req.uploadId, "upl_1");
      assert.equal(req.expectedSha256, digest);
      return {
        artifact: sampleSummary(),
        version: sampleVersion(digest, 16n),
        viewerPath: "/a/art_1/1",
        viewerUrl: "https://codewire.sh/a/art_1/1",
      };
    },
  } as unknown as ArtifactClient;

  const artifacts = new Artifacts(client, "org_test");
  const result = await artifacts.upload("data.txt", payload, {
    title: "Data",
    publisherLabel: "sdk-ts",
  });

  assert.equal(result.viewerPath, "/a/art_1/1");
  assert.equal(result.viewerUrl, "https://codewire.sh/a/art_1/1");
  assert.deepEqual(chunks, [
    { offset: 0n, text: "012345" },
    { offset: 6n, text: "6789ab" },
    { offset: 12n, text: "cdef" },
  ]);
});

await test("upload aborts staged bytes when a chunk upload fails", async () => {
  const aborted: string[] = [];
  const client = {
    async beginArtifactUpload() {
      return { uploadId: "upl_abort", artifactId: "art_1", versionNumber: 1, maxChunkBytes: 4 };
    },
    async uploadArtifactChunk() {
      throw new ConnectError("storage unavailable", Code.Internal);
    },
    async abortArtifactUpload(req: { uploadId: string }) {
      aborted.push(req.uploadId);
      return {};
    },
  } as unknown as ArtifactClient;

  const artifacts = new Artifacts(client, "org_test");
  await assert.rejects(
    artifacts.upload("fail.txt", "abcdef"),
    (err: unknown) => err instanceof CodewireError && err.status === 500,
  );
  assert.deepEqual(aborted, ["upl_abort"]);
});

await test("download and downloadStream verify SHA-256 and reject corruption", async () => {
  const payload = new TextEncoder().encode("hello artifact stream");
  const digest = sha256(payload);

  const okClient = {
    downloadArtifactVersion() {
      return (async function* () {
        yield create(DownloadArtifactVersionResponseSchema, {
          payload: { case: "info", value: sampleVersion(digest, BigInt(payload.byteLength)) },
        });
        yield create(DownloadArtifactVersionResponseSchema, {
          payload: { case: "chunk", value: payload.subarray(0, 6) },
        });
        yield create(DownloadArtifactVersionResponseSchema, {
          payload: { case: "chunk", value: payload.subarray(6) },
        });
      })();
    },
  } as unknown as ArtifactClient;

  const artifacts = new Artifacts(okClient, "org_test");
  const downloaded = await artifacts.download("art_1");
  assert.equal(downloaded.version.filename, "report.md");
  assert.equal(new TextDecoder().decode(downloaded.data), "hello artifact stream");

  const { version, stream } = await artifacts.downloadStream("art_1");
  assert.equal(version.sha256, digest);
  const streamedChunks: Uint8Array[] = [];
  for await (const chunk of stream) {
    streamedChunks.push(chunk);
  }
  assert.equal(streamedChunks.length, 2);

  const badClient = {
    downloadArtifactVersion() {
      return (async function* () {
        yield create(DownloadArtifactVersionResponseSchema, {
          payload: { case: "info", value: sampleVersion("0000000000000000", 5n) },
        });
        yield create(DownloadArtifactVersionResponseSchema, {
          payload: { case: "chunk", value: new TextEncoder().encode("hello") },
        });
      })();
    },
  } as unknown as ArtifactClient;

  await assert.rejects(
    new Artifacts(badClient, "org_test").download("art_1"),
    (err: unknown) => err instanceof CodewireError && err.message.includes("SHA-256 mismatch"),
  );
});

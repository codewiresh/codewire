import { createHash } from "node:crypto";
import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import {
  ArtifactRenderKind as ProtoArtifactRenderKind,
  ArtifactVisibility as ProtoArtifactVisibility,
  type ArtifactSummary as ProtoArtifactSummary,
  type ArtifactVersionInfo as ProtoArtifactVersionInfo,
} from "@codewire/proto-ts/gen/codewire/v1/artifact_pb";
import type { ArtifactClient } from "./transport.js";
import { CodewireError, mapConnectError } from "./types.js";

const DEFAULT_UPLOAD_CHUNK_BYTES = 4 * 1024 * 1024;

export type ArtifactVisibility = "unspecified" | "private" | "org_members";
export type ArtifactWritableVisibility = "private" | "org_members";
export type ArtifactRenderKind = "unspecified" | "markdown" | "image" | "download";

export interface ArtifactSummary {
  readonly id: string;
  readonly orgId: string;
  readonly creatorUserId: string;
  readonly creatorDisplayName: string;
  readonly title: string;
  readonly visibility: ArtifactVisibility;
  readonly latestVersion: number;
  readonly latestFilename: string;
  readonly latestContentType: string;
  readonly latestRenderKind: ArtifactRenderKind;
  readonly latestSizeBytes: bigint;
  readonly latestPublisherLabel: string;
  readonly sourceEnvironmentId: string;
  readonly sourceEnvironmentName: string;
  readonly createdAt?: string;
  readonly updatedAt?: string;
}

export interface ArtifactVersion {
  readonly id: string;
  readonly artifactId: string;
  readonly versionNumber: number;
  readonly filename: string;
  readonly contentType: string;
  readonly renderKind: ArtifactRenderKind;
  readonly sizeBytes: bigint;
  readonly sha256: string;
  readonly sourceEnvironmentId: string;
  readonly sourceEnvironmentName: string;
  readonly sourceSessionId: string;
  readonly publisherLabel: string;
  readonly createdByUserId: string;
  readonly createdByDisplayName: string;
  readonly createdAt?: string;
  readonly committedAt?: string;
  readonly viewerPath: string;
}

export interface ArtifactVersionDetail {
  readonly artifact: ArtifactSummary;
  readonly version: ArtifactVersion;
  readonly versions: ArtifactVersion[];
  readonly canShare: boolean;
  readonly orgName: string;
  readonly orgSlug: string;
}

export interface ArtifactListOptions {
  /** Override the client's default organization ID. */
  orgId?: string;
  /** Filter to artifacts with at least one version published from this environment. */
  sourceEnvironmentId?: string;
  /** Maximum number of artifacts to return. */
  limit?: number;
}

export interface ArtifactGetOptions {
  /** Specific version number (omit or 0 for latest committed version). */
  version?: number;
}

export interface ArtifactUploadOptions {
  /** Override the client's default organization ID. */
  orgId?: string;
  /** Publish a new immutable version of an existing artifact owned by the caller. */
  artifactId?: string;
  /** Display title (defaults to filename on the server). */
  title?: string;
  /** Optional MIME type hint; server-side sniffing determines final classification. */
  contentTypeHint?: string;
  /** Optional publisher label (e.g. "Claude Code", "ci"). */
  publisherLabel?: string;
  /** Optional originating session ID. */
  sessionId?: string;
}

export interface ArtifactUploadResult {
  readonly artifact: ArtifactSummary;
  readonly version: ArtifactVersion;
  readonly viewerPath: string;
  readonly viewerUrl: string;
}

export interface ArtifactDownloadOptions {
  /** Specific version number (omit or 0 for latest committed version). */
  version?: number;
}

export interface ArtifactDownload {
  readonly version: ArtifactVersion;
  readonly data: Uint8Array;
}

export interface ArtifactDownloadStream {
  readonly version: ArtifactVersion;
  readonly stream: AsyncIterable<Uint8Array>;
}

export interface SendArtifactToSandboxOptions {
  /** Specific version number (omit or 0 for latest committed version). */
  version?: number;
  /** Destination path inside the target Sandbox (defaults to `/workspace/<filename>`). */
  destinationPath?: string;
}

export interface SendArtifactToSandboxResult {
  readonly targetEnvironmentId: string;
  readonly destinationPath: string;
  readonly bytesWritten: bigint;
  readonly sha256: string;
}

function formatTimestamp(ts?: Timestamp): string | undefined {
  if (!ts) return undefined;
  return timestampDate(ts).toISOString();
}

function fromProtoVisibility(value: ProtoArtifactVisibility): ArtifactVisibility {
  switch (value) {
    case ProtoArtifactVisibility.PRIVATE:
      return "private";
    case ProtoArtifactVisibility.ORG_MEMBERS:
      return "org_members";
    default:
      return "unspecified";
  }
}

function toProtoVisibility(value: ArtifactWritableVisibility): ProtoArtifactVisibility {
  switch (value) {
    case "private":
      return ProtoArtifactVisibility.PRIVATE;
    case "org_members":
      return ProtoArtifactVisibility.ORG_MEMBERS;
    default:
      throw new Error(`invalid artifact visibility: ${String(value)}`);
  }
}

function fromProtoRenderKind(value: ProtoArtifactRenderKind): ArtifactRenderKind {
  switch (value) {
    case ProtoArtifactRenderKind.MARKDOWN:
      return "markdown";
    case ProtoArtifactRenderKind.IMAGE:
      return "image";
    case ProtoArtifactRenderKind.DOWNLOAD:
      return "download";
    default:
      return "unspecified";
  }
}

export function fromProtoArtifactSummary(summary: ProtoArtifactSummary): ArtifactSummary {
  return {
    id: summary.id,
    orgId: summary.orgId,
    creatorUserId: summary.creatorUserId,
    creatorDisplayName: summary.creatorDisplayName,
    title: summary.title,
    visibility: fromProtoVisibility(summary.visibility),
    latestVersion: summary.latestVersion,
    latestFilename: summary.latestFilename,
    latestContentType: summary.latestContentType,
    latestRenderKind: fromProtoRenderKind(summary.latestRenderKind),
    latestSizeBytes: summary.latestSizeBytes,
    latestPublisherLabel: summary.latestPublisherLabel,
    sourceEnvironmentId: summary.sourceEnvironmentId,
    sourceEnvironmentName: summary.sourceEnvironmentName,
    createdAt: formatTimestamp(summary.createdAt),
    updatedAt: formatTimestamp(summary.updatedAt),
  };
}

export function fromProtoArtifactVersion(version: ProtoArtifactVersionInfo): ArtifactVersion {
  return {
    id: version.id,
    artifactId: version.artifactId,
    versionNumber: version.versionNumber,
    filename: version.filename,
    contentType: version.contentType,
    renderKind: fromProtoRenderKind(version.renderKind),
    sizeBytes: version.sizeBytes,
    sha256: version.sha256,
    sourceEnvironmentId: version.sourceEnvironmentId,
    sourceEnvironmentName: version.sourceEnvironmentName,
    sourceSessionId: version.sourceSessionId,
    publisherLabel: version.publisherLabel,
    createdByUserId: version.createdByUserId,
    createdByDisplayName: version.createdByDisplayName,
    createdAt: formatTimestamp(version.createdAt),
    committedAt: formatTimestamp(version.committedAt),
    viewerPath: version.viewerPath,
  };
}

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === "string" ? new TextEncoder().encode(data) : data;
}

export class Artifacts {
  constructor(
    private client: ArtifactClient,
    private orgId: string,
  ) {}

  /** List artifacts visible to the caller in an enabled organization. */
  async list(opts: ArtifactListOptions = {}): Promise<ArtifactSummary[]> {
    try {
      const response = await this.client.listArtifacts({
        orgId: opts.orgId ?? this.orgId,
        sourceEnvironmentId: opts.sourceEnvironmentId ?? "",
        limit: opts.limit ?? 0,
      });
      return response.artifacts.map(fromProtoArtifactSummary);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Get metadata, provenance, and committed version list for one artifact version. */
  async get(artifactId: string, opts: ArtifactGetOptions = {}): Promise<ArtifactVersionDetail> {
    try {
      const response = await this.client.getArtifactVersion({
        artifactId,
        versionNumber: opts.version ?? 0,
      });
      if (!response.artifact) {
        throw new Error("artifact response omitted artifact");
      }
      if (!response.version) {
        throw new Error("artifact response omitted version");
      }
      return {
        artifact: fromProtoArtifactSummary(response.artifact),
        version: fromProtoArtifactVersion(response.version),
        versions: response.versions.map(fromProtoArtifactVersion),
        canShare: response.canShare,
        orgName: response.orgName,
        orgSlug: response.orgSlug,
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Upload an artifact atomically using chunked upload, SHA-256 verification,
   * and automatic abort-on-failure cleanup.
   */
  async upload(
    filename: string,
    data: Uint8Array | string,
    opts: ArtifactUploadOptions = {},
  ): Promise<ArtifactUploadResult> {
    const bytes = toBytes(data);
    const sha256 = createHash("sha256").update(bytes).digest("hex");

    let uploadId = "";
    try {
      const begin = await this.client.beginArtifactUpload({
        orgId: opts.orgId ?? this.orgId,
        artifactId: opts.artifactId ?? "",
        filename,
        title: opts.title ?? "",
        expectedSizeBytes: BigInt(bytes.byteLength),
        contentTypeHint: opts.contentTypeHint ?? "",
        publisherLabel: opts.publisherLabel ?? "",
        sessionId: opts.sessionId ?? "",
      });
      uploadId = begin.uploadId;
      const chunkSize =
        begin.maxChunkBytes > 0 ? begin.maxChunkBytes : DEFAULT_UPLOAD_CHUNK_BYTES;

      for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
        const chunk = bytes.subarray(offset, Math.min(offset + chunkSize, bytes.byteLength));
        await this.client.uploadArtifactChunk({
          uploadId,
          offset: BigInt(offset),
          data: chunk,
        });
      }

      const completed = await this.client.completeArtifactUpload({
        uploadId,
        expectedSha256: sha256,
      });
      uploadId = "";
      if (!completed.artifact || !completed.version) {
        throw new Error("completeArtifactUpload response omitted artifact or version");
      }
      return {
        artifact: fromProtoArtifactSummary(completed.artifact),
        version: fromProtoArtifactVersion(completed.version),
        viewerPath: completed.viewerPath,
        viewerUrl: completed.viewerUrl,
      };
    } catch (error) {
      if (uploadId) {
        try {
          await this.client.abortArtifactUpload({ uploadId });
        } catch {
          // Best-effort cleanup of staged upload bytes.
        }
      }
      throw mapConnectError(error);
    }
  }

  /**
   * Stream one committed artifact version with upfront metadata and
   * end-of-stream SHA-256 verification.
   */
  async downloadStream(
    artifactId: string,
    opts: ArtifactDownloadOptions = {},
  ): Promise<ArtifactDownloadStream> {
    try {
      const iterable = this.client.downloadArtifactVersion({
        artifactId,
        versionNumber: opts.version ?? 0,
      });
      const iterator = iterable[Symbol.asyncIterator]();

      let version: ArtifactVersion | undefined;
      let firstChunk: Uint8Array | undefined;
      while (true) {
        const next = await iterator.next();
        if (next.done) break;
        const payload = next.value.payload;
        if (payload.case === "info") {
          version = fromProtoArtifactVersion(payload.value);
          break;
        }
        if (payload.case === "chunk") {
          firstChunk = payload.value;
          break;
        }
      }

      if (!version) {
        throw new Error("artifact download stream omitted metadata header");
      }

      const expectedSha256 = version.sha256;
      const stream: AsyncIterable<Uint8Array> = {
        async *[Symbol.asyncIterator]() {
          const hash = createHash("sha256");
          try {
            if (firstChunk) {
              hash.update(firstChunk);
              yield firstChunk;
            }
            while (true) {
              const next = await iterator.next();
              if (next.done) break;
              if (next.value.payload.case === "chunk") {
                hash.update(next.value.payload.value);
                yield next.value.payload.value;
              }
            }
            if (expectedSha256) {
              const actual = hash.digest("hex");
              if (actual !== expectedSha256) {
                throw new CodewireError(
                  500,
                  `downloaded artifact SHA-256 mismatch: expected ${expectedSha256}, got ${actual}`,
                );
              }
            }
          } catch (error) {
            throw mapConnectError(error);
          }
        },
      };

      return { version, stream };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Download one committed artifact version into memory and verify its SHA-256 digest. */
  async download(
    artifactId: string,
    opts: ArtifactDownloadOptions = {},
  ): Promise<ArtifactDownload> {
    const { version, stream } = await this.downloadStream(artifactId, opts);
    const chunks: Uint8Array[] = [];
    let total = 0;
    for await (const chunk of stream) {
      chunks.push(chunk);
      total += chunk.byteLength;
    }
    const data = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      data.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { version, data };
  }

  /** Change an artifact's visibility between private and organization members. */
  async updateVisibility(
    artifactId: string,
    visibility: ArtifactWritableVisibility,
  ): Promise<ArtifactSummary> {
    try {
      const response = await this.client.updateArtifactVisibility({
        artifactId,
        visibility: toProtoVisibility(visibility),
      });
      if (!response.artifact) {
        throw new Error("updateArtifactVisibility response omitted artifact");
      }
      return fromProtoArtifactSummary(response.artifact);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Stream one committed artifact version into a running Sandbox. */
  async sendToSandbox(
    artifactId: string,
    targetEnvironmentId: string,
    opts: SendArtifactToSandboxOptions = {},
  ): Promise<SendArtifactToSandboxResult> {
    try {
      const response = await this.client.sendArtifactToSandbox({
        artifactId,
        versionNumber: opts.version ?? 0,
        targetEnvironmentId,
        destinationPath: opts.destinationPath ?? "",
      });
      return {
        targetEnvironmentId: response.targetEnvironmentId,
        destinationPath: response.destinationPath,
        bytesWritten: response.bytesWritten,
        sha256: response.sha256,
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Permanently delete an artifact and all of its versions. */
  async delete(artifactId: string): Promise<void> {
    try {
      await this.client.deleteArtifact({ artifactId });
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

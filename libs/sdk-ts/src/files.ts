import { randomUUID } from "node:crypto";
import { fromProtoFileEntry, fromProtoWrittenFile } from "./convert.js";
import type { FileClient } from "./transport.js";
import { CodewireError, mapConnectError } from "./types.js";
import type { FileEntry, MkdirOptions, RemoveOptions, WrittenFile } from "./types.js";

const uploadChunkSize = 512 * 1024;
/** Maximum bytes sent per `UploadFile` or `UploadFilePart` request (64 MiB), well under the 100 MiB edge body cap. */
export const UPLOAD_PART_BYTES = 64 * 1024 * 1024;
// Cap upfront pre-allocation from the server's advertised FileEntry.size so a
// bogus or corrupted header cannot trigger an unbounded allocation.
const DOWNLOAD_PREALLOC_MAX_BYTES = 256 * 1024 * 1024;
// The ErrorInfo reason the platform gives a missing file, as distinct from a
// missing organization or environment.
const fileNotFoundReason = "FILE_NOT_FOUND";

export class Files {
  constructor(
    private client: FileClient,
    private uploadClient: FileClient,
    private orgId: string,
    private environmentId: string,
    private partBytes: number = UPLOAD_PART_BYTES,
  ) {}

  /** List files in the environment at the given path. */
  async list(dirPath?: string): Promise<FileEntry[]> {
    try {
      const entries: FileEntry[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listFiles({
          orgId: this.orgId,
          environmentId: this.environmentId,
          path: dirPath ?? "",
          pageToken,
        });
        entries.push(...response.entries.map(fromProtoFileEntry));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return entries;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * The entry `list` shows for a path, without listing its folder; a final
   * symlink is described as itself. A missing path throws a CodewireError
   * with status 404.
   */
  async stat(path: string): Promise<FileEntry> {
    try {
      const response = await this.client.statFile({
        orgId: this.orgId,
        environmentId: this.environmentId,
        path,
      });
      if (!response.entry) throw new Error("stat response omitted entry");
      return fromProtoFileEntry(response.entry);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Whether a path exists. Only a missing file (404 with reason
   * FILE_NOT_FOUND) is false; any other failure, such as an unknown
   * organization, throws.
   */
  async exists(path: string): Promise<boolean> {
    try {
      await this.stat(path);
      return true;
    } catch (error) {
      if (
        error instanceof CodewireError &&
        error.status === 404 &&
        error.reason === fileNotFoundReason
      ) {
        return false;
      }
      throw error;
    }
  }

  /**
   * Create a directory at `path`. When `opts.parents` is true (default),
   * creates missing parent directories and succeeds if `path` already exists
   * as a directory.
   */
  async mkdir(path: string, opts?: MkdirOptions): Promise<string> {
    try {
      const response = await this.client.mkdir({
        orgId: this.orgId,
        environmentId: this.environmentId,
        path,
        parents: opts?.parents ?? true,
        mode: opts?.mode ?? 0,
      });
      return response.path;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Remove a file, symlink, or directory. When `opts.recursive` is true,
   * removes directories and their contents without following symlinks; when
   * `opts.force` is true, succeeds if `path` does not exist.
   */
  async remove(path: string, opts?: RemoveOptions): Promise<void> {
    try {
      await this.client.remove({
        orgId: this.orgId,
        environmentId: this.environmentId,
        path,
        recursive: opts?.recursive ?? false,
        force: opts?.force ?? false,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Write every file in one call, at most 1,000 files and 16 MiB in all, each
   * as `upload` writes one: missing parent folders are made, the mode is 0644
   * and an existing file is replaced. No file is put in place until every
   * file is staged. `files` is a list of [path, bytes] pairs, a Map, or an
   * object from path to bytes. Returns each file's path and size in the
   * order given. A request that breaks a rule is refused whole with a
   * CodewireError of status 400; a larger batch is not split.
   */
  async writeMany(
    files: Iterable<readonly [string, Uint8Array]> | Record<string, Uint8Array>,
  ): Promise<WrittenFile[]> {
    const pairs = Symbol.iterator in files ? files : Object.entries(files);
    try {
      const response = await this.client.writeFiles({
        orgId: this.orgId,
        environmentId: this.environmentId,
        files: Array.from(pairs, ([path, content]) => ({ path, content })),
      });
      return response.files.map(fromProtoWrittenFile);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /**
   * Upload a file through FileService's typed client stream. Payloads larger
   * than 64 MiB are transparently uploaded in 64 MiB `UploadFilePart` requests
   * so files >100 MiB cross the edge without caller-side splitting.
   */
  async upload(src: Uint8Array, remotePath: string): Promise<void> {
    try {
      if (src.byteLength <= this.partBytes) {
        await this.uploadClient.uploadFile(this.uploadRequests(src, remotePath));
        return;
      }
      const uploadId = randomUUID().replaceAll("-", "");
      for (let offset = 0; offset < src.byteLength; offset += this.partBytes) {
        const end = Math.min(offset + this.partBytes, src.byteLength);
        const finish = end === src.byteLength;
        const part = src.subarray(offset, end);
        const response = await this.uploadClient.uploadFilePart(
          this.uploadPartRequests(part, remotePath, uploadId, BigInt(offset), finish),
        );
        if (response.size !== BigInt(end)) {
          throw new Error(
            `upload part ended with ${response.size.toString()} bytes held; expected ${end}`,
          );
        }
        if (finish && !response.finished) {
          throw new Error("server did not publish file after final upload part");
        }
      }
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Download a file through FileService's typed server stream. */
  async download(remotePath: string): Promise<ArrayBuffer> {
    try {
      let prealloc: Uint8Array | undefined;
      let offset = 0;
      const chunks: Uint8Array[] = [];
      let length = 0;
      for await (const response of this.client.downloadFile({
        orgId: this.orgId,
        environmentId: this.environmentId,
        path: remotePath,
      })) {
        if (response.payload.case === "info" && prealloc === undefined && chunks.length === 0) {
          const advertised = Number(response.payload.value.size);
          if (
            Number.isSafeInteger(advertised) &&
            advertised > 0 &&
            advertised <= DOWNLOAD_PREALLOC_MAX_BYTES
          ) {
            prealloc = new Uint8Array(advertised);
          }
        } else if (response.payload.case === "chunk") {
          const chunk = response.payload.value;
          if (prealloc !== undefined) {
            if (offset + chunk.byteLength <= prealloc.byteLength) {
              prealloc.set(chunk, offset);
              offset += chunk.byteLength;
              continue;
            }
            // Stream exceeded advertised size: spill written prefix into chunks.
            if (offset > 0) {
              chunks.push(prealloc.subarray(0, offset));
              length = offset;
            }
            prealloc = undefined;
          }
          chunks.push(chunk);
          length += chunk.byteLength;
        }
      }
      if (prealloc !== undefined) {
        if (offset === prealloc.byteLength) {
          return prealloc.buffer as ArrayBuffer;
        }
        return prealloc.slice(0, offset).buffer;
      }
      const data = new Uint8Array(length);
      let cursor = 0;
      for (const chunk of chunks) {
        data.set(chunk, cursor);
        cursor += chunk.byteLength;
      }
      return data.buffer;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private async *uploadRequests(src: Uint8Array, remotePath: string) {
    yield {
      payload: {
        case: "header" as const,
        value: {
          orgId: this.orgId,
          environmentId: this.environmentId,
          path: remotePath,
        },
      },
    };
    for (let offset = 0; offset < src.byteLength; offset += uploadChunkSize) {
      yield {
        payload: {
          case: "chunk" as const,
          value: src.subarray(offset, offset + uploadChunkSize),
        },
      };
    }
  }

  private async *uploadPartRequests(
    part: Uint8Array,
    remotePath: string,
    uploadId: string,
    offset: bigint,
    finish: boolean,
  ) {
    yield {
      payload: {
        case: "header" as const,
        value: {
          orgId: this.orgId,
          environmentId: this.environmentId,
          path: remotePath,
          uploadId,
          offset,
          finish,
        },
      },
    };
    for (let cursor = 0; cursor < part.byteLength; cursor += uploadChunkSize) {
      yield {
        payload: {
          case: "chunk" as const,
          value: part.subarray(cursor, cursor + uploadChunkSize),
        },
      };
    }
  }
}

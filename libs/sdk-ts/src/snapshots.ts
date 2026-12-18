import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { SnapshotState, type Snapshot } from "@codewire/proto-ts/gen/codewire/v1/snapshot_pb";
import type { SnapshotClient } from "./transport.js";
import { mapConnectError } from "./types.js";

export type SandboxSnapshotState =
  | "unspecified"
  | "capturing"
  | "ready"
  | "failed"
  | "deleting";

/** Verified Cloud Hypervisor live VM checkpoint metadata on a Snapshot. */
export interface SandboxSnapshotLiveCheckpoint {
  readonly memoryBytes: bigint;
  readonly vcpuCount: number;
  readonly memoryMib: number;
  readonly diskGib: number;
  readonly restorableLive: boolean;
  readonly liveRestoreUnavailableReason: string;
}

/** Hosted snapshot returned by `sandbox.snapshot()` and `client.snapshots`. */
export interface SandboxSnapshot {
  readonly id: string;
  readonly orgId: string;
  readonly name: string;
  readonly sourceEnvironmentId: string;
  readonly state: SandboxSnapshotState;
  readonly failureCode?: string;
  readonly sizeBytes?: bigint;
  readonly createdAt?: string;
  readonly lastUsedAt?: string;
  readonly hasLiveCheckpoint: boolean;
  readonly liveCheckpoint?: SandboxSnapshotLiveCheckpoint;
}

function formatTimestamp(ts?: Timestamp): string | undefined {
  if (!ts) return undefined;
  return timestampDate(ts).toISOString();
}

function fromProtoSnapshotState(state: SnapshotState): SandboxSnapshotState {
  switch (state) {
    case SnapshotState.CAPTURING:
      return "capturing";
    case SnapshotState.READY:
      return "ready";
    case SnapshotState.FAILED:
      return "failed";
    case SnapshotState.DELETING:
      return "deleting";
    default:
      return "unspecified";
  }
}

export function fromProtoSnapshot(snapshot: Snapshot): SandboxSnapshot {
  return {
    id: snapshot.id,
    orgId: snapshot.orgId,
    name: snapshot.name,
    sourceEnvironmentId: snapshot.sourceEnvironmentId,
    state: fromProtoSnapshotState(snapshot.state),
    failureCode: snapshot.failureCode,
    sizeBytes: snapshot.sizeBytes,
    createdAt: formatTimestamp(snapshot.createdAt),
    lastUsedAt: formatTimestamp(snapshot.lastUsedAt),
    hasLiveCheckpoint: snapshot.hasLiveCheckpoint,
    liveCheckpoint: snapshot.liveCheckpoint
      ? {
          memoryBytes: snapshot.liveCheckpoint.memoryBytes,
          vcpuCount: snapshot.liveCheckpoint.vcpuCount,
          memoryMib: snapshot.liveCheckpoint.memoryMib,
          diskGib: snapshot.liveCheckpoint.diskGib,
          restorableLive: snapshot.liveCheckpoint.restorableLive,
          liveRestoreUnavailableReason:
            snapshot.liveCheckpoint.liveRestoreUnavailableReason,
        }
      : undefined,
  };
}

function resolveOrgId(orgId: string): string {
  if (!orgId) {
    throw new Error(
      "organizationId is required — pass organizationId in ClientOptions or set CODEWIRE_ORGANIZATION_ID",
    );
  }
  return orgId;
}

export class Snapshots {
  constructor(
    private snapshots: SnapshotClient,
    private orgId: string,
  ) {}

  /** Get a snapshot by ID. */
  async get(snapshotId: string): Promise<SandboxSnapshot> {
    try {
      const response = await this.snapshots.getSnapshot({
        orgId: resolveOrgId(this.orgId),
        snapshotId,
      });
      if (!response.snapshot) {
        throw new Error("snapshot response omitted snapshot");
      }
      return fromProtoSnapshot(response.snapshot);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List snapshots in the organization. */
  async list(): Promise<SandboxSnapshot[]> {
    try {
      const response = await this.snapshots.listSnapshots({
        orgId: resolveOrgId(this.orgId),
      });
      return response.snapshots.map(fromProtoSnapshot);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename a snapshot. */
  async rename(snapshotId: string, name: string): Promise<SandboxSnapshot> {
    try {
      const response = await this.snapshots.renameSnapshot({
        orgId: resolveOrgId(this.orgId),
        snapshotId,
        name,
      });
      if (!response.snapshot) {
        throw new Error("snapshot response omitted snapshot");
      }
      return fromProtoSnapshot(response.snapshot);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a snapshot by ID. */
  async delete(snapshotId: string): Promise<void> {
    try {
      await this.snapshots.deleteSnapshot({
        orgId: resolveOrgId(this.orgId),
        snapshotId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

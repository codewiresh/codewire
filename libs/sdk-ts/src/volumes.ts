import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { VolumeState, type Volume } from "@codewire/proto-ts/gen/codewire/v1/volume_pb";
import type { VolumeClient } from "./transport.js";
import { mapConnectError } from "./types.js";

export type PersistentVolumeState =
  | "unspecified"
  | "available"
  | "attached"
  | "detaching"
  | "deleting"
  | "error";

/** Persistent block volume returned by `client.volumes`. */
export interface PersistentVolume {
  readonly id: string;
  readonly orgId: string;
  readonly name: string;
  readonly sizeGib: number;
  readonly sizeBytes: bigint;
  readonly region: string;
  readonly isolationTier: string;
  readonly state: PersistentVolumeState;
  readonly attachedEnvironmentId?: string;
  readonly sourceVolumeId?: string;
  readonly createdAt?: string;
  readonly lastAttachedAt?: string;
}

/** Options for `client.volumes.create(...)`. */
export interface CreateVolumeOptions {
  /** Unique volume name within the organization (1..=128 ASCII chars). */
  name: string;
  /** Provisioned size in GiB (`1..=500`, default `10`). */
  sizeGib?: number;
  /** Optional size in bytes (ComputeSDK helper; rounded up to whole GiB when `sizeGib` is omitted). */
  sizeBytes?: number;
  /** Optional execution region (for example `"eu"` or `"us"`). */
  region?: string;
  /** Optional existing volume ID or name to fork via O(1) copy-on-write. */
  sourceVolumeId?: string;
}

/** Options for `client.volumes.list(...)`. */
export interface ListVolumesOptions {
  region?: string;
  limit?: number;
}

/** Mount specification passed to `sandboxes.create({ volumes: [...] })`. */
export interface SandboxVolumeMount {
  /** Volume UUID or organization-unique volume name. */
  volumeId: string;
  /** Validated absolute POSIX mount path inside the sandbox container. */
  mountPath: string;
  /** Mount read-only when `true` (default `false`). */
  readOnly?: boolean;
}

const BYTES_PER_GIB = 1024 * 1024 * 1024;

function formatTimestamp(ts?: Timestamp): string | undefined {
  if (!ts) return undefined;
  return timestampDate(ts).toISOString();
}

function fromProtoVolumeState(state: VolumeState): PersistentVolumeState {
  switch (state) {
    case VolumeState.AVAILABLE:
      return "available";
    case VolumeState.ATTACHED:
      return "attached";
    case VolumeState.DETACHING:
      return "detaching";
    case VolumeState.DELETING:
      return "deleting";
    case VolumeState.ERROR:
      return "error";
    default:
      return "unspecified";
  }
}

export function fromProtoVolume(volume: Volume): PersistentVolume {
  return {
    id: volume.id,
    orgId: volume.orgId,
    name: volume.name,
    sizeGib: volume.sizeGib,
    sizeBytes: volume.sizeBytes,
    region: volume.region,
    isolationTier: volume.isolationTier,
    state: fromProtoVolumeState(volume.state),
    attachedEnvironmentId: volume.attachedEnvironmentId,
    sourceVolumeId: volume.sourceVolumeId,
    createdAt: formatTimestamp(volume.createdAt),
    lastAttachedAt: formatTimestamp(volume.lastAttachedAt),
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

function resolveSizeGib(options: CreateVolumeOptions): number | undefined {
  if (options.sizeGib !== undefined) {
    return options.sizeGib;
  }
  if (options.sizeBytes !== undefined) {
    if (!Number.isFinite(options.sizeBytes) || options.sizeBytes <= 0) {
      throw new Error("sizeBytes must be a positive finite number");
    }
    return Math.max(1, Math.ceil(options.sizeBytes / BYTES_PER_GIB));
  }
  return undefined;
}

/** Persistent volume lifecycle client (`client.volumes`). */
export class Volumes {
  constructor(
    private volumes: VolumeClient,
    private orgId: string,
  ) {}

  /** Create a new persistent volume (or O(1) CoW fork from `sourceVolumeId`). */
  async create(options: CreateVolumeOptions): Promise<PersistentVolume> {
    try {
      const sizeGib = resolveSizeGib(options);
      const response = await this.volumes.createVolume({
        orgId: resolveOrgId(this.orgId),
        name: options.name,
        ...(sizeGib !== undefined ? { sizeGib } : {}),
        ...(options.region !== undefined ? { region: options.region } : {}),
        ...(options.sourceVolumeId !== undefined
          ? { sourceVolumeId: options.sourceVolumeId }
          : {}),
      });
      if (!response.volume) {
        throw new Error("volume response omitted volume");
      }
      return fromProtoVolume(response.volume);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Get a persistent volume by UUID or organization-unique name. */
  async get(volumeIdOrName: string): Promise<PersistentVolume> {
    try {
      const response = await this.volumes.getVolume({
        orgId: resolveOrgId(this.orgId),
        volumeId: volumeIdOrName,
      });
      if (!response.volume) {
        throw new Error("volume response omitted volume");
      }
      return fromProtoVolume(response.volume);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List persistent volumes in the organization. */
  async list(options: ListVolumesOptions = {}): Promise<PersistentVolume[]> {
    try {
      const response = await this.volumes.listVolumes({
        orgId: resolveOrgId(this.orgId),
        ...(options.region !== undefined ? { region: options.region } : {}),
        ...(options.limit !== undefined ? { limit: options.limit } : {}),
      });
      return response.volumes.map(fromProtoVolume);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete an unattached persistent volume by UUID or organization-unique name. */
  async delete(volumeIdOrName: string): Promise<void> {
    try {
      await this.volumes.deleteVolume({
        orgId: resolveOrgId(this.orgId),
        volumeId: volumeIdOrName,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

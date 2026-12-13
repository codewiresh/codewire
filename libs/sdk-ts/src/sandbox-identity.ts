import {
  EnvironmentIdentityGroupGrantSchema,
  EnvironmentIdentityGroupsSchema,
  IdentityAudienceGroupsSchema,
  IdentityAudienceSchema,
  IdentityAuditLogEntrySchema,
  IdentityGroupUserReason,
  IdentityGroupUserSchema,
  type EnvironmentIdentityGroupGrant as ProtoEnvironmentIdentityGroupGrant,
  type EnvironmentIdentityGroups as ProtoEnvironmentIdentityGroups,
  type IdentityAudience as ProtoIdentityAudience,
  type IdentityAuditLogEntry as ProtoIdentityAuditLogEntry,
  type IdentityGroupUser as ProtoIdentityGroupUser,
} from "@codewire/proto-ts/gen/codewire/v1/sandbox_identity_pb";
import type { SandboxIdentityClient } from "./transport.js";
import { mapConnectError } from "./types.js";

/** One active identity group grant on a Sandbox. */
export interface EnvironmentIdentityGroupGrant {
  group: string;
  expires_at?: Date;
  granted_by: string;
  granted_at?: Date;
}

/** A Sandbox's identity groups, sorted; a token names each as `<org id>:<group>`. */
export interface EnvironmentIdentityGroups {
  environment_id: string;
  groups: string[];
  grants: EnvironmentIdentityGroupGrant[];
  /** Bumped on every change; 0 for a Sandbox whose groups were never set. */
  version: number;
  updated_at?: Date;
}

/** `unknown` is a reason this SDK does not know yet; it never fails a read. */
export type IdentityGroupUserReasonName =
  | "creator"
  | "owner_grant"
  | "operator_grant"
  | "organization_admin"
  | "organization_member"
  | "unknown";

/** A member who can run code in a Sandbox, and so use its groups. */
export interface IdentityGroupUser {
  user_id: string;
  email: string;
  reason: IdentityGroupUserReasonName;
}

export interface SetEnvironmentIdentityGroupsResult {
  groups: EnvironmentIdentityGroups;
  previous_groups: string[];
  /** False when the new set equals the old one. */
  changed: boolean;
  /** Everyone who can run code in the Sandbox; every process in it can use its groups too. */
  can_run_code: IdentityGroupUser[];
}

export interface GrantEnvironmentIdentityGroupResult {
  groups: EnvironmentIdentityGroups;
  grant: EnvironmentIdentityGroupGrant;
  changed: boolean;
  can_run_code: IdentityGroupUser[];
}

export interface RevokeEnvironmentIdentityGroupResult {
  groups: EnvironmentIdentityGroups;
  changed: boolean;
}

export interface ListIdentityAuditLogsOptions {
  environmentId?: string;
  action?: string;
  limit?: number;
  offset?: number;
}

export interface IdentityAuditLogEntry {
  id: string;
  timestamp?: Date;
  action: string;
  actor_user_id: string;
  actor_email: string;
  environment_id: string;
  group: string;
  operation: string;
  expires_at?: Date;
  metadata_json: string;
}

/** A verifier the organization registered. */
export interface IdentityAudience {
  org_id: string;
  /** The canonical form. */
  audience: string;
  /** Absent: every group. Otherwise only these, and an empty list sees none but `all`. */
  visible_groups?: string[];
  lifetime_seconds: number;
  claim_created_by: boolean;
  claim_environment_name: boolean;
  file_name?: string;
  version: number;
  created_by: string;
  created_at?: Date;
}

export interface RegisterIdentityAudienceOptions {
  /** Only these of a Sandbox's groups; absent is every group. */
  visibleGroups?: string[];
  /** 60 to 600; absent is 600. */
  lifetimeSeconds?: number;
  claimCreatedBy?: boolean;
  claimEnvironmentName?: boolean;
  fileName?: string;
}

function resolveOrgId(orgId: string): string {
  if (!orgId) {
    throw new Error("organizationId is required — pass organizationId in ClientOptions or set CODEWIRE_ORGANIZATION_ID");
  }
  return orgId;
}

function date(timestamp: { seconds: bigint; nanos: number } | undefined): Date | undefined {
  return timestamp ? new Date(Number(timestamp.seconds) * 1000 + Math.floor(timestamp.nanos / 1_000_000)) : undefined;
}

export function fromIdentityGroupGrant(
  grant: ProtoEnvironmentIdentityGroupGrant | undefined,
): EnvironmentIdentityGroupGrant {
  if (!grant) {
    return { group: "", granted_by: "" };
  }
  return {
    group: grant.group,
    expires_at: date(grant.expiresAt),
    granted_by: grant.grantedBy,
    granted_at: date(grant.grantedAt),
  };
}

export function fromIdentityGroups(groups: ProtoEnvironmentIdentityGroups | undefined): EnvironmentIdentityGroups {
  if (!groups) throw new Error("sandbox identity response omitted groups");
  return {
    environment_id: groups.environmentId,
    groups: [...groups.groups],
    grants: groups.grants.map(fromIdentityGroupGrant),
    version: Number(groups.version),
    updated_at: date(groups.updatedAt),
  };
}

export function fromIdentityAuditLogEntry(entry: ProtoIdentityAuditLogEntry): IdentityAuditLogEntry {
  return {
    id: entry.id,
    timestamp: date(entry.timestamp),
    action: entry.action,
    actor_user_id: entry.actorUserId,
    actor_email: entry.actorEmail,
    environment_id: entry.environmentId,
    group: entry.group,
    operation: entry.operation,
    expires_at: date(entry.expiresAt),
    metadata_json: entry.metadataJson,
  };
}

const REASONS: Record<number, IdentityGroupUserReasonName> = {
  [IdentityGroupUserReason.CREATOR]: "creator",
  [IdentityGroupUserReason.OWNER_GRANT]: "owner_grant",
  [IdentityGroupUserReason.OPERATOR_GRANT]: "operator_grant",
  [IdentityGroupUserReason.ORGANIZATION_ADMIN]: "organization_admin",
  [IdentityGroupUserReason.ORGANIZATION_MEMBER]: "organization_member",
};

export function fromIdentityGroupUser(user: ProtoIdentityGroupUser): IdentityGroupUser {
  return { user_id: user.userId, email: user.email, reason: REASONS[user.reason] ?? "unknown" };
}

export function fromIdentityAudience(audience: ProtoIdentityAudience | undefined): IdentityAudience {
  if (!audience) throw new Error("sandbox identity response omitted audience");
  return {
    org_id: audience.orgId,
    audience: audience.audience,
    visible_groups: audience.visibleGroups ? [...audience.visibleGroups.names] : undefined,
    lifetime_seconds: audience.lifetime ? Number(audience.lifetime.seconds) : 600,
    claim_created_by: audience.claimCreatedBy,
    claim_environment_name: audience.claimEnvironmentName,
    file_name: audience.fileName,
    version: Number(audience.version),
    created_by: audience.createdBy,
    created_at: date(audience.createdAt),
  };
}

function assertDescriptorCoverage(
  name: string,
  fields: ReadonlyArray<{ number: number; name: string }>,
  expected: string[],
): void {
  if (fields.length !== expected.length || fields.some((field, index) => field.name !== expected[index])) {
    throw new Error(`codewire: sandbox identity ${name} converter does not cover every descriptor field`);
  }
}

/** Throws when a future sandbox identity proto field lacks an SDK mapping. */
export function assertSandboxIdentityConverterCoverage(): void {
  assertDescriptorCoverage("group grant", EnvironmentIdentityGroupGrantSchema.fields, [
    "group", "expires_at", "granted_by", "granted_at",
  ]);
  assertDescriptorCoverage("groups", EnvironmentIdentityGroupsSchema.fields, [
    "environment_id", "groups", "version", "updated_at", "grants",
  ]);
  assertDescriptorCoverage("group user", IdentityGroupUserSchema.fields, ["user_id", "email", "reason"]);
  assertDescriptorCoverage("audience groups", IdentityAudienceGroupsSchema.fields, ["names"]);
  assertDescriptorCoverage("audience", IdentityAudienceSchema.fields, [
    "org_id", "audience", "visible_groups", "lifetime", "claim_created_by", "claim_environment_name",
    "file_name", "version", "created_by", "created_at",
  ]);
  assertDescriptorCoverage("audit entry", IdentityAuditLogEntrySchema.fields, [
    "id", "timestamp", "action", "actor_user_id", "actor_email", "environment_id",
    "group", "operation", "expires_at", "metadata_json",
  ]);
}

/** Sandbox identity's records (`cw identity`): each Sandbox's groups, the
 * organization's registered audiences, and the switches that stop minting.
 * Changing any of them is for organization owners and admins. */
export class SandboxIdentity {
  constructor(
    private client: SandboxIdentityClient,
    private orgId: string,
  ) {}

  async getGroups(environmentId: string): Promise<EnvironmentIdentityGroups> {
    try {
      const response = await this.client.getEnvironmentIdentityGroups({
        orgId: resolveOrgId(this.orgId),
        environmentId,
      });
      return fromIdentityGroups(response.groups);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Replaces a Sandbox's groups; an empty list removes them all. */
  async setGroups(environmentId: string, groups: string[]): Promise<SetEnvironmentIdentityGroupsResult> {
    try {
      const response = await this.client.setEnvironmentIdentityGroups({
        orgId: resolveOrgId(this.orgId),
        environmentId,
        groups,
      });
      return {
        groups: fromIdentityGroups(response.groups),
        previous_groups: [...response.previousGroups],
        changed: response.changed,
        can_run_code: response.canRunCode.map(fromIdentityGroupUser),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Grants one identity group to a Sandbox, permanently when `ttlSeconds` is omitted or time-bounded (1m–24h) when set. */
  async grantGroup(
    environmentId: string,
    group: string,
    ttlSeconds?: number,
  ): Promise<GrantEnvironmentIdentityGroupResult> {
    try {
      const response = await this.client.grantEnvironmentIdentityGroup({
        orgId: resolveOrgId(this.orgId),
        environmentId,
        group,
        ttl: ttlSeconds === undefined ? undefined : { seconds: BigInt(ttlSeconds), nanos: 0 },
      });
      return {
        groups: fromIdentityGroups(response.groups),
        grant: fromIdentityGroupGrant(response.grant),
        changed: response.changed,
        can_run_code: response.canRunCode.map(fromIdentityGroupUser),
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Revokes one identity group (permanent or time-bounded) from a Sandbox. */
  async revokeGroup(environmentId: string, group: string): Promise<RevokeEnvironmentIdentityGroupResult> {
    try {
      const response = await this.client.revokeEnvironmentIdentityGroup({
        orgId: resolveOrgId(this.orgId),
        environmentId,
        group,
      });
      return {
        groups: fromIdentityGroups(response.groups),
        changed: response.changed,
      };
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Lists organization-scoped sandbox identity audit entries. */
  async listAuditLogs(options: ListIdentityAuditLogsOptions = {}): Promise<IdentityAuditLogEntry[]> {
    try {
      const response = await this.client.listIdentityAuditLogs({
        orgId: resolveOrgId(this.orgId),
        environmentId: options.environmentId ?? "",
        action: options.action ?? "",
        limit: options.limit ?? 0,
        offset: options.offset ?? 0,
      });
      return response.entries.map(fromIdentityAuditLogEntry);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  async registerAudience(audience: string, options: RegisterIdentityAudienceOptions = {}): Promise<IdentityAudience> {
    try {
      const response = await this.client.registerIdentityAudience({
        orgId: resolveOrgId(this.orgId),
        audience,
        visibleGroups: options.visibleGroups === undefined ? undefined : { names: options.visibleGroups },
        lifetime: options.lifetimeSeconds === undefined
          ? undefined
          : { seconds: BigInt(options.lifetimeSeconds), nanos: 0 },
        claimCreatedBy: options.claimCreatedBy ?? false,
        claimEnvironmentName: options.claimEnvironmentName ?? false,
        fileName: options.fileName,
      });
      return fromIdentityAudience(response.audience);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  async listAudiences(): Promise<IdentityAudience[]> {
    try {
      const response = await this.client.listIdentityAudiences({ orgId: resolveOrgId(this.orgId) });
      return response.audiences.map(fromIdentityAudience);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Removes a registration; returns the canonical audience removed. */
  async removeAudience(audience: string): Promise<string> {
    try {
      const response = await this.client.removeIdentityAudience({ orgId: resolveOrgId(this.orgId), audience });
      return response.audience;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Stops minting for one Sandbox, or the whole organization without one.
   * Returns false when it was already stopped. */
  async stopMinting(environmentId?: string): Promise<boolean> {
    try {
      const response = await this.client.stopIdentityMinting({
        orgId: resolveOrgId(this.orgId),
        environmentId: environmentId ?? "",
      });
      return response.changed;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Resumes minting for one Sandbox, or the organization without one.
   * Returns false when it was not stopped. */
  async resumeMinting(environmentId?: string): Promise<boolean> {
    try {
      const response = await this.client.resumeIdentityMinting({
        orgId: resolveOrgId(this.orgId),
        environmentId: environmentId ?? "",
      });
      return response.changed;
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

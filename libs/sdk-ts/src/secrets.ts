import {
  fromProtoResolvedWorkloadSecretMetadata,
  fromProtoSecretMetadata,
  toProtoSecretBindingChange,
} from "./convert.js";
import type { SecretClient } from "./transport.js";
import { mapConnectError } from "./types.js";
import type {
  ResolvedWorkloadSecretMetadata,
  SecretBindingChange,
  SecretMetadata,
  WorkloadSecretPreviewInput,
} from "./types.js";

function resolveOrgId(orgId: string): string {
  if (!orgId) {
    throw new Error(
      "organizationId is required — pass organizationId in ClientOptions or set CODEWIRE_ORGANIZATION_ID",
    );
  }
  return orgId;
}

export class Secrets {
  constructor(
    private client: SecretClient,
    private orgId: string,
  ) {}

  /** List organization secrets. */
  async list(): Promise<SecretMetadata[]> {
    try {
      const secrets: SecretMetadata[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listSecrets({
          orgId: resolveOrgId(this.orgId),
          pageToken,
        });
        secrets.push(...response.secrets.map(fromProtoSecretMetadata));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return secrets;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Set an organization secret, and bind it to hosts or make it plain. */
  async set(key: string, value: string, change: SecretBindingChange = {}): Promise<void> {
    try {
      await this.client.setSecret({
        orgId: resolveOrgId(this.orgId),
        key,
        value,
        ...toProtoSecretBindingChange(change),
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete an organization secret. */
  async delete(key: string): Promise<void> {
    try {
      await this.client.deleteSecret({ orgId: resolveOrgId(this.orgId), key });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename an organization secret key. */
  async rename(oldKey: string, newKey: string): Promise<void> {
    try {
      await this.client.renameSecret({
        orgId: resolveOrgId(this.orgId),
        key: oldKey,
        newKey,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List user-scoped secrets. */
  async listUser(): Promise<SecretMetadata[]> {
    try {
      const secrets: SecretMetadata[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listUserSecrets({ pageToken });
        secrets.push(...response.secrets.map(fromProtoSecretMetadata));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return secrets;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Set a user-scoped secret, and bind it to hosts or make it plain. */
  async setUser(key: string, value: string, change: SecretBindingChange = {}): Promise<void> {
    try {
      await this.client.setUserSecret({ key, value, ...toProtoSecretBindingChange(change) });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a user-scoped secret. */
  async deleteUser(key: string): Promise<void> {
    try {
      await this.client.deleteUserSecret({ key });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename a user-scoped secret key. */
  async renameUser(oldKey: string, newKey: string): Promise<void> {
    try {
      await this.client.renameUserSecret({ key: oldKey, newKey });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Resolve selected workload-secret key precedence without reading values. */
  async preview(
    input: WorkloadSecretPreviewInput = {},
  ): Promise<ResolvedWorkloadSecretMetadata[]> {
    try {
      const response = await this.client.previewWorkloadSecretResolution({
        orgId: resolveOrgId(this.orgId),
        organization: input.organization ?? false,
        secretProjectId: input.secret_project_id ?? "",
        secretProjectEnvironmentId: input.secret_project_environment_id ?? "",
        user: input.user ?? false,
        explicitEnvironmentKeys: [...(input.explicit_environment_keys ?? [])],
      });
      return response.secrets.map(fromProtoResolvedWorkloadSecretMetadata);
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

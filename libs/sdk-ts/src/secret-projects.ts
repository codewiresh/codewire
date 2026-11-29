import {
  fromProtoSecretMetadata,
  fromProtoSecretProject,
  fromProtoSecretProjectEnvironment,
  toProtoSecretBindingChange,
} from "./convert.js";
import type { SecretClient } from "./transport.js";
import { mapConnectError } from "./types.js";
import type {
  CreateSecretProjectRequest,
  SecretMetadata,
  SecretProject,
  SecretProjectEnvironment,
  SetProjectSecretRequest,
} from "./types.js";

function resolveOrgId(orgId: string): string {
  if (!orgId) {
    throw new Error(
      "organizationId is required — pass organizationId in ClientOptions or set CODEWIRE_ORGANIZATION_ID",
    );
  }
  return orgId;
}

export class SecretProjects {
  constructor(
    private client: SecretClient,
    private orgId: string,
  ) {}

  /** Create a new secret project. */
  async create(body: CreateSecretProjectRequest): Promise<SecretProject> {
    try {
      const response = await this.client.createSecretProject({
        orgId: resolveOrgId(this.orgId),
        name: body.name,
      });
      if (!response.secretProject) {
        throw new Error("secret project response omitted secret_project");
      }
      return fromProtoSecretProject(response.secretProject);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List all secret projects. */
  async list(): Promise<SecretProject[]> {
    try {
      const projects: SecretProject[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listSecretProjects({
          orgId: resolveOrgId(this.orgId),
          pageToken,
        });
        projects.push(...response.secretProjects.map(fromProtoSecretProject));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return projects;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a secret project. */
  async delete(projectId: string): Promise<void> {
    try {
      await this.client.deleteSecretProject({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List secrets in a project. */
  async listSecrets(projectId: string): Promise<SecretMetadata[]> {
    try {
      const secrets: SecretMetadata[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listProjectSecrets({
          orgId: resolveOrgId(this.orgId),
          secretProjectId: projectId,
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

  /** Set a secret in a project, and bind it to hosts or make it plain. */
  async setSecret(
    projectId: string,
    body: SetProjectSecretRequest,
  ): Promise<void> {
    try {
      await this.client.setProjectSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        key: body.key,
        value: body.value,
        ...toProtoSecretBindingChange(body),
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a secret from a project. */
  async deleteSecret(projectId: string, key: string): Promise<void> {
    try {
      await this.client.deleteProjectSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        key,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename a secret key in a project. */
  async renameSecret(
    projectId: string,
    oldKey: string,
    newKey: string,
  ): Promise<void> {
    try {
      await this.client.renameProjectSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        key: oldKey,
        newKey,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List named environments in a secret project. */
  async listEnvironments(projectId: string): Promise<SecretProjectEnvironment[]> {
    try {
      const environments: SecretProjectEnvironment[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listSecretProjectEnvironments({
          orgId: resolveOrgId(this.orgId),
          secretProjectId: projectId,
          pageToken,
        });
        environments.push(...response.environments.map(fromProtoSecretProjectEnvironment));
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return environments;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Create a named environment in a secret project. */
  async createEnvironment(
    projectId: string,
    name: string,
  ): Promise<SecretProjectEnvironment> {
    try {
      const response = await this.client.createSecretProjectEnvironment({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        name,
      });
      if (!response.environment) {
        throw new Error("secret project environment response omitted environment");
      }
      return fromProtoSecretProjectEnvironment(response.environment);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename a named environment in a secret project. */
  async renameEnvironment(
    projectId: string,
    environmentId: string,
    name: string,
  ): Promise<SecretProjectEnvironment> {
    try {
      const response = await this.client.renameSecretProjectEnvironment({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        environmentId,
        newName: name,
      });
      if (!response.environment) {
        throw new Error("secret project environment response omitted environment");
      }
      return fromProtoSecretProjectEnvironment(response.environment);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a named environment from a secret project. */
  async deleteEnvironment(
    projectId: string,
    environmentId: string,
    options: { force?: boolean } = {},
  ): Promise<void> {
    try {
      await this.client.deleteSecretProjectEnvironment({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        environmentId,
        force: options.force ?? false,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** List secrets stored directly in a project environment. */
  async listEnvironmentSecrets(
    projectId: string,
    environmentId: string,
  ): Promise<SecretMetadata[]> {
    try {
      const secrets: SecretMetadata[] = [];
      let pageToken = "";
      do {
        const response = await this.client.listProjectEnvironmentSecrets({
          orgId: resolveOrgId(this.orgId),
          secretProjectId: projectId,
          environmentId,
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

  /** Set a secret in a project environment, and bind it to hosts or make it plain. */
  async setEnvironmentSecret(
    projectId: string,
    environmentId: string,
    body: SetProjectSecretRequest,
  ): Promise<void> {
    try {
      await this.client.setProjectEnvironmentSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        environmentId,
        key: body.key,
        value: body.value,
        ...toProtoSecretBindingChange(body),
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Delete a secret from a project environment. */
  async deleteEnvironmentSecret(
    projectId: string,
    environmentId: string,
    key: string,
  ): Promise<void> {
    try {
      await this.client.deleteProjectEnvironmentSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        environmentId,
        key,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Rename a secret key in a project environment. */
  async renameEnvironmentSecret(
    projectId: string,
    environmentId: string,
    oldKey: string,
    newKey: string,
  ): Promise<void> {
    try {
      await this.client.renameProjectEnvironmentSecret({
        orgId: resolveOrgId(this.orgId),
        secretProjectId: projectId,
        environmentId,
        key: oldKey,
        newKey,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

import type { OrganizationClient } from "./transport.js";
import { mapConnectError } from "./types.js";

/** Summary of an organization accessible to the current credential. */
export interface OrganizationSummary {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
}

export class Organizations {
  constructor(private organizations: OrganizationClient) {}

  /** List organizations accessible to the current credential. */
  async list(): Promise<OrganizationSummary[]> {
    try {
      const orgs: OrganizationSummary[] = [];
      let pageToken = "";
      do {
        const response = await this.organizations.listOrganizations({ pageToken });
        for (const membership of response.organizations) {
          const org = membership.organization;
          if (!org) continue;
          orgs.push({
            id: org.id,
            name: org.name,
            slug: org.slug,
          });
        }
        pageToken = response.nextPageToken;
      } while (pageToken !== "");
      return orgs;
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

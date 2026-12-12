import { expect, type Page } from "@playwright/test";

// Create Sandbox keeps its draft in the tab silently: no message says it was
// saved (docs/journeys/sandbox-settings.md, sandbox-settings-create-layout).
// A test that needs the draft stored before it leaves waits for the stored
// draft to hold what the form shows, and checks that nothing announced it.
export async function expectCreateDraftSaved(page: Page): Promise<void> {
  await expect.poll(() => page.evaluate(() => {
    const form = document.querySelector<HTMLFormElement>("[data-environment-form]");
    if (!form) return "no form";
    const { createDraftActor, createDraftOrganization, createDraftId } = form.dataset;
    const stored = sessionStorage.getItem(`codewire.create-selections.v1:${createDraftActor}:${createDraftOrganization}:${createDraftId}`);
    if (!stored) return "not stored";
    const draft = JSON.parse(stored);
    const field = (name: string) => (form.elements.namedItem(name) as HTMLInputElement | HTMLSelectElement | null)?.value ?? "";
    const differs = [
      draft.authored?.name !== field("name") && "name",
      draft.authored?.ttl !== field("ttl") && "ttl",
      draft.authored?.image !== field("image") && "image",
      draft.authored?.install_command !== field("install_command") && "install command",
      draft.selections?.cpu !== field("cpu").trim() && "cpu",
      draft.selections?.isolation_tier !== field("isolation_tier").trim() && "isolation tier",
      draft.authored?.repositories?.length !== form.querySelectorAll("[data-repository-row]").length && "repositories",
      draft.authored?.port_rows?.length !== form.querySelectorAll("[data-app-port-row]").length && "ports",
    ].filter(Boolean);
    return differs.length ? `stale ${differs.join(", ")}` : "saved";
  }), { message: "the Create draft is stored with the form's current values" }).toBe("saved");
  await expect(page.locator("[data-create-draft-status]")).not.toContainText("Draft saved");
}

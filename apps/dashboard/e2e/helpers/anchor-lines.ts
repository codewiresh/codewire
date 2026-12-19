import { expect, type Page } from "@playwright/test";

// Anchor lines (codewire-design skill, "Anchor lines"): a layout names one
// vertical line by a CSS length measured from its container's left edge (or
// right edge), and every mark centres on it while text with no mark beside it
// starts on it. A check names each element and how it meets the line:
// - "centre": the element's box centres on the line (an icon, a badge, a dot);
// - "text": its first visible character starts on the line;
// - "start": its box starts on the line.
// `plus` (a CSS length) is added to the point measured, such as an icon's
// visible glyph inset when aligning a glyph edge to a line. Every selector
// must match at least one visible element, so a renamed class fails instead of
// passing on nothing. Only the first visible match counts.
export type AnchorCheck = { selector: string; at: "centre" | "text" | "start"; plus?: string; side?: "left" | "right" };

export async function anchorDistances(page: Page, container: string, line: string, checks: AnchorCheck[]) {
  return page.evaluate(({ container, line, checks }) => {
    const box = document.querySelector(container);
    if (!box || !box.getClientRects().length) return [`${container}: not shown`];
    // Resolve a CSS length in an element's context.
    const length = (value: string, host: Element) => {
      const ruler = document.createElement("span");
      ruler.style.cssText = `position:absolute;visibility:hidden;left:${value}`;
      host.append(ruler);
      const left = parseFloat(getComputedStyle(ruler).left);
      ruler.remove();
      return left;
    };
    const edges = box.getBoundingClientRect();
    const anchor = length(line, box);
    const shown = (node: Element) => node.getClientRects().length > 0 && getComputedStyle(node).visibility !== "hidden";
    const firstText = (node: Element) => {
      const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, { acceptNode: (text) =>
        text.textContent!.trim() && !text.parentElement!.closest(".cw-sr-only") && shown(text.parentElement!)
          ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT });
      const text = walker.nextNode();
      if (!text) return null;
      const range = document.createRange();
      const offset = text.textContent!.search(/\S/);
      range.setStart(text, offset);
      range.setEnd(text, offset + 1);
      return range.getBoundingClientRect().left;
    };
    return checks.map(({ selector, at, plus, side = "left" }) => {
      const node = [...box.querySelectorAll(selector)].find(shown);
      if (!node) return `${selector}: not shown`;
      const rect = node.getBoundingClientRect();
      const point = at === "centre" ? rect.left + rect.width / 2 : at === "text" ? firstText(node) : rect.left;
      if (point === null) return `${selector}: no text`;
      // An image or icon holds no ruler; its parent resolves the length.
      const x = point + (plus ? length(plus, node instanceof HTMLElement && node.tagName !== "IMG" ? node : node.parentElement!) : 0);
      const target = side === "left" ? edges.left + anchor : edges.right - anchor;
      return Math.abs(x - target) <= 1 ? "" : `${selector} (${at}, ${side}): ${(x - target).toFixed(1)} px off the line at ${target.toFixed(1)}`;
    }).filter(Boolean);
  }, { container, line, checks });
}

export async function expectOnAnchorLines(page: Page, label: string, container: string, line: string, checks: AnchorCheck[]) {
  expect(await anchorDistances(page, container, line, checks), label).toEqual([]);
}

// The sidebar's grid (routes/dashboard.css) puts every mark on one of two
// mirror-symmetric anchor lines (24px from each edge): on the left the collapse
// icon, the Mesh network icon, the create plus, the first dock icon and the
// account badge; on the right the org switcher chevrons, the Mesh chevron, the
// view-all icon, the rail's status dots, the last dock icon and the account
// chevrons.
export const sidebarLeftAnchors: AnchorCheck[] = [
  { selector: "[data-sidebar-close] .cw-icon", at: "centre" },
  { selector: ".cw-mesh-dropdown > summary > .cw-icon:first-child", at: "centre" },
  { selector: ".cw-rail-create-link > .cw-icon", at: "centre" },
  { selector: ".cw-sidebar-dock > .cw-dock-btn:first-child > .cw-icon", at: "centre" },
  { selector: ".cw-account-menu > summary .cw-org-initial", at: "centre" },
];
export const contextNavLeftAnchors: AnchorCheck[] = [
  { selector: ".cw-context-nav-heading h2", at: "text" },
  { selector: ".cw-context-nav-links .cw-section-label", at: "text" },
  { selector: ".cw-context-nav-links .cw-nav-link", at: "text" },
];
export const sidebarRightAnchors: AnchorCheck[] = [
  { selector: ".cw-org-chevron", at: "centre", side: "right" },
  { selector: ".cw-mesh-dropdown > summary > .cw-chevron-sm", at: "centre", side: "right" },
  { selector: "[aria-label='View all sandboxes'] .cw-icon", at: "centre", side: "right" },
  { selector: ".cw-rail-dot", at: "centre", side: "right" },
  { selector: ".cw-sidebar-dock > .cw-dock-btn:last-child > .cw-icon", at: "centre", side: "right" },
  { selector: ".cw-account-chevrons", at: "centre", side: "right" },
];

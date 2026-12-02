import { expect, test } from "./helpers/fixture-test";

test.use({ storageState: { cookies: [], origins: [] } });

test("Create Organization keeps a readable title and bounded form at desktop and mobile widths", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/create-organization.html`);

  const title = page.getByRole("heading", { name: "Create Organization", exact: true });
  const form = page.locator("#organization-form");
  await expect(title).toBeVisible();
  await expect(page.getByLabel("Organization name", { exact: true })).toBeVisible();
  await expect(page.locator(".cw-form-icon")).toHaveCount(0);
  await expect(page.getByText("Organizations group your Sandboxes and team members together")).toHaveCount(0);

  const layout = await page.evaluate(() => {
    const panel = document.querySelector(".cw-form-page") as HTMLElement;
    const heading = document.querySelector(".cw-form-page .cw-page-title") as HTMLElement;
    const input = document.querySelector("#organization-name") as HTMLElement;
    return {
      viewport: innerWidth,
      documentWidth: document.documentElement.scrollWidth,
      panelWidth: panel.getBoundingClientRect().width,
      inputWidth: input.getBoundingClientRect().width,
      textTransform: getComputedStyle(heading).textTransform,
      fontSize: parseFloat(getComputedStyle(heading).fontSize),
    };
  });
  expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewport);
  expect(layout.panelWidth).toBeLessThanOrEqual(512);
  expect(layout.inputWidth).toBeLessThan(layout.panelWidth);
  expect(layout.textTransform).toBe("none");
  expect(layout.fontSize).toBeGreaterThanOrEqual(24);
  await expect(form.getByRole("button", { name: "Create Organization" })).toBeVisible();
});

test("the sidebar stays a sidebar except on a phone and keeps its footer at the bottom without an organization", { tag: "@mobile" }, async ({ browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  // Each case opens its own context: the mobile project emulates touch, and touch decides here.
  const open = async (width: number, hasTouch: boolean) => {
    const context = await browser.newContext({ hasTouch, viewport: { width, height: 900 } });
    const page = await context.newPage();
    await page.goto(`${origin}/reference/fixtures/settings-secrets-empty.html`);
    return { context, sidebar: page.locator(".cw-sidebar-slot .cw-sidebar"), mobileBar: page.locator(".cw-mobile-bar"), page };
  };

  // A mouse keeps the sidebar down to 640px; a touch screen keeps it above 768px.
  for (const [width, hasTouch] of [[640, false], [715, false], [768, false], [1023, false], [1440, false], [769, true]] as const) {
    const { context, sidebar, mobileBar, page } = await open(width, hasTouch);
    try {
      await expect(sidebar).toBeVisible();
      await expect(mobileBar).toBeHidden();
      const gap = await page.evaluate(() => {
        const column = document.querySelector(".cw-sidebar-slot .cw-sidebar") as HTMLElement;
        const footer = column.querySelector(".cw-console-footer") as HTMLElement;
        return column.getBoundingClientRect().bottom - footer.getBoundingClientRect().bottom;
      });
      expect(gap, `footer distance from the sidebar's bottom at ${width}px`).toBeLessThanOrEqual(1);
    } finally {
      await context.close();
    }
  }

  // A phone: any screen narrower than 640px, or a touch screen up to 768px.
  for (const [width, hasTouch] of [[639, false], [768, true]] as const) {
    const { context, sidebar, mobileBar } = await open(width, hasTouch);
    try {
      await expect(mobileBar).toBeVisible();
      await expect(sidebar).toBeHidden();
    } finally {
      await context.close();
    }
  }
});

test("Settings keeps the top header sticky and the Settings sidebar fixed while page content scrolls", async ({ browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");

  for (const spec of [
    { fixture: "settings-account.html", contentSelector: ".cw-settings-content", fitsAt900: true },
    { fixture: "organization-billing.html", contentSelector: ".cw-context-main", fitsAt900: false },
  ]) {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    try {
      await page.goto(`${origin}/reference/fixtures/${spec.fixture}`);
      const before = await page.evaluate((contentSelector) => {
        const header = document.querySelector(".cw-console-header") as HTMLElement;
        const nav = document.querySelector(".cw-context-nav") as HTMLElement;
        const content = document.querySelector(contentSelector) as HTMLElement;
        const headerRect = header.getBoundingClientRect();
        const navRect = nav.getBoundingClientRect();
        const contentRect = content.getBoundingClientRect();
        return {
          scrollHeight: document.documentElement.scrollHeight,
          scrollWidth: document.documentElement.scrollWidth,
          clientWidth: document.documentElement.clientWidth,
          viewportHeight: window.innerHeight,
          headerTop: headerRect.top,
          headerBottom: headerRect.bottom,
          headerHeight: headerRect.height,
          headerBackground: getComputedStyle(header).backgroundColor,
          navTop: navRect.top,
          navBottom: navRect.bottom,
          navLeft: navRect.left,
          navRight: navRect.right,
          navHeight: navRect.height,
          navScrollHeight: nav.scrollHeight,
          navClientHeight: nav.clientHeight,
          contentTop: contentRect.top,
          contentLeft: contentRect.left,
        };
      }, spec.contentSelector);

      expect(before.scrollHeight, `${spec.fixture} should be tall enough to scroll`).toBeGreaterThan(before.viewportHeight + 300);
      expect(before.scrollWidth, `${spec.fixture} has no horizontal overflow`).toBeLessThanOrEqual(before.clientWidth);
      expect(before.headerTop).toBeCloseTo(0, 0);
      expect(before.headerBackground).not.toBe("rgba(0, 0, 0, 0)");
      expect(before.navTop).toBeCloseTo(before.headerBottom, 0);
      expect(before.navBottom).toBeCloseTo(before.viewportHeight, 0);
      expect(before.navRight).toBeLessThanOrEqual(before.contentLeft + 1);
      if (spec.fitsAt900) {
        expect(before.navScrollHeight).toBeLessThanOrEqual(before.navClientHeight + 1);
      }

      await page.evaluate(() => {
        window.scrollTo(0, 600);
      });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

      const after = await page.evaluate((contentSelector) => {
        const header = document.querySelector(".cw-console-header") as HTMLElement;
        const nav = document.querySelector(".cw-context-nav") as HTMLElement;
        const content = document.querySelector(contentSelector) as HTMLElement;
        const headerRect = header.getBoundingClientRect();
        const navRect = nav.getBoundingClientRect();
        const contentRect = content.getBoundingClientRect();
        return {
          scrollY: window.scrollY,
          headerTop: headerRect.top,
          headerBottom: headerRect.bottom,
          navTop: navRect.top,
          navBottom: navRect.bottom,
          navLeft: navRect.left,
          contentTop: contentRect.top,
        };
      }, spec.contentSelector);

      expect(after.scrollY).toBeGreaterThanOrEqual(500);
      expect(Math.abs(after.headerTop - before.headerTop), `${spec.fixture} header stays pinned at top`).toBeLessThanOrEqual(1);
      expect(Math.abs(after.headerBottom - before.headerBottom)).toBeLessThanOrEqual(1);
      expect(Math.abs(after.navTop - before.navTop), `${spec.fixture} sidebar stays pinned below header`).toBeLessThanOrEqual(1);
      expect(Math.abs(after.navBottom - before.navBottom), `${spec.fixture} sidebar stays pinned to viewport bottom`).toBeLessThanOrEqual(1);
      expect(Math.abs(after.navLeft - before.navLeft)).toBeLessThanOrEqual(1);
      expect(after.contentTop, `${spec.fixture} main content scrolled`).toBeLessThan(before.contentTop - 400);
    } finally {
      await context.close();
    }
  }

  // On a short desktop viewport where the Settings sidebar itself overflows,
  // the sidebar scrolls independently without scrolling the main page.
  const shortContext = await browser.newContext({ viewport: { width: 1440, height: 480 } });
  const shortPage = await shortContext.newPage();
  try {
    await shortPage.goto(`${origin}/reference/fixtures/organization-billing.html`);
    const independent = await shortPage.evaluate(async () => {
      const nav = document.querySelector(".cw-context-nav") as HTMLElement;
      const header = document.querySelector(".cw-console-header") as HTMLElement;
      const initialNavTop = nav.getBoundingClientRect().top;
      const initialHeaderTop = header.getBoundingClientRect().top;
      const overflowY = nav.scrollHeight - nav.clientHeight;
      nav.scrollTop = 120;
      const navScrollAfterOwnScroll = nav.scrollTop;
      const pageScrollAfterOwnScroll = window.scrollY;
      window.scrollTo(0, 400);
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return {
        overflowY,
        navScrollAfterOwnScroll,
        pageScrollAfterOwnScroll,
        pageScrollAfterWindowScroll: window.scrollY,
        navScrollAfterWindowScroll: nav.scrollTop,
        headerTopAfterWindowScroll: header.getBoundingClientRect().top,
        navTopAfterWindowScroll: nav.getBoundingClientRect().top,
        initialHeaderTop,
        initialNavTop,
      };
    });
    expect(independent.overflowY).toBeGreaterThan(0);
    expect(independent.navScrollAfterOwnScroll).toBeGreaterThan(0);
    expect(independent.pageScrollAfterOwnScroll).toBe(0);
    expect(independent.pageScrollAfterWindowScroll).toBeGreaterThanOrEqual(350);
    expect(independent.navScrollAfterWindowScroll).toBe(independent.navScrollAfterOwnScroll);
    expect(Math.abs(independent.headerTopAfterWindowScroll - independent.initialHeaderTop)).toBeLessThanOrEqual(1);
    expect(Math.abs(independent.navTopAfterWindowScroll - independent.initialNavTop)).toBeLessThanOrEqual(1);
  } finally {
    await shortContext.close();
  }

  // Narrow desktop (<= 64rem): header stays sticky, context nav becomes a strip above content with no overlap or double scrollbars.
  const narrowContext = await browser.newContext({ viewport: { width: 900, height: 800 } });
  const narrowPage = await narrowContext.newPage();
  try {
    await narrowPage.goto(`${origin}/reference/fixtures/settings-account.html`);
    const narrow = await narrowPage.evaluate(async () => {
      const header = document.querySelector(".cw-console-header") as HTMLElement;
      const nav = document.querySelector(".cw-context-nav") as HTMLElement;
      const content = document.querySelector(".cw-settings-content") as HTMLElement;
      const navBefore = nav.getBoundingClientRect();
      const contentBefore = content.getBoundingClientRect();
      const headerBefore = header.getBoundingClientRect();
      const navOverflowY = nav.scrollHeight - nav.clientHeight;
      window.scrollTo(0, 500);
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const headerAfter = header.getBoundingClientRect();
      return {
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        scrollY: window.scrollY,
        navHeight: navBefore.height,
        navBottom: navBefore.bottom,
        contentTop: contentBefore.top,
        navOverflowY,
        headerTopBefore: headerBefore.top,
        headerTopAfter: headerAfter.top,
      };
    });
    expect(narrow.scrollWidth).toBeLessThanOrEqual(narrow.clientWidth);
    expect(narrow.scrollY).toBeGreaterThanOrEqual(400);
    expect(narrow.navHeight).toBeLessThan(200);
    expect(narrow.navBottom).toBeLessThanOrEqual(narrow.contentTop + 1);
    expect(narrow.navOverflowY).toBeLessThanOrEqual(1);
    expect(Math.abs(narrow.headerTopAfter - narrow.headerTopBefore)).toBeLessThanOrEqual(1);
  } finally {
    await narrowContext.close();
  }

  // Mobile phone (390x844): context nav is a compact horizontal strip with no overlap or horizontal overflow.
  const mobileContext = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const mobilePage = await mobileContext.newPage();
  try {
    await mobilePage.goto(`${origin}/reference/fixtures/settings-account.html`);
    const mobile = await mobilePage.evaluate(async () => {
      const nav = document.querySelector(".cw-context-nav") as HTMLElement;
      const content = document.querySelector(".cw-settings-content") as HTMLElement;
      const navRect = nav.getBoundingClientRect();
      const contentRect = content.getBoundingClientRect();
      const navOverflowY = nav.scrollHeight - nav.clientHeight;
      window.scrollTo(0, 500);
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return {
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        scrollY: window.scrollY,
        navHeight: navRect.height,
        navBottom: navRect.bottom,
        contentTop: contentRect.top,
        navOverflowY,
      };
    });
    expect(mobile.scrollWidth).toBeLessThanOrEqual(mobile.clientWidth);
    expect(mobile.scrollY).toBeGreaterThanOrEqual(400);
    expect(mobile.navHeight).toBeLessThan(200);
    expect(mobile.navBottom).toBeLessThanOrEqual(mobile.contentTop + 1);
    expect(mobile.navOverflowY).toBeLessThanOrEqual(1);
  } finally {
    await mobileContext.close();
  }
});

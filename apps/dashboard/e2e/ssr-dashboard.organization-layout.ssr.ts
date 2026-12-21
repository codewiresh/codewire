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
    { fixture: "admin-rate-limits.html", contentSelector: ".cw-context-main", fitsAt900: false },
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
    for (const [fixture, contentSelector] of [
      ["settings-account.html", ".cw-settings-content"],
      ["admin-rate-limits.html", ".cw-context-main"],
    ] as const) {
      await narrowPage.goto(`${origin}/reference/fixtures/${fixture}`);
      const narrow = await narrowPage.evaluate(async (sel) => {
        const header = document.querySelector(".cw-console-header") as HTMLElement;
        const nav = document.querySelector(".cw-context-nav") as HTMLElement;
        const content = document.querySelector(sel) as HTMLElement;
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
      }, contentSelector);
      expect(narrow.scrollWidth).toBeLessThanOrEqual(narrow.clientWidth);
      expect(narrow.scrollY).toBeGreaterThanOrEqual(400);
      expect(narrow.navHeight).toBeLessThan(200);
      expect(narrow.navBottom).toBeLessThanOrEqual(narrow.contentTop + 1);
      expect(narrow.navOverflowY).toBeLessThanOrEqual(1);
      expect(Math.abs(narrow.headerTopAfter - narrow.headerTopBefore)).toBeLessThanOrEqual(1);
    }
  } finally {
    await narrowContext.close();
  }

  // Mobile phone (390x844): context nav is a compact horizontal strip with no overlap or horizontal overflow.
  const mobileContext = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const mobilePage = await mobileContext.newPage();
  try {
    for (const [fixture, contentSelector] of [
      ["settings-account.html", ".cw-settings-content"],
      ["admin-rate-limits.html", ".cw-context-main"],
    ] as const) {
      await mobilePage.goto(`${origin}/reference/fixtures/${fixture}`);
      const mobile = await mobilePage.evaluate(async (sel) => {
        const nav = document.querySelector(".cw-context-nav") as HTMLElement;
        const content = document.querySelector(sel) as HTMLElement;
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
      }, contentSelector);
      expect(mobile.scrollWidth).toBeLessThanOrEqual(mobile.clientWidth);
      expect(mobile.scrollY).toBeGreaterThanOrEqual(400);
      expect(mobile.navHeight).toBeLessThan(200);
      expect(mobile.navBottom).toBeLessThanOrEqual(mobile.contentTop + 1);
      expect(mobile.navOverflowY).toBeLessThanOrEqual(1);
    }
  } finally {
    await mobileContext.close();
  }
});

test("Settings navigation highlights the active tab with a rounded background pill and no left-hand bar", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");

  const contrastRatio = (fg: string, bg: string) => {
    const parse = (color: string) => {
      const match = color.match(/rgba?\(([^)]+)\)/);
      if (!match) throw new Error(`Unparseable color: ${color}`);
      const [r, g, b] = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      return [r, g, b];
    };
    const lum = ([r, g, b]: number[]) => {
      const ch = (v: number) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
    };
    const [light, dark] = [lum(parse(fg)), lum(parse(bg))].sort((a, b) => b - a);
    return (light + 0.05) / (dark + 0.05);
  };

  for (const colorScheme of ["dark", "light"] as const) {
    await page.emulateMedia({ colorScheme });
    for (const fixture of ["settings-account.html", "organization-billing.html", "admin-overview.html", "admin-accounts.html"]) {
      await page.goto(`${origin}/reference/fixtures/${fixture}`);
      const nav = page.locator(".cw-context-nav");
      const active = nav.locator('.cw-context-nav-links .cw-nav-link[aria-current="page"]');
      const inactive = nav.locator('.cw-context-nav-links .cw-nav-link:not([aria-current="page"])').first();
      await expect(active).toHaveCount(1);
      await expect(active).toBeVisible();
      await expect(inactive).toBeVisible();

      // Move pointer off the navigation and wait for any hover transition to settle.
      await page.mouse.move(1, 1);
      await expect.poll(() =>
        inactive.evaluate((el) => getComputedStyle(el).backgroundColor),
      ).toBe("rgba(0, 0, 0, 0)");
      await active.scrollIntoViewIfNeeded();

      const rest = await page.evaluate(() => {
        const aside = document.querySelector(".cw-context-nav") as HTMLElement;
        const activeEl = aside.querySelector('.cw-context-nav-links .cw-nav-link[aria-current="page"]') as HTMLElement;
        const inactiveEl = aside.querySelector('.cw-context-nav-links .cw-nav-link:not([aria-current="page"])') as HTMLElement;
        const asideStyle = getComputedStyle(aside);
        const activeStyle = getComputedStyle(activeEl);
        const inactiveStyle = getComputedStyle(inactiveEl);
        const activeBefore = getComputedStyle(activeEl, "::before").content;
        const activeAfter = getComputedStyle(activeEl, "::after").content;
        const activeRect = activeEl.getBoundingClientRect();
        const asideRect = aside.getBoundingClientRect();
        return {
          asideBg: asideStyle.backgroundColor,
          activeBg: activeStyle.backgroundColor,
          activeColor: activeStyle.color,
          activeBoxShadow: activeStyle.boxShadow,
          activeBorderLeftWidth: activeStyle.borderLeftWidth,
          activeBorderLeftStyle: activeStyle.borderLeftStyle,
          activeRadius: parseFloat(activeStyle.borderTopLeftRadius),
          activeFontWeight: Number(activeStyle.fontWeight),
          activeBefore,
          activeAfter,
          activeHeight: activeRect.height,
          activeWithinAside: activeRect.top >= asideRect.top - 1 && activeRect.bottom <= asideRect.bottom + 1,
          inactiveBg: inactiveStyle.backgroundColor,
          inactiveBoxShadow: inactiveStyle.boxShadow,
          inactiveBorderLeftWidth: inactiveStyle.borderLeftWidth,
          inactiveRadius: parseFloat(inactiveStyle.borderTopLeftRadius),
        };
      });

      const label = `${fixture} (${colorScheme})`;
      expect(rest.activeBoxShadow, `${label}: zero left-hand box-shadow bar`).toBe("none");
      expect(rest.activeBorderLeftWidth, `${label}: zero left-hand border width`).toBe("0px");
      expect(rest.activeBorderLeftStyle, `${label}: zero left-hand border style`).toBe("none");
      expect(rest.activeBefore, `${label}: no ::before accent bar`).toBe("none");
      expect(rest.activeAfter, `${label}: no ::after accent bar`).toBe("none");
      expect(rest.activeRadius, `${label}: active pill border-radius`).toBeGreaterThanOrEqual(999);
      expect(rest.inactiveRadius, `${label}: inactive pill border-radius`).toBeGreaterThanOrEqual(999);
      expect(rest.activeFontWeight, `${label}: active label weight`).toBeGreaterThanOrEqual(500);
      expect(rest.activeHeight, `${label}: active pill height`).toBeGreaterThanOrEqual(30);
      expect(rest.activeWithinAside, `${label}: active pill fits inside nav`).toBe(true);
      expect(rest.inactiveBg, `${label}: resting inactive tab is transparent`).toBe("rgba(0, 0, 0, 0)");
      expect(rest.inactiveBoxShadow, `${label}: resting inactive has no shadow`).toBe("none");
      expect(rest.inactiveBorderLeftWidth, `${label}: resting inactive has no border`).toBe("0px");
      expect(rest.activeBg, `${label}: active pill has non-transparent background`).not.toBe("rgba(0, 0, 0, 0)");
      expect(rest.activeBg, `${label}: active pill contrasts with nav surface`).not.toBe(rest.asideBg);
      expect(contrastRatio(rest.activeColor, rest.activeBg), `${label}: active pill text WCAG AA contrast`).toBeGreaterThanOrEqual(4.5);

      await inactive.hover();
      await inactive.evaluate((el) => Promise.all(el.getAnimations().map((a) => a.finished)));
      const hovered = await inactive.evaluate((el) => {
        const s = getComputedStyle(el);
        return { bg: s.backgroundColor, color: s.color, boxShadow: s.boxShadow };
      });
      expect(hovered.bg, `${label}: hover pill is non-transparent`).not.toBe("rgba(0, 0, 0, 0)");
      expect(hovered.bg, `${label}: hover pill contrasts with nav surface`).not.toBe(rest.asideBg);
      expect(hovered.bg, `${label}: hover pill is distinct from active pill`).not.toBe(rest.activeBg);
      expect(hovered.boxShadow, `${label}: hover pill has no bar shadow`).toBe("none");
      expect(contrastRatio(hovered.color, hovered.bg), `${label}: hovered pill text WCAG AA contrast`).toBeGreaterThanOrEqual(4.5);

      await active.hover();
      await active.evaluate((el) => Promise.all(el.getAnimations().map((a) => a.finished)));
      await expect.poll(() =>
        active.evaluate((el) => getComputedStyle(el).backgroundColor),
      ).toBe(rest.activeBg);
      const activeHoveredShadow = await active.evaluate((el) => getComputedStyle(el).boxShadow);
      expect(activeHoveredShadow, `${label}: hovered active pill keeps zero bar shadow`).toBe("none");
    }
  }
});

test("Members draws no content boxes and truncates long email addresses without horizontal overflow", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/organization-members.html`);

  const content = page.locator("#organization-content");
  await expect(content.getByRole("heading", { name: "Members", exact: true, level: 1 })).toBeVisible();
  await expect(content.locator(".cw-card")).toHaveCount(0);

  const layout = await page.evaluate(() => {
    const contentEl = document.querySelector("#organization-content") as HTMLElement;
    const vw = window.innerWidth;
    const people = Array.from(contentEl.querySelectorAll(".cw-person")).map((el) => ({
      right: el.getBoundingClientRect().right,
      width: el.getBoundingClientRect().width,
    }));
    const sections = Array.from(contentEl.querySelectorAll(":scope > .cw-section")).map((sec) => {
      const s = getComputedStyle(sec);
      return {
        border: [s.borderTopWidth, s.borderRightWidth, s.borderBottomWidth, s.borderLeftWidth].some((v) => parseFloat(v) > 0),
        fill: s.backgroundColor !== "rgba(0, 0, 0, 0)",
        radius: parseFloat(s.borderTopLeftRadius) > 0,
      };
    });
    return {
      vw,
      rootOverflow: document.documentElement.scrollWidth - vw,
      contentOverflow: contentEl.scrollWidth - contentEl.clientWidth,
      maxPersonRight: Math.max(...people.map((p) => p.right)),
      sections,
    };
  });
  expect(layout.rootOverflow, "Members page must not overflow the viewport horizontally").toBeLessThanOrEqual(1);
  expect(layout.contentOverflow, "#organization-content must not overflow horizontally").toBeLessThanOrEqual(1);
  expect(layout.maxPersonRight, "Long member emails must truncate inside the viewport").toBeLessThanOrEqual(layout.vw + 1);
  expect(layout.sections.filter((s) => s.border || s.fill || s.radius)).toEqual([]);

  // Invite Member dialog keeps its box and closes cleanly.
  await content.getByRole("button", { name: "Invite Member", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Invite Member", exact: true });
  await expect(dialog).toBeVisible();
  const dialogBox = await dialog.evaluate((el) => {
    const s = getComputedStyle(el);
    return { border: parseFloat(s.borderTopWidth), radius: parseFloat(s.borderTopLeftRadius) };
  });
  expect(dialogBox.border).toBeGreaterThan(0);
  expect(dialogBox.radius).toBeGreaterThan(0);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
});

test("settings modal opens via global shortcut, uses secondary screens, and avoids all-caps headers", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.route("**/{settings/**,settings-account.html}", async (route) => {
    const res = await route.fetch({ url: `${origin}/reference/fixtures/settings-credentials.html` });
    await route.fulfill({ response: res });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);

  // No all-caps headers on section labels or menu headings.
  const uppercaseHeaders = await page.evaluate(() =>
    [...document.querySelectorAll(".cw-section-label, .cw-menu-heading")]
      .filter((el) => getComputedStyle(el).textTransform === "uppercase")
      .map((el) => el.textContent?.trim()),
  );
  expect(uppercaseHeaders).toEqual([]);

  // Global Super/Cmd/Ctrl+Shift+, shortcut opens the Settings modal.
  await page.keyboard.press("Control+Shift+,");
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();
  await expect(modal.locator(".cw-settings-modal-header h2")).toHaveText("Settings");
  await expect(modal.locator(".cw-settings-modal-body > .cw-context-nav .cw-nav-link svg.cw-icon").first()).toBeVisible();
  const insideDashboardApp = await modal.evaluate((el) => Boolean(el.closest("[data-dashboard-app]")));
  expect(insideDashboardApp).toBe(true);

  // Clicking Add credential opens a secondary screen inside the modal (no nested modal-in-modal).
  await modal.getByRole("button", { name: "Add credential" }).click();
  await expect(modal.locator("[data-settings-secondary-screen='add-credential']")).toBeVisible();
  await expect(page.locator("dialog:modal")).toHaveCount(1);
  await modal.locator("[data-settings-secondary-back]").click();
  await expect(modal.locator("[data-settings-secondary-screen]")).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(modal).toBeHidden();
});

test("settings modal secondary screen preserves wrapping form and hidden inputs on submit", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const membersRes = await page.request.get(`${origin}/reference/fixtures/organization-members.html`);
  const membersHtml = (await membersRes.text()).replace('action="#role"', 'action="/example-org/members/_actions/role"');
  const submitted: { url: string; body: string }[] = [];
  await page.route("**/example-org/members/_actions/role", async (route) => {
    const entry = { url: route.request().url(), body: route.request().postData() || "" };
    await route.fulfill({ status: 200, contentType: "text/html", body: membersHtml });
    submitted.push(entry);
  });
  await page.route("**/{settings/**,settings-account.html}", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: membersHtml });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);

  await page.keyboard.press("Control+Shift+,");
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();

  // Open Change role from the trailing '...' menu -> renders as secondary screen with intact <form>.
  await modal.getByLabel("Actions for Synthetic Walk Member").click();
  await modal.getByRole("button", { name: "Change role" }).click();
  const screen = modal.locator("[data-settings-secondary-screen='member-role-member-2']");
  await expect(screen).toBeVisible();
  await expect(screen.locator("form input[name='_csrf']")).toHaveValue("design-fixture-only");
  await expect(screen.locator("form input[name='user_id']")).toHaveValue("member-2");
  await screen.locator("form select[name='role']").selectOption("admin");

  await screen.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(() => submitted.length).toBe(1);
  await expect(modal.locator("[data-settings-secondary-screen]")).toHaveCount(0);
  const params = new URLSearchParams(submitted[0].body);
  expect(params.get("_csrf")).toBe("design-fixture-only");
  expect(params.get("user_id")).toBe("member-2");
  expect(params.get("role")).toBe("admin");
});

test("settings modal secondary screen preserves form.cw-dialog-body, external submit buttons, and uniform Back link", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const secretsRes = await page.request.get(`${origin}/reference/fixtures/project-secrets-bound.html`);
  const secretsHtml = (await secretsRes.text()).replace(
    'action="/example-org/secrets/myapp/_actions/set"',
    'action="/example-org/secrets/organization/_actions/set"',
  );
  const policiesRes = await page.request.get(`${origin}/reference/fixtures/network-policies.html`);
  const policiesHtml = (await policiesRes.text()).replace(
    'action="#"',
    'action="/example-org/network-policies/_actions/create"',
  );
  const tailscaleRes = await page.request.get(`${origin}/reference/fixtures/tailscale-connections.html`);
  const tailscaleHtml = (await tailscaleRes.text()).replace(
    'action="#"',
    'action="/example-org/tailscale/_actions/create"',
  );
  const submitted: { url: string; body: string }[] = [];
  await page.route("**/example-org/secrets/organization/_actions/set", async (route) => {
    const entry = { url: route.request().url(), body: route.request().postData() || "" };
    await route.fulfill({ status: 200, contentType: "text/html", body: secretsHtml });
    submitted.push(entry);
  });
  await page.route("**/example-org/network-policies/_actions/create", async (route) => {
    const entry = { url: route.request().url(), body: route.request().postData() || "" };
    await route.fulfill({ status: 200, contentType: "text/html", body: policiesHtml });
    submitted.push(entry);
  });
  await page.route("**/example-org/tailscale/_actions/create", async (route) => {
    const entry = { url: route.request().url(), body: route.request().postData() || "" };
    await route.fulfill({ status: 200, contentType: "text/html", body: tailscaleHtml });
    submitted.push(entry);
  });
  await page.route("**/network-policies.html", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: policiesHtml });
  });
  await page.route("**/tailscale-connections.html", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: tailscaleHtml });
  });
  await page.route("**/{settings/**,settings-account.html}", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: secretsHtml });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);

  await page.keyboard.press("Control+Shift+,");
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();

  // Organization secrets: <form class="cw-dialog-body cw-form" id="add-secret-form">
  // + external <button type="submit" form="add-secret-form">Save secret</button>.
  await modal.getByRole("button", { name: "Add secret", exact: true }).click();
  const secretScreen = modal.locator("[data-settings-secondary-screen='add-secret']");
  await expect(secretScreen).toBeVisible();
  await expect(secretScreen.locator("form")).toHaveCount(1);

  const backBtn = secretScreen.locator("[data-settings-secondary-back]").first();
  await expect(backBtn).toHaveText("Back");
  const backStyle = await backBtn.evaluate((el) => {
    const cs = getComputedStyle(el);
    return { bg: cs.backgroundColor, borderWidth: cs.borderTopWidth, paddingLeft: cs.paddingLeft };
  });
  expect(backStyle.bg).toBe("rgba(0, 0, 0, 0)");
  expect(backStyle.borderWidth).toBe("0px");
  expect(backStyle.paddingLeft).toBe("0px");

  await secretScreen.getByLabel("Key", { exact: true }).fill("ORG_API_KEY");
  await secretScreen.getByLabel("Value", { exact: true }).fill("synthetic-org-secret-value");
  await secretScreen.getByRole("button", { name: "Save secret", exact: true }).click();
  await expect.poll(() => submitted.length).toBe(1);
  await expect(modal.locator("[data-settings-secondary-screen]")).toHaveCount(0);
  const secretParams = new URLSearchParams(submitted[0].body);
  expect(secretParams.get("_csrf")).toBe("design-fixture-only");
  expect(secretParams.get("mode")).toBe("add");
  expect(secretParams.get("key")).toBe("ORG_API_KEY");
  expect(secretParams.get("value")).toBe("synthetic-org-secret-value");

  // Network policies: <form class="cw-dialog-body cw-form" id="create-network-policy-form">
  // + external <button type="submit" form="create-network-policy-form">Create policy</button>.
  await modal.locator(".cw-context-nav").getByRole("link", { name: "Network policies", exact: true }).click();
  await modal.getByRole("button", { name: "Create policy", exact: true }).click();
  const policyScreen = modal.locator("[data-settings-secondary-screen='create-network-policy']");
  await expect(policyScreen).toBeVisible();
  await expect(policyScreen.locator("form")).toHaveCount(1);
  await expect(policyScreen.locator("[data-settings-secondary-back]").first()).toHaveText("Back");
  await policyScreen.getByLabel("Name", { exact: true }).fill("ci-egress");
  await policyScreen.getByRole("button", { name: "Create policy", exact: true }).click();
  await expect.poll(() => submitted.length).toBe(2);
  const policyParams = new URLSearchParams(submitted[1].body);
  expect(policyParams.get("_csrf")).toBe("design-fixture-only");
  expect(policyParams.get("name")).toBe("ci-egress");

  // Tailscale connections: <form class="cw-dialog-body cw-form" id="add-tailscale-connection-form">
  // + external <button type="submit" form="add-tailscale-connection-form">Add connection</button>.
  await modal.locator(".cw-context-nav").getByRole("link", { name: "Tailscale", exact: true }).click();
  await modal.getByRole("button", { name: "Add connection", exact: true }).click();
  const tsScreen = modal.locator("[data-settings-secondary-screen='add-tailscale-connection']");
  await expect(tsScreen).toBeVisible();
  await expect(tsScreen.locator("form")).toHaveCount(1);
  await expect(tsScreen.locator("[data-settings-secondary-back]").first()).toHaveText("Back");
  await tsScreen.getByLabel("Name", { exact: true }).fill("corp-tailnet");
  await tsScreen.getByRole("button", { name: "Add connection", exact: true }).click();
  await expect.poll(() => submitted.length).toBe(3);
  const tsParams = new URLSearchParams(submitted[2].body);
  expect(tsParams.get("_csrf")).toBe("design-fixture-only");
  expect(tsParams.get("name")).toBe("corp-tailnet");
  expect(tsParams.get("provider")).toBe("tailscale");
});

test("settings modal rail preserves Account, Organization (including Hosts), and Admin real-route Settings links while excluding workspace links", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");

  const realRoutes: { path: string; label: string; scope: "personal" | "organization" | "admin"; section: string }[] = [
    { path: "/settings/", label: "Account", scope: "personal", section: "account" },
    { path: "/settings/credentials/", label: "Credentials", scope: "personal", section: "credentials" },
    { path: "/settings/api-keys/", label: "API keys", scope: "personal", section: "api-keys" },
    { path: "/settings/invitations/", label: "Invitations", scope: "personal", section: "invitations" },
    { path: "/acme/presets/", label: "Presets", scope: "organization", section: "presets" },
    { path: "/acme/secrets/", label: "Secrets", scope: "organization", section: "secrets" },
    { path: "/acme/network-policies/", label: "Network policies", scope: "organization", section: "network-policies" },
    { path: "/acme/hosts/", label: "Hosts", scope: "organization", section: "hosts" },
    { path: "/acme/tailscale/", label: "Tailscale", scope: "organization", section: "tailscale" },
    { path: "/acme/cache/", label: "Cache", scope: "organization", section: "cache" },
    { path: "/acme/api-keys/", label: "API keys", scope: "organization", section: "api-keys" },
    { path: "/acme/members/", label: "Members", scope: "organization", section: "members" },
    { path: "/acme/billing/", label: "Billing", scope: "organization", section: "billing" },
    { path: "/admin/", label: "Overview", scope: "admin", section: "overview" },
    { path: "/admin/accounts/", label: "Accounts", scope: "admin", section: "accounts" },
    { path: "/admin/organizations/", label: "Organizations", scope: "admin", section: "organizations" },
    { path: "/admin/rate-limits/", label: "Rate limits", scope: "admin", section: "rate-limits" },
    { path: "/admin/billing/", label: "Billing catalog", scope: "admin", section: "billing" },
    { path: "/admin/pricing/", label: "Pricing", scope: "admin", section: "pricing" },
    { path: "/admin/audit/", label: "Audit log", scope: "admin", section: "audit" },
    { path: "/admin/feedback/", label: "Feedback", scope: "admin", section: "feedback" },
  ];

  const renderRealSettingsDoc = (active: typeof realRoutes[number], includeExcludeAttr: boolean) => {
    const excludeAttr = includeExcludeAttr ? " data-settings-modal-exclude" : "";
    const personalItems = realRoutes
      .filter((r) => r.scope === "personal")
      .map((r) => `<li><a class="cw-nav-link" href="${r.path}"${r.path === active.path ? ' aria-current="page"' : ""}>${r.label}</a></li>`)
      .join("");
    const orgItems = [
      `<li${excludeAttr}><a class="cw-nav-link" href="/acme/">Sandboxes</a></li>`,
      `<li${excludeAttr}><a class="cw-nav-link" href="/acme/snapshots/">Snapshots</a></li>`,
      ...realRoutes
        .filter((r) => r.scope === "organization")
        .map((r) => `<li><a class="cw-nav-link" href="${r.path}"${r.path === active.path ? ' aria-current="page"' : ""}>${r.label}</a></li>`),
    ].join("");
    const adminItems = realRoutes
      .filter((r) => r.scope === "admin")
      .map((r) => `<li><a class="cw-nav-link" href="${r.path}"${r.path === active.path ? ' aria-current="page"' : ""}>${r.label}</a></li>`)
      .join("");
    return `<!doctype html><html lang="en"><body>
      <aside class="cw-context-nav"><nav class="cw-context-nav-links" aria-label="Settings">
        <h3 id="settings-personal-title" class="cw-section-label">Personal</h3>
        <ul aria-labelledby="settings-personal-title">${personalItems}</ul>
        <h3 id="settings-organization-title" class="cw-section-label">Organization · Acme</h3>
        <ul aria-labelledby="settings-organization-title">${orgItems}</ul>
        <h3 id="settings-admin-title" class="cw-section-label">Admin</h3>
        <ul aria-labelledby="settings-admin-title">${adminItems}</ul>
      </nav></aside>
      <div class="cw-context-main cw-settings-content">
        <header class="cw-page-header cw-page-header--stacked">
          <div class="cw-page-header-row"><h1 class="cw-page-title">${active.label} (${active.scope})</h1></div>
        </header>
      </div>
    </body></html>`;
  };

  let includeExcludeAttr = true;
  await page.route("**/{settings/**,acme/**,admin/**,settings-account.html}", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    const target = pathname.endsWith("settings-account.html")
      ? realRoutes[0]
      : realRoutes.find((r) => r.path === pathname);
    if (!target) {
      await route.continue();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: renderRealSettingsDoc(target, includeExcludeAttr),
    });
  });

  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  // Rewrite the trigger href to the real server path /settings/ so opening the modal exercises real routes end-to-end.
  await page.evaluate(() => {
    document.querySelectorAll<HTMLAnchorElement>("a[data-settings-modal-trigger]").forEach((a) => {
      a.setAttribute("href", "/settings/");
    });
  });

  for (const mode of [true, false]) {
    includeExcludeAttr = mode;
    await page.keyboard.press("Control+Shift+,");
    const modal = page.locator("dialog[data-settings-modal]");
    await expect(modal).toBeVisible();
    await expect(modal.locator(".cw-settings-modal-pane h1.cw-page-title")).toHaveText("Account (personal)");

    const rail = modal.locator(".cw-settings-modal-body > .cw-context-nav");
    // Every required Personal, Organization (including Hosts), and Admin Settings item must remain present, with an icon.
    const expectedHrefs = realRoutes.map((r) => r.path);
    const actualHrefs = await rail.locator("a.cw-nav-link").evaluateAll((links) =>
      links.map((a) => a.getAttribute("href")),
    );
    expect(actualHrefs).toEqual(expectedHrefs);
    await expect(rail.locator("a.cw-nav-link svg.cw-icon")).toHaveCount(expectedHrefs.length);

    // Workspace-only links must be excluded from the modal rail; Admin remains inside Settings.
    await expect(rail.locator('a[href="/acme/"], a[href="/acme/snapshots/"]')).toHaveCount(0);
    await expect(rail.locator("#settings-admin-title")).toHaveCount(1);

    // Navigate through every real Settings route in the modal rail, ending back on Account (/settings/).
    for (const target of [...realRoutes.slice(1), realRoutes[0]]) {
      await rail.locator(`a.cw-nav-link[href="${target.path}"]`).click();
      await expect(modal.locator(".cw-settings-modal-pane h1.cw-page-title")).toHaveText(`${target.label} (${target.scope})`);
      await expect(rail.locator(`a.cw-nav-link[href="${target.path}"]`)).toHaveAttribute("aria-current", "page");
      await expect.poll(() => new URL(page.url()).pathname).toBe(target.path);
    }

    await page.keyboard.press("Escape");
    await expect(modal).toBeHidden();
  }
});

test("Settings modal opens on direct URL load and keeps 1:1 Desktop and Mobile menu parity", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN!;
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/settings-api-keys.html?modal=1`);
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();
  const desktopItems = await modal.locator(".cw-context-nav-links a.cw-nav-link").evaluateAll((els) =>
    els.map((el) => el.textContent?.trim()),
  );
  expect(desktopItems).toContain("Hosts");
  expect(desktopItems).toContain("Overview");

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(modal).toBeVisible();
  const mobileItems = await modal.locator(".cw-context-nav-links a.cw-nav-link").evaluateAll((els) =>
    els.map((el) => el.textContent?.trim()),
  );
  expect(mobileItems).toEqual(desktopItems);

  // Closing a directly-opened Settings modal returns to the Console.
  await modal.locator("[data-settings-modal-close]").click();
  await expect(page).toHaveURL(/sandboxes\.html$/);
});

test("Settings modal rail preserves /settings/ (Account) and /admin/ (Overview) on live production paths", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN!;
  const prodSettingsHtml = `<!doctype html><html lang="en"><body>
    <div class="cw-context-layout">
      <aside class="cw-context-nav"><nav class="cw-context-nav-links">
        <h3 id="settings-personal-title" class="cw-section-label">Personal</h3>
        <ul>
          <li><a class="cw-nav-link" href="/settings/" aria-current="page">Account</a></li>
          <li><a class="cw-nav-link" href="/settings/credentials/">Credentials</a></li>
          <li><a class="cw-nav-link" href="/settings/secrets/">Secrets</a></li>
          <li><a class="cw-nav-link" href="/settings/api-keys/">API keys</a></li>
        </ul>
        <h3 id="settings-organization-title" class="cw-section-label">Organization · Acme</h3>
        <ul>
          <li><a class="cw-nav-link" href="/acme/">Sandboxes</a></li>
          <li><a class="cw-nav-link" href="/acme/snapshots/">Snapshots</a></li>
          <li><a class="cw-nav-link" href="/acme/hosts/">Hosts</a></li>
          <li><a class="cw-nav-link" href="/acme/api-keys/">API keys</a></li>
        </ul>
        <h3 id="settings-admin-title" class="cw-section-label">Admin</h3>
        <ul>
          <li><a class="cw-nav-link" href="/admin/">Overview</a></li>
          <li><a class="cw-nav-link" href="/admin/accounts/">Accounts</a></li>
        </ul>
      </nav></aside>
      <div class="cw-context-main"><header class="cw-page-header"><h1 class="cw-page-title">Account</h1></header></div>
    </div>
  </body></html>`;
  await page.route("**/{settings/**,settings-account.html}", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: prodSettingsHtml });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await page.keyboard.press("Control+Shift+,");
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();
  const hrefs = await modal.locator(".cw-context-nav-links a.cw-nav-link").evaluateAll((els) =>
    els.map((el) => el.getAttribute("href")),
  );
  expect(hrefs).toContain("/settings/");
  expect(hrefs).toContain("/acme/hosts/");
  expect(hrefs).toContain("/admin/");
  expect(hrefs).not.toContain("/acme/");
  expect(hrefs).not.toContain("/acme/snapshots/");
});

test("Direct Settings modal removes duplicate SSR shell, keeps Escape scoped to row menus, and restores secondary-screen focus", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/settings-credentials.html?modal=1`);

  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();
  await expect(modal.locator(".cw-settings-modal-header h2")).toHaveText("Settings");
  await expect(page.locator(".cw-context-nav")).toHaveCount(1);
  await expect(page.locator("#settings-personal-title")).toHaveCount(1);
  await expect(modal.locator('ul[aria-labelledby="settings-personal-title"] a[aria-current="page"]')).toHaveCount(1);

  // Escape closes an open row menu inside the Settings modal without dismissing the modal.
  const menu = modal.locator(".cw-credential-row > details.cw-menu").first();
  if (await menu.count()) {
    const trigger = menu.locator(":scope > summary");
    await trigger.focus();
    await page.keyboard.press("Enter");
    await expect(menu).toHaveAttribute("open", "");
    await page.keyboard.press("Escape");
    await expect(menu).not.toHaveAttribute("open", "");
    await expect(trigger).toBeFocused();
    await expect(modal).toBeVisible();
  }

  // Opening a secondary screen and going back restores focus to the trigger button.
  const addBtn = modal.getByRole("button", { name: "Add credential", exact: true });
  await addBtn.focus();
  await addBtn.click();
  const chooser = modal.locator('[data-settings-secondary-screen="add-credential"]');
  await expect(chooser).toBeVisible();
  await chooser.locator("[data-settings-secondary-back]").click();
  await expect(chooser).toHaveCount(0);
  await expect(addBtn).toBeFocused();
});

import fs from "node:fs";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

const pages = ["/", "/docs/build/", "/licenses/"];
const shotDir = path.join(__dirname, "..", "test-results", "screenshots");

function trackExternal(page: Page) {
  const external: string[] = [];
  page.on("request", (req) => {
    const url = new URL(req.url());
    // The download button looks up the project's releases on GitHub.
    if (url.hostname === "api.github.com" && url.pathname.startsWith("/repos/franknoh/better-postech-vpn/")) return;
    if (url.hostname !== "127.0.0.1" && url.protocol !== "data:") external.push(req.url());
  });
  return external;
}

for (const p of pages) {
  test(`renders ${p} in Korean, light theme, without external requests`, async ({ page }) => {
    const external = trackExternal(page);
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const res = await page.goto(p);
    expect(res?.status()).toBe(200);
    await expect(page.locator("html")).toHaveAttribute("lang", "ko");
    await expect(page.locator("html")).not.toHaveClass(/dark/);
    await expect(page.locator("h1")).toHaveCount(1);
    await expect(page.getByRole("main")).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect(external, "no third-party requests (fonts are self-hosted)").toEqual([]);
    expect(errors).toEqual([]);
    // No theme or language selector on the website.
    await expect(page.getByRole("button", { name: /테마|theme|dark|language|English/i })).toHaveCount(0);
  });
}

test("fonts are served locally", async ({ page }) => {
  const fonts: string[] = [];
  page.on("response", (r) => {
    if (r.url().endsWith(".woff2")) fonts.push(r.url());
  });
  await page.goto("/");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForLoadState("networkidle");
  expect(fonts.length).toBeGreaterThan(0);
  for (const f of fonts) expect(new URL(f).hostname).toBe("127.0.0.1");
  const family = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
  expect(family).toContain("Inter Variable");
  expect(family).toContain("Pretendard Variable");
});

test("internal links resolve", async ({ page, request }) => {
  const seen = new Set<string>();
  for (const p of pages) {
    await page.goto(p);
    const hrefs = await page.$$eval("a[href]", (as) => as.map((a) => (a as HTMLAnchorElement).href));
    for (const href of hrefs) {
      const url = new URL(href);
      // The only allowed external links are to the project's own GitHub.
      if (url.hostname !== "127.0.0.1") {
        expect(href, `unexpected external link ${href}`).toMatch(/^https:\/\/github\.com\/franknoh\/better-postech-vpn(\/|$)/);
        continue;
      }
      const target = url.pathname;
      if (seen.has(target)) continue;
      seen.add(target);
      const res = await request.get(target);
      expect(res.status(), `link ${href} from ${p}`).toBe(200);
      if (url.hash && url.pathname === "/") {
        await page.goto(href);
        await expect(page.locator(url.hash)).toHaveCount(1);
        await page.goto(p);
      }
    }
  }
});

test("hero shows the connected product preview", async ({ page }) => {
  await page.goto("/");
  const preview = page.locator("figure", { hasText: "연결됨" }).first();
  await expect(preview).toBeVisible();
  await expect(preview.locator('[data-state="on"]')).toBeVisible();
});

test("download buttons link into GitHub releases", async ({ page }) => {
  await page.goto("/");
  const links = page.getByTestId("download");
  await expect(links.first()).toBeVisible();
  for (const href of await links.evaluateAll((els) => els.map((e) => e.getAttribute("href")))) {
    expect(href).toContain("github.com/franknoh/better-postech-vpn/releases");
  }
});

test("faq disclosures work with the keyboard", async ({ page }) => {
  await page.goto("/#faq");
  const first = page.locator("#faq details").first();
  await first.locator("summary").focus();
  await page.keyboard.press("Enter");
  await expect(first).toHaveAttribute("open", "");
});

for (const width of [1280, 390]) {
  test(`screenshots at ${width}px`, async ({ page }) => {
    fs.mkdirSync(shotDir, { recursive: true });
    await page.setViewportSize({ width, height: 900 });
    for (const p of pages) {
      await page.goto(p);
      await page.evaluate(() => document.fonts.ready);
      await page.waitForLoadState("networkidle");
      const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(scrollWidth, `no horizontal overflow on ${p}`).toBeLessThanOrEqual(width);
      const name = p === "/" ? "home" : p.replaceAll("/", "-").replace(/^-|-$/g, "");
      await page.screenshot({ path: path.join(shotDir, `${name}-${width}.png`), fullPage: true });
    }
  });
}

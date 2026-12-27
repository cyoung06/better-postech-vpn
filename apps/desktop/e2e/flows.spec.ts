import { test, expect } from "@playwright/test";

test("first launch: install service, sign in with id/password, disconnect", async ({ page }) => {
  await page.goto("/?scenario=first-launch&lang=ko");
  const power = page.getByRole("button", { name: "연결", exact: true });
  await expect(power).toBeDisabled();
  await page.getByRole("button", { name: "설치" }).click();
  await expect(power).toBeEnabled();
  await power.click();

  const dialog = page.getByTestId("auth-dialog");
  await expect(dialog.getByRole("heading", { name: "POSTECH 연결" })).toBeVisible();
  await expect(dialog.getByText("vpn.postech.ac.kr")).toBeVisible();
  // Remember password is unchecked by default.
  await expect(dialog.getByRole("checkbox", { name: "비밀번호 저장" })).not.toBeChecked();
  // No second-factor selector: the native logon is id/password only.
  await expect(dialog.getByRole("radio", { name: "이메일 인증 코드" })).toHaveCount(0);
  await expect(dialog.getByRole("radio", { name: "인증 앱 (OTP)" })).toHaveCount(0);
  // The password visibility toggle works.
  await dialog.getByLabel("HEMOS ID").fill("hemos");
  const pw = dialog.getByLabel("비밀번호", { exact: true });
  await pw.fill("secret");
  await expect(pw).toHaveAttribute("type", "password");
  await dialog.getByRole("button", { name: "비밀번호 표시" }).click();
  await expect(pw).toHaveAttribute("type", "text");
  await dialog.getByRole("button", { name: "연결", exact: true }).click();

  // Signed straight in, no challenge.
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("status")).toHaveText("연결됨");
  await expect(page.getByTestId("elapsed")).toHaveText(/^00:00:0\d$/);

  await page.getByRole("button", { name: "연결 해제" }).click();
  await expect(page.getByTestId("status")).toHaveText("연결 안 됨");
});

test("second factor: an MFA-enrolled account enters a one-time code", async ({ page }) => {
  await page.goto("/?scenario=first-launch&lang=ko&connect=mfa");
  await page.getByRole("button", { name: "설치" }).click();
  const power = page.getByRole("button", { name: "연결", exact: true });
  await expect(power).toBeEnabled();
  await power.click();

  const dialog = page.getByTestId("auth-dialog");
  await dialog.getByLabel("HEMOS ID").fill("hemos");
  await dialog.getByLabel("비밀번호", { exact: true }).fill("secret");
  await dialog.getByRole("button", { name: "연결", exact: true }).click();

  // The server asked for a code, so the challenge prompt appears.
  await expect(dialog.getByRole("heading", { name: "추가 인증" })).toBeVisible();
  await expect(dialog.getByText("h***@postech.ac.kr")).toBeVisible();
  await dialog.getByLabel("인증 코드").fill("000000");
  await dialog.getByRole("button", { name: "확인" }).click();
  await expect(dialog.getByTestId("auth-error")).toHaveText("인증 코드가 올바르지 않거나 만료되었습니다.");
  await dialog.getByLabel("인증 코드").fill("123456");
  await dialog.getByRole("button", { name: "확인" }).click();

  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("status")).toHaveText("연결됨");
});

test("cancel sign-in returns to disconnected", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=en");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await expect(page.getByTestId("auth-dialog")).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByTestId("auth-dialog")).toBeHidden();
  await expect(page.getByTestId("status")).toHaveText("Disconnected");
});

test("server unavailable shows a concise error", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=ko&connect=server-unavailable");
  await page.getByRole("button", { name: "연결", exact: true }).click();
  await expect(page.getByTestId("status")).toHaveText("연결 실패");
  await expect(page.getByTestId("status-error")).toHaveText("VPN 서버에 연결할 수 없습니다.");
  // Details are in diagnostics, not on the main screen.
  await page.getByTestId("status-error").click();
  await expect(page.getByTestId("diagnostics-dialog")).toBeVisible();
});

test("enrollment continues on the official page", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=ko&connect=enrollment");
  await page.getByRole("button", { name: "연결", exact: true }).click();
  const dialog = page.getByTestId("auth-dialog");
  await expect(dialog.getByRole("heading", { name: "공식 페이지에서 계속" })).toBeVisible();
  await dialog.getByRole("button", { name: "공식 페이지 열기" }).click();
  await expect(dialog.getByText("열린 창에서 로그인을 완료하세요.")).toBeVisible();
});

test("server row reveals the official address", async ({ page }) => {
  await page.goto("/?scenario=connected&lang=ko");
  const row = page.getByTestId("server-row");
  await expect(row).toContainText("POSTECH");
  await row.click();
  await expect(row).toContainText("vpn.postech.ac.kr");
});

test("routing row opens the routing section; rules can be added, edited, toggled, deleted and reset", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=ko");
  await page.getByTestId("routing-row").click();
  await expect(page.getByTestId("routing-section")).toBeInViewport();

  // Built-in rules: toggle only, never edit/delete.
  const builtin = page.getByTestId("rule-postech-domain");
  await expect(builtin.getByRole("button", { name: "규칙 메뉴" })).toHaveCount(0);
  await builtin.getByRole("switch").click();
  await expect(builtin.getByRole("switch")).not.toBeChecked();
  await expect(builtin).toBeVisible();

  // Add a wildcard rule; input is normalized.
  await page.getByTestId("add-rule").click();
  const dialog = page.getByTestId("rule-dialog");
  await dialog.getByLabel("도메인 또는 CIDR").fill("*.Example.COM.");
  await expect(dialog.getByTestId("rule-hint")).toContainText("하위 도메인 전체 · *.example.com");
  await dialog.getByRole("button", { name: "저장" }).click();
  const rule = page.getByTestId("rule-wildcard-example-com");
  await expect(rule).toContainText("*.example.com");
  await expect(rule).toContainText("VPN 포함");

  // Edit it to an exclusion.
  await rule.getByRole("button", { name: "규칙 메뉴" }).click();
  await page.getByRole("menuitem", { name: "편집" }).click();
  await dialog.getByRole("radio", { name: "VPN 제외" }).click();
  await dialog.getByRole("button", { name: "저장" }).click();
  await expect(rule).toContainText("VPN 제외");

  // Delete it.
  await rule.getByRole("button", { name: "규칙 메뉴" }).click();
  await page.getByRole("menuitem", { name: "삭제" }).click();
  await expect(rule).toHaveCount(0);

  // Reset restores the built-in rule after confirmation.
  await page.getByRole("button", { name: "규칙 초기화" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "초기화" }).click();
  await expect(builtin.getByRole("switch")).toBeChecked();
});

test("invalid and duplicate rules cannot be saved", async ({ page }) => {
  await page.goto("/?scenario=rules&lang=en");
  await page.getByTestId("routing-row").click();
  await page.getByTestId("add-rule").click();
  const dialog = page.getByTestId("rule-dialog");
  const save = dialog.getByRole("button", { name: "Save" });
  await dialog.getByLabel("Domain or CIDR").fill("foo.*.com");
  await expect(dialog.getByTestId("rule-hint")).toContainText("Enter a domain");
  await expect(save).toBeDisabled();
  await dialog.getByLabel("Domain or CIDR").fill("*.example.com");
  await expect(dialog.getByTestId("rule-hint")).toContainText("already exists");
  await expect(save).toBeDisabled();
  await dialog.getByLabel("Domain or CIDR").fill("141.223.0.0/16");
  await dialog.getByRole("radio", { name: "Bypass VPN" }).click();
  await expect(dialog.getByTestId("rule-conflicts")).toContainText("Same target as 141.223.0.0/16");
  await expect(save).toBeEnabled();
});

test("full tunnel keeps split rules but marks them as not applied", async ({ page }) => {
  await page.goto("/?scenario=rules&lang=ko");
  await page.getByRole("button", { name: "설정" }).click();
  await page.getByRole("radio", { name: "전체" }).click();
  await expect(page.getByTestId("full-note")).toBeVisible();
  await expect(page.getByTestId("rule-wildcard-example-com")).toBeVisible();
  await page.getByRole("button", { name: "뒤로" }).click();
  await expect(page.getByTestId("routing-row")).toHaveText("전체 트래픽");
});

test("theme and language switch immediately", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=ko&theme=light");
  await page.getByRole("button", { name: "설정" }).click();
  await page.getByRole("radio", { name: "다크" }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await page.getByRole("radio", { name: "English" }).click();
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
});

test("sign out asks for confirmation and clears the account", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=ko");
  await page.getByRole("button", { name: "설정" }).click();
  await expect(page.getByTestId("account-username")).toHaveText("hemos");
  await page.getByRole("button", { name: "로그아웃" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "로그아웃" }).click();
  await expect(page.getByTestId("account-username")).toHaveText("없음");
});

test("keyboard: power button and settings are reachable with Tab", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=en");
  await expect(page.getByTestId("status")).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Settings" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Connect", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("auth-dialog")).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
});

test("macOS: falls back to the in-app form when the native sheet is unavailable", async ({ page }) => {
  await page.goto("/?scenario=first-launch&lang=en&platform=macos");
  await page.getByRole("button", { name: "Install" }).click();
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByTestId("auth-dialog");
  await expect(dialog.getByRole("heading", { name: "Connect to POSTECH" })).toBeVisible();
  await expect(dialog.getByLabel("HEMOS ID")).toBeVisible();
});

test("official page sign-in opens the system browser and waits for its VPN link", async ({ page }) => {
  await page.goto("/?scenario=disconnected&lang=en");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  const dialog = page.getByTestId("auth-dialog");
  await dialog.getByRole("button", { name: "Sign in on the official page" }).click();
  await expect(dialog.getByText("click its VPN link")).toBeVisible();
  await expect(page.getByText("Sign in in your browser, then click the VPN link.")).toBeVisible();
});

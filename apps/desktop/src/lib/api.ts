import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { AppError, AuthOutcome, NativeAnswer, NativePrompt, Explanation, RoutingMode, RuleAction, RuleCheck, SettingsPatch, Snapshot } from "./types";

/** Normalizes anything thrown by `invoke` into an AppError. */
export function toAppError(e: unknown): AppError {
  if (e && typeof e === "object" && "code" in e) return e as AppError;
  return { code: "internal", detail: String(e) };
}

export const api = {
  snapshot: () => invoke<Snapshot>("get_snapshot"),
  connect: () => invoke<AuthOutcome>("connect"),
  authSubmit: (values: Record<string, string>, remember: boolean) => invoke<AuthOutcome>("auth_submit", { submission: { values, remember } }),
  authCancel: () => invoke<void>("auth_cancel"),
  authOpenBrowser: (url: string) => invoke<void>("auth_open_browser", { url }),
  authOpenSystemBrowser: () => invoke<void>("auth_open_system_browser"),
  authNativePrompt: (prompt: NativePrompt) => invoke<NativeAnswer>("auth_native_prompt", { prompt }),
  authNativeClose: () => invoke<void>("auth_native_close"),
  disconnect: () => invoke<void>("disconnect"),
  setMode: (mode: RoutingMode) => invoke<void>("set_mode", { mode }),
  setRuleEnabled: (id: string, enabled: boolean) => invoke<void>("set_rule_enabled", { id, enabled }),
  addRule: (value: string, action: RuleAction) => invoke<string>("add_rule", { value, action }),
  updateRule: (id: string, value: string, action: RuleAction) => invoke<void>("update_rule", { id, value, action }),
  removeRule: (id: string) => invoke<void>("remove_rule", { id }),
  resetRules: () => invoke<void>("reset_rules"),
  checkRule: (value: string, action: RuleAction, id?: string) => invoke<RuleCheck>("check_rule", { value, action, id: id ?? null }),
  updateSettings: (patch: SettingsPatch) => invoke<void>("update_settings", { patch }),
  forgetPassword: () => invoke<void>("forget_password"),
  signOut: () => invoke<void>("sign_out"),
  diagnostics: () => invoke<string>("diagnostics"),
  explain: (target: string) => invoke<Explanation>("explain", { target }),
  installService: () => invoke<void>("install_service"),
  quit: () => invoke<void>("quit"),
};

export function onSnapshot(cb: (s: Snapshot) => void): Promise<UnlistenFn> {
  return listen<Snapshot>("snapshot", (e) => cb(e.payload));
}

export function onBrowserSignInError(cb: (e: AppError) => void): Promise<UnlistenFn> {
  return listen<AppError>("browser-signin-error", (e) => cb(e.payload));
}

export function onTrayConnect(cb: () => void): Promise<UnlistenFn> {
  return listen("tray-connect", () => cb());
}

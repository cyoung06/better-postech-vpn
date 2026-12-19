// Types mirroring the Rust side (pvpn-core and the desktop commands).

export type ConnState = "disconnected" | "connecting" | "authenticating" | "connected" | "reconnecting" | "disconnecting" | "failed";
export type RoutingMode = "split" | "full";
export type RuleAction = "vpn" | "direct";
export type RuleKind = "domain" | "cidr";
export type RuleOrigin = "builtin" | "custom";
export type Theme = "system" | "light" | "dark";
export type Language = "system" | "ko" | "en";
export type ServiceState = "checking" | "available" | "unavailable" | "unauthorized";
export type ConflictKind = "contradiction" | "shadowed" | "no_effect";

export type ErrorCode =
  | "invalid_credentials"
  | "mfa_failed"
  | "session_expired"
  | "server_unavailable"
  | "service_unavailable"
  | "permission_denied"
  | "invalid_rule"
  | "rule_conflict"
  | "keyring_unavailable"
  | "unsupported_server_policy"
  | "browser_required"
  | "engine_missing"
  | "tunnel_failed"
  | "network_unavailable"
  | "cancelled"
  | "protocol_mismatch"
  | "internal";

export interface AppError {
  code: ErrorCode;
  detail: string;
}

export interface RuleConflict {
  kind: ConflictKind;
  rule_id: string;
  other_rule_id: string;
}

export interface AddressConflict {
  ip: string;
  vpn_names: string[];
  direct_names: string[];
  applied: RuleAction;
}

export interface ServerPolicy {
  ipv4: string | null;
  ipv6: string | null;
  dns: string[];
  search_domains: string[];
  split_dns: string[];
  includes: string[];
  excludes: string[];
  full_tunnel_requested: boolean;
  mtu: number | null;
  banner: string | null;
}

export interface DaemonStatus {
  state: ConnState;
  connected_since: number | null;
  mode: RoutingMode;
  stats: {
    rx_bytes: number;
    tx_bytes: number;
    latency_ms: number | null;
    rates: { vpn_rx_bps: number; vpn_tx_bps: number; direct_rx_bps: number | null; direct_tx_bps: number | null } | null;
  };
  tunnel: { interface: string; server_address: string | null; routes: number; learned: number; unrealizable: string[] } | null;
  server_policy: ServerPolicy | null;
  rule_conflicts: RuleConflict[];
  address_conflicts: AddressConflict[];
  last_error: AppError | null;
  username: string | null;
}

export interface RuleView {
  id: string;
  origin: RuleOrigin;
  kind: RuleKind;
  value: string;
  action: RuleAction;
  enabled: boolean;
}

export interface Snapshot {
  version: string;
  platform: "linux" | "macos" | "windows";
  server_host: string;
  service: ServiceState;
  status: DaemonStatus | null;
  authenticating: boolean;
  mode: RoutingMode;
  rules: RuleView[];
  rule_conflicts: RuleConflict[];
  invalid_rules: string[];
  connection: { auto_reconnect: boolean; connect_on_startup: boolean; minimize_to_tray: boolean };
  appearance: { theme: Theme; language: Language };
  account: { username: string | null; remember_password: boolean; has_saved_password: boolean | null };
  tray_available: boolean;
  config_error: AppError | null;
  keyring_error: AppError | null;
}

export type FieldRole = "username" | "password" | "mfa_method" | "otp" | "new_password" | "verify_password" | "other";
export type FormKind = "logon" | "challenge" | "password_change" | "other";

export interface FieldView {
  name: string;
  role: FieldRole;
  kind: "text" | "password" | "choice" | "checkbox";
  label: string | null;
  options: { value: string; label: string }[];
  value: string | null;
}

export interface PromptView {
  kind: FormKind;
  title: string | null;
  message: string | null;
  fields: FieldView[];
  error: ErrorCode | null;
  remember: boolean;
}

export type AuthOutcome =
  | { type: "connected" }
  | ({ type: "prompt" } & PromptView)
  | { type: "browser"; reason: "enrollment" | "unsupported_page"; url: string };

/** A sign-in prompt shown as a native sheet (macOS), labels already localized. */
export interface NativePrompt {
  title: string;
  /** Shown under the title, e.g. the server host. */
  subtitle: string;
  message: string | null;
  /** Shown in red under the fields. */
  error: string | null;
  fields: {
    name: string;
    kind: FieldView["kind"];
    /** AutoFill content type. */
    content: "username" | "password" | "otp" | null;
    label: string;
    value: string | null;
    options: { value: string; label: string }[];
  }[];
  submit: string;
  cancel: string;
  remember_label: string | null;
  remember: boolean;
  browser_label: string | null;
}

/** After "submit" the sheet stays open and busy until the next prompt or close. */
export type NativeAnswer = { type: "submit"; values: Record<string, string>; remember: boolean } | { type: "cancel" } | { type: "browser" } | { type: "closed" };

export interface RuleCheck {
  value: string | null;
  kind: RuleKind | null;
  error: string | null;
  duplicate: boolean;
  conflicts: { kind: ConflictKind; other_value: string; other_builtin: boolean }[];
}

export interface Decision {
  action: RuleAction;
  reason:
    | { kind: "full_tunnel" }
    | { kind: "default" }
    | { kind: "transport" }
    | { kind: "server_excluded" }
    | { kind: "rule"; id: string; origin: RuleOrigin; value: string; action: RuleAction };
}

export interface Explanation {
  target: string;
  name: string | null;
  name_decision: Decision | null;
  addresses: {
    address: string;
    intended: Decision;
    effective: RuleAction;
    interface: string | null;
    mismatch: boolean;
    note: string | null;
    shared_with: [string, RuleAction][];
  }[];
  notes: string[];
}

export interface SettingsPatch {
  auto_reconnect?: boolean;
  connect_on_startup?: boolean;
  minimize_to_tray?: boolean;
  theme?: Theme;
  language?: Language;
}

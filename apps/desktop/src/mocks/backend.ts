// In-memory stand-in for the Rust backend, used only for browser previews,
// UI tests and screenshots (`?scenario=...`). It never runs inside the app.
//
// Its sign-in flow mirrors the shape of the real POSTECH F5 flow (logon form
// with the server's SMTP/QR choice, then a code challenge), with fixed test
// answers: any ID, password "wrong" is rejected, code "000000" is rejected.
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import { emit } from "@tauri-apps/api/event";
import type { AppError, AuthOutcome, ConnState, DaemonStatus, Explanation, PromptView, RuleAction, RuleCheck, RuleConflict, RuleView, Snapshot } from "../lib/types";

const BUILTIN: RuleView[] = [
  { id: "postech-cidr", origin: "builtin", kind: "cidr", value: "141.223.0.0/16", action: "vpn", enabled: true },
  { id: "postech-domain", origin: "builtin", kind: "domain", value: "*.postech.ac.kr", action: "vpn", enabled: true },
];

const LOGON: PromptView = {
  kind: "logon",
  title: null,
  message: null,
  // The server's logon-page `auth` method field is submitted automatically by
  // the backend and never shown (it is not a real second factor); accounts with
  // MFA enrolled get a separate challenge afterwards.
  fields: [
    { name: "username", role: "username", kind: "text", label: "ID", options: [], value: null },
    { name: "password", role: "password", kind: "password", label: "Password", options: [], value: null },
  ],
  error: null,
  remember: false,
};

const CHALLENGE: PromptView = {
  kind: "challenge",
  title: "Email verification",
  message: "A verification code was sent to h***@postech.ac.kr.",
  fields: [{ name: "_F5_challenge", role: "otp", kind: "password", label: null, options: [], value: null }],
  error: null,
  remember: false,
};

function status(state: ConnState, extra: Partial<DaemonStatus> = {}): DaemonStatus {
  return {
    state,
    connected_since: null,
    mode: "split",
    stats: { rx_bytes: 0, tx_bytes: 0, latency_ms: null, rates: null },
    tunnel: null,
    server_policy: null,
    rule_conflicts: [],
    address_conflicts: [],
    last_error: null,
    username: null,
    ...extra,
  };
}

function connectedStatus(): DaemonStatus {
  return status("connected", {
    connected_since: Math.floor(Date.now() / 1000) - 5048,
    stats: { rx_bytes: 18_412_000, tx_bytes: 6_388_000, latency_ms: 38, rates: { vpn_rx_bps: 1_100_000, vpn_tx_bps: 300_000, direct_rx_bps: 142_000_000, direct_tx_bps: 38_000_000 } },
    tunnel: { interface: "pvpn0", server_address: "141.223.253.123", routes: 23, learned: 4, unrealizable: [] },
    server_policy: {
      ipv4: "10.10.1.23",
      ipv6: null,
      dns: ["141.223.1.2"],
      search_domains: ["postech.ac.kr"],
      split_dns: [],
      includes: ["141.223.0.0/16"],
      excludes: [],
      full_tunnel_requested: false,
      mtu: 1300,
      banner: null,
    },
    username: "hemos",
  });
}

function err(code: AppError["code"], detail = ""): AppError {
  return { code, detail };
}

function baseSnapshot(): Snapshot {
  return {
    version: "0.1.0",
    platform: "linux",
    server_host: "vpn.postech.ac.kr",
    service: "available",
    status: status("disconnected"),
    authenticating: false,
    mode: "split",
    rules: BUILTIN.map((r) => ({ ...r })),
    rule_conflicts: [],
    invalid_rules: [],
    connection: { auto_reconnect: true, connect_on_startup: false, minimize_to_tray: true },
    appearance: { theme: "system", language: "system" },
    account: { username: null, remember_password: false, has_saved_password: false },
    tray_available: true,
    config_error: null,
    keyring_error: null,
  };
}

// ---- rule validation (simplified mirror of pvpn-core) ----

function parseIpv4(s: string): number[] | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  const n = p.map((x) => (/^\d{1,3}$/.test(x) ? Number(x) : NaN));
  return n.every((x) => x >= 0 && x <= 255) ? n : null;
}

function parseTarget(input: string): { kind: "cidr" | "domain"; value: string } | null {
  const v = input.trim().toLowerCase().replace(/\.$/, "");
  if (v.includes("/")) {
    const [ip, lenS] = v.split("/");
    const len = Number(lenS);
    const o = parseIpv4(ip);
    if (o && Number.isInteger(len) && len >= 0 && len <= 32) {
      const n = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
      const m = len === 0 ? 0 : (~0 << (32 - len)) >>> 0;
      const net = (n & m) >>> 0;
      return { kind: "cidr", value: `${net >>> 24}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${len}` };
    }
    if (ip.includes(":") && /^[0-9a-f:]+$/.test(ip) && Number.isInteger(len) && len <= 128) return { kind: "cidr", value: `${ip}/${len}` };
    return null;
  }
  if (parseIpv4(v)) return { kind: "cidr", value: `${v}/32` };
  const wild = v.startsWith("*.");
  const body = wild ? v.slice(2) : v;
  const labels = body.split(".");
  if (labels.length < 2 || !labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
  return { kind: "domain", value: wild ? `*.${body}` : body };
}

function cidrContains(outer: string, inner: string): boolean {
  const [a, al] = outer.split("/");
  const [b, bl] = inner.split("/");
  const pa = parseIpv4(a);
  const pb = parseIpv4(b);
  if (!pa || !pb || Number(bl) < Number(al)) return false;
  const shift = 32 - Number(al);
  const na = ((pa[0] << 24) | (pa[1] << 16) | (pa[2] << 8) | pa[3]) >>> 0;
  const nb = ((pb[0] << 24) | (pb[1] << 16) | (pb[2] << 8) | pb[3]) >>> 0;
  return shift === 32 || na >>> shift === nb >>> shift;
}

function domainCovers(outer: string, inner: string): boolean {
  if (!outer.startsWith("*.")) return outer === inner;
  const base = outer.slice(2);
  const ib = inner.startsWith("*.") ? inner.slice(2) : inner;
  return ib.endsWith(`.${base}`) || (inner.startsWith("*.") && ib === base);
}

function covers(outer: RuleView, inner: RuleView): boolean {
  if (outer.kind !== inner.kind) return false;
  return outer.kind === "cidr" ? cidrContains(outer.value, inner.value) : domainCovers(outer.value, inner.value);
}

/** Mirrors RoutingPolicy::conflicts in pvpn-core. */
function conflicts(rules: RuleView[]): RuleConflict[] {
  const out: RuleConflict[] = [];
  const on = rules.filter((r) => r.enabled);
  for (const a of on) {
    for (const b of on) {
      if (a.action !== "vpn" || b.action !== "direct") continue;
      if (a.value === b.value) out.push({ kind: "contradiction", rule_id: a.id, other_rule_id: b.id });
      else if (covers(b, a)) out.push({ kind: "shadowed", rule_id: a.id, other_rule_id: b.id });
    }
  }
  for (const x of on.filter((r) => r.action === "direct" && r.origin === "custom" && r.kind === "cidr")) {
    const overlaps = on.some((y) => y.action === "vpn" && y.kind === "cidr" && (covers(y, x) || covers(x, y)));
    if (!overlaps) out.push({ kind: "no_effect", rule_id: x.id, other_rule_id: "" });
  }
  return out;
}

// ---- scenarios ----

type Scenario =
  | "disconnected"
  | "first-launch"
  | "service-missing"
  | "unauthorized"
  | "connecting"
  | "authenticating"
  | "connected"
  | "reconnecting"
  | "failed"
  | "server-unavailable"
  | "unsupported-policy"
  | "keyring-unavailable"
  | "rules"
  | "full";

export function installMockBackend(params: URLSearchParams) {
  const scenario = (params.get("scenario") ?? "disconnected") as Scenario;
  let snap = baseSnapshot();
  snap.appearance.theme = (params.get("theme") as Snapshot["appearance"]["theme"]) ?? "light";
  snap.appearance.language = (params.get("lang") as Snapshot["appearance"]["language"]) ?? "ko";
  if (params.get("platform")) snap.platform = params.get("platform") as Snapshot["platform"];
  if (scenario !== "first-launch") {
    snap.account = { username: "hemos", remember_password: true, has_saved_password: true };
  }
  const withRules = () => {
    snap.rules = [
      ...BUILTIN.map((r) => ({ ...r })),
      { id: "wildcard-example-com", origin: "custom", kind: "domain", value: "*.example.com", action: "vpn", enabled: true },
      { id: "external-campus-service", origin: "custom", kind: "domain", value: "example.postech.ac.kr", action: "direct", enabled: true },
      { id: "excluded-network", origin: "custom", kind: "cidr", value: "141.223.10.0/24", action: "direct", enabled: false },
    ];
    snap.rule_conflicts = conflicts(snap.rules);
  };
  switch (scenario) {
    case "first-launch":
    case "service-missing":
      snap.service = "unavailable";
      snap.status = null;
      break;
    case "unauthorized":
      snap.service = "unauthorized";
      snap.status = null;
      break;
    case "connecting":
      snap.status = status("connecting");
      break;
    case "authenticating":
      snap.authenticating = true;
      break;
    case "connected":
      snap.status = connectedStatus();
      withRules();
      break;
    case "reconnecting":
      snap.status = status("reconnecting", { last_error: err("server_unavailable", "Failed to connect to host") });
      break;
    case "failed":
    case "server-unavailable":
      snap.status = status("failed", { last_error: err("server_unavailable", "Failed to connect to host vpn.postech.ac.kr") });
      break;
    case "unsupported-policy":
      snap.status = status("failed", { last_error: err("unsupported_server_policy", "endpoint inspection") });
      break;
    case "keyring-unavailable":
      snap.account = { username: "hemos", remember_password: true, has_saved_password: null };
      snap.keyring_error = err("keyring_unavailable", "secret service not available");
      break;
    case "rules":
      withRules();
      break;
    case "full":
      withRules();
      snap.mode = "full";
      break;
  }

  // Sign-in state.
  let pending: PromptView | null = null;
  let remember = false;
  let username: string | null = snap.account.username;
  let ticker: number | undefined;

  const push = () => {
    snap = { ...snap, rule_conflicts: conflicts(snap.rules) };
    void emit("snapshot", snap);
  };
  const setState = (s: DaemonStatus | null) => {
    snap.status = s;
    push();
  };
  const goConnected = () => {
    snap.authenticating = false;
    setState(status("connecting"));
    window.setTimeout(() => {
      const s = connectedStatus();
      s.connected_since = Math.floor(Date.now() / 1000);
      s.stats = { rx_bytes: 0, tx_bytes: 0, latency_ms: null, rates: null };
      setState(s);
      window.clearInterval(ticker);
      ticker = window.setInterval(() => {
        if (snap.status?.state !== "connected") return;
        const st = snap.status.stats;
        snap.status = {
          ...snap.status,
          stats: {
            rx_bytes: st.rx_bytes + 41_000,
            tx_bytes: st.tx_bytes + 9_000,
            latency_ms: 36 + Math.round(Math.random() * 6),
            rates: { vpn_rx_bps: 1_100_000, vpn_tx_bps: 300_000, direct_rx_bps: 142_000_000, direct_tx_bps: 38_000_000 },
          },
        };
        push();
      }, 1000);
    }, 900);
  };
  const prompt = (p: PromptView, error: AppError["code"] | null = null): AuthOutcome => {
    pending = p;
    // The real backend localizes known method names (pvpn-client mfa_method_label).
    const en = snap.appearance.language === "en";
    const label = (v: string, l: string) => (v === "SMTP" ? (en ? "Email code" : "이메일 인증 코드") : v === "QR" ? (en ? "Authenticator app" : "인증 앱 (OTP)") : l);
    const fields = p.fields.map((f) =>
      f.role === "username" ? { ...f, value: username } : f.role === "mfa_method" ? { ...f, options: f.options.map((o) => ({ ...o, label: label(o.value, o.label) })) } : f,
    );
    return { type: "prompt", ...p, fields, error, remember };
  };
  const delay = (ms: number) => new Promise((r) => window.setTimeout(r, ms));

  if (params.get("dialog") === "auth" || params.get("dialog") === "mfa") {
    // Rendered by the UI test helpers through the normal connect flow.
  }

  mockWindows("main");
  mockIPC(
    async (cmd, args) => {
      const a = (args ?? {}) as Record<string, unknown>;
      switch (cmd) {
        case "get_snapshot":
          return snap;
        case "connect": {
          if (snap.service !== "available") throw err("service_unavailable");
          if (params.get("connect") === "server-unavailable") {
            snap.authenticating = true;
            push();
            await delay(600);
            snap.authenticating = false;
            push();
            throw err("server_unavailable", "connection refused");
          }
          if (params.get("connect") === "enrollment") return { type: "browser", reason: "enrollment", url: "https://vpn.postech.ac.kr/" };
          remember = snap.account.remember_password;
          return prompt(LOGON);
        }
        case "auth_submit": {
          const sub = a.submission as { values: Record<string, string>; remember: boolean };
          remember = sub.remember;
          snap.authenticating = true;
          push();
          await delay(500);
          snap.authenticating = false;
          push();
          if (pending?.kind === "logon") {
            username = sub.values.username ?? username;
            if (sub.values.password === "wrong") return prompt(LOGON, "invalid_credentials");
            // Normal accounts sign in with id/pw only. Only accounts with MFA
            // enrolled (connect=mfa) get a second-factor challenge afterwards.
            if (params.get("connect") === "mfa") return prompt(CHALLENGE);
            pending = null;
            snap.account = { username, remember_password: remember, has_saved_password: remember };
            goConnected();
            return { type: "connected" };
          }
          if (pending?.kind === "challenge") {
            if (sub.values._F5_challenge === "000000") return prompt(CHALLENGE, "mfa_failed");
            pending = null;
            snap.account = { username, remember_password: remember, has_saved_password: remember };
            goConnected();
            return { type: "connected" };
          }
          throw err("cancelled");
        }
        case "auth_cancel":
          pending = null;
          snap.authenticating = false;
          push();
          return null;
        case "auth_native_prompt":
          // Native sheets need the real app; the UI falls back to its own form.
          throw err("internal", "native sign-in is not available in the preview");
        case "auth_native_close":
          return null;
        case "auth_open_browser":
          return null;
        case "disconnect":
          window.clearInterval(ticker);
          if (snap.status && snap.status.state !== "disconnected") {
            setState({ ...snap.status, state: "disconnecting" });
            await delay(500);
          }
          setState(status("disconnected"));
          return null;
        case "set_mode":
          snap.mode = a.mode as Snapshot["mode"];
          if (snap.status) snap.status = { ...snap.status, mode: snap.mode };
          push();
          return null;
        case "set_rule_enabled":
          snap.rules = snap.rules.map((r) => (r.id === a.id ? { ...r, enabled: a.enabled as boolean } : r));
          push();
          return null;
        case "check_rule": {
          const t = parseTarget(String(a.value));
          if (!t) return { value: null, kind: null, error: "invalid", duplicate: false, conflicts: [] } satisfies RuleCheck;
          const dup = snap.rules.some((r) => r.id !== a.id && r.value === t.value && r.action === a.action);
          const trial: RuleView[] = [...snap.rules.filter((r) => r.id !== a.id), { id: "__new", origin: "custom", kind: t.kind, value: t.value, action: a.action as RuleAction, enabled: true }];
          const cs = conflicts(trial).filter((c) => c.rule_id === "__new" || c.other_rule_id === "__new");
          return {
            value: t.value,
            kind: t.kind,
            error: null,
            duplicate: dup,
            conflicts: cs.map((c) => {
              const other = trial.find((r) => r.id === (c.rule_id === "__new" ? c.other_rule_id : c.rule_id))!;
              return { kind: c.kind, other_value: other.value, other_builtin: other.origin === "builtin" };
            }),
          } satisfies RuleCheck;
        }
        case "add_rule": {
          const t = parseTarget(String(a.value));
          if (!t) throw err("invalid_rule");
          const id = t.value.replace(/^\*\./, "wildcard-").replace(/[^a-z0-9]+/g, "-");
          snap.rules = [...snap.rules, { id, origin: "custom", kind: t.kind, value: t.value, action: a.action as RuleAction, enabled: true }];
          push();
          return id;
        }
        case "update_rule": {
          const t = parseTarget(String(a.value));
          if (!t) throw err("invalid_rule");
          snap.rules = snap.rules.map((r) => (r.id === a.id ? { ...r, kind: t.kind, value: t.value, action: a.action as RuleAction } : r));
          push();
          return null;
        }
        case "remove_rule":
          snap.rules = snap.rules.filter((r) => r.id !== a.id || r.origin === "builtin");
          push();
          return null;
        case "reset_rules":
          snap.rules = BUILTIN.map((r) => ({ ...r }));
          push();
          return null;
        case "update_settings": {
          const p = a.patch as Record<string, unknown>;
          snap.connection = { ...snap.connection, ...Object.fromEntries(Object.entries(p).filter(([k]) => k in snap.connection)) };
          if (p.theme) snap.appearance = { ...snap.appearance, theme: p.theme as never };
          if (p.language) snap.appearance = { ...snap.appearance, language: p.language as never };
          push();
          return null;
        }
        case "forget_password":
          snap.account = { ...snap.account, remember_password: false, has_saved_password: false };
          push();
          return null;
        case "sign_out":
          snap.account = { username: null, remember_password: false, has_saved_password: false };
          username = null;
          setState(status("disconnected"));
          return null;
        case "diagnostics":
          return [
            "Better POSTECH VPN 0.1.0 (linux)",
            "Server: vpn.postech.ac.kr",
            "Network service: " + snap.service,
            "Routing mode: " + snap.mode,
            "State: " + (snap.status?.state ?? "-"),
            ...(snap.status?.last_error ? ["Last error: " + snap.status.last_error.code + ": " + snap.status.last_error.detail] : []),
            "(preview data)",
          ].join("\n");
        case "explain": {
          const target = String(a.target);
          const e: Explanation = {
            target,
            name: target.match(/[a-z]/i) ? target : null,
            name_decision: target.endsWith(".postech.ac.kr")
              ? { action: "vpn", reason: { kind: "rule", id: "postech-domain", origin: "builtin", value: "*.postech.ac.kr", action: "vpn" } }
              : { action: "direct", reason: { kind: "default" } },
            addresses: [],
            notes: snap.status?.state === "connected" ? [] : ["not_connected"],
          };
          return e;
        }
        case "install_service":
          await delay(800);
          snap.service = "available";
          snap.status = status("disconnected");
          push();
          return null;
        case "quit":
          return null;
        default:
          // Window plugin calls (show, focus) and anything else.
          return null;
      }
    },
    { shouldMockEvents: true },
  );
}

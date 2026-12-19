import * as React from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, onTrayConnect } from "./lib/api";
import { useConnectFlow } from "./lib/connect-flow";
import { errorKey } from "./lib/i18n";
import { AppProvider, useApp, useTheme } from "./lib/store";
import type { AppError, RuleView } from "./lib/types";
import { MainView } from "./views/MainView";
import { SettingsView } from "./views/SettingsView";
import { AuthDialog } from "./dialogs/AuthDialog";
import { RuleDialog } from "./dialogs/RuleDialog";
import { ConfirmDialog } from "./dialogs/ConfirmDialog";
import { DiagnosticsDialog } from "./dialogs/DiagnosticsDialog";
import { LicensesDialog } from "./dialogs/LicensesDialog";

export function App() {
  return (
    <AppProvider>
      <Shell />
    </AppProvider>
  );
}

type View = { name: "main" } | { name: "settings"; routing: boolean };
type Confirm = "reset" | "signout" | null;

function Shell() {
  const { snap, t, state, run, locale } = useApp();
  useTheme(snap.appearance.theme);
  const flow = useConnectFlow();
  const [view, setView] = React.useState<View>({ name: "main" });
  const [ruleDialog, setRuleDialog] = React.useState<{ open: boolean; rule?: RuleView }>({ open: false });
  const [confirm, setConfirm] = React.useState<Confirm>(null);
  const [diagnostics, setDiagnostics] = React.useState(false);
  const [licenses, setLicenses] = React.useState(false);
  const [installing, setInstalling] = React.useState(false);
  const [toast, setToast] = React.useState<AppError | null>(null);

  React.useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  // Show the window once the first frame has the right theme.
  React.useEffect(() => {
    requestAnimationFrame(() => {
      getCurrentWindow()
        .show()
        .catch(() => {});
    });
  }, []);

  const busy = state === "connecting" || state === "authenticating" || state === "reconnecting";
  const startConnect = flow.start;

  const onPower = React.useCallback(async () => {
    if (state === "connected" || busy) {
      // Cancelling while busy ends the attempt (and any sign-in) cleanly.
      await flow.cancel();
      const r = await run(() => api.disconnect());
      if (!r.ok) flow.setError(r.error);
      return;
    }
    if (state === "disconnecting") return;
    await startConnect();
  }, [state, busy, flow, run, startConnect]);

  // A sign-in on the official page (app window or system browser) finished:
  // the session reached the network service, so a waiting dialog, or a
  // prompt left open in the app, is done.
  const { dismiss } = flow;
  const waiting = flow.auth.kind === "browser" || (flow.auth.kind === "prompt" && !flow.auth.busy);
  React.useEffect(() => {
    if (waiting && (state === "connecting" || state === "connected")) dismiss();
  }, [waiting, state, dismiss]);

  // Tray "Connect": sign-in may need this window.
  React.useEffect(() => {
    const un = onTrayConnect(() => {
      if (state !== "connected" && !busy) startConnect();
    });
    return () => {
      un.then((f) => f()).catch(() => {});
    };
  }, [state, busy, startConnect]);

  // Connect on startup, once, as soon as the network service is reachable.
  const startedRef = React.useRef(false);
  React.useEffect(() => {
    if (startedRef.current || !snap.connection.connect_on_startup) return;
    if (snap.service === "available") {
      startedRef.current = true;
      if (state === "disconnected" || state === "failed") startConnect();
    }
  }, [snap.service, snap.connection.connect_on_startup, state, startConnect]);

  // Session expired while connected: ask to sign in again.
  // At most once every 5 minutes, so a server that keeps ending sessions
  // does not cause a sign-in loop.
  const lastCode = snap.status?.last_error?.code;
  const prevState = React.useRef(state);
  const lastResignIn = React.useRef(0);
  React.useEffect(() => {
    const prev = prevState.current;
    prevState.current = state;
    if (state === "failed" && prev !== "failed" && lastCode === "session_expired" && snap.connection.auto_reconnect && Date.now() - lastResignIn.current > 300_000) {
      lastResignIn.current = Date.now();
      startConnect();
    }
  }, [state, lastCode, snap.connection.auto_reconnect, startConnect]);

  const installService = async () => {
    setInstalling(true);
    const r = await run(() => api.installService());
    setInstalling(false);
    if (!r.ok && r.error.code !== "permission_denied") setToast(r.error);
  };

  return (
    <div className="h-full bg-background text-foreground">
      {view.name === "main" ? (
        <MainView
          onSettings={() => setView({ name: "settings", routing: false })}
          onRouting={() => setView({ name: "settings", routing: true })}
          onPower={onPower}
          onInstallService={installService}
          onDiagnostics={() => setDiagnostics(true)}
          installing={installing}
          localError={busy || state === "connected" ? null : flow.error}
          browserPending={flow.auth.kind === "browser" && flow.auth.opened ? (flow.auth.external ? "browser" : "window") : null}
        />
      ) : (
        <SettingsView
          focusRouting={view.routing}
          onBack={() => setView({ name: "main" })}
          onAddRule={() => setRuleDialog({ open: true })}
          onEditRule={(rule) => setRuleDialog({ open: true, rule })}
          onResetRules={() => setConfirm("reset")}
          onSignOut={() => setConfirm("signout")}
          onDiagnostics={() => setDiagnostics(true)}
          onLicenses={() => setLicenses(true)}
          onError={(e) => setToast(e as AppError)}
        />
      )}

      <AuthDialog auth={flow.auth} onSubmit={flow.submit} onCancel={flow.cancel} onOpenBrowser={flow.openBrowser} onSignInWithBrowser={flow.signInWithBrowser} onDismiss={flow.dismiss} />
      <RuleDialog open={ruleDialog.open} rule={ruleDialog.rule} onClose={() => setRuleDialog({ open: false })} />
      <ConfirmDialog
        open={confirm === "reset"}
        title={t("settings.resetTitle")}
        body={t("settings.resetBody")}
        confirm={t("settings.reset")}
        destructive
        onConfirm={() => run(() => api.resetRules())}
        onClose={() => setConfirm(null)}
      />
      <ConfirmDialog
        open={confirm === "signout"}
        title={t("settings.signOutTitle")}
        body={t("settings.signOutBody")}
        confirm={t("settings.signOut")}
        destructive
        onConfirm={() => run(() => api.signOut())}
        onClose={() => setConfirm(null)}
      />
      <DiagnosticsDialog open={diagnostics} onClose={() => setDiagnostics(false)} />
      <LicensesDialog open={licenses} onClose={() => setLicenses(false)} />
      {toast && <Toast error={toast} onClose={() => setToast(null)} />}
    </div>
  );
}

function Toast({ error, onClose }: { error: AppError; onClose: () => void }) {
  const { t } = useApp();
  React.useEffect(() => {
    const id = window.setTimeout(onClose, 4000);
    return () => window.clearTimeout(id);
  }, [error, onClose]);
  return (
    <div role="alert" className="fixed inset-x-3 bottom-3 z-40 animate-fade-in rounded-md border border-border bg-surface px-3 py-2 text-xs shadow-md" onClick={onClose}>
      {t(errorKey(error.code))}
    </div>
  );
}

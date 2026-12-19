import * as React from "react";
import { ChevronRight, Globe, Route, Settings, ShieldAlert, ShieldCheck } from "lucide-react";
import { AppIcon } from "@bpvpn/ui/brand/logo";
import { Button } from "@bpvpn/ui/components/button";
import { Separator } from "@bpvpn/ui/components/separator";
import { InfoRow } from "@bpvpn/ui/vpn/info-row";
import { PowerButton, type PowerState } from "@bpvpn/ui/vpn/power-button";
import { cn } from "@bpvpn/ui/lib/utils";
import { errorKey, stateKey } from "../lib/i18n";
import { formatBytes, formatElapsed, formatRatePair } from "../lib/format";
import { useApp, useElapsed } from "../lib/store";
import type { AppError } from "../lib/types";

export interface MainViewProps {
  onSettings: () => void;
  onRouting: () => void;
  onPower: () => void;
  onInstallService: () => void;
  onDiagnostics: () => void;
  installing: boolean;
  /** Error from the app's own last attempt (before the service took over). */
  localError: AppError | null;
  /** A sign-in is waiting in an app window or in the system browser. */
  browserPending: "window" | "browser" | null;
}

export function MainView({ onSettings, onRouting, onPower, onInstallService, onDiagnostics, installing, localError, browserPending }: MainViewProps) {
  const { snap, t, state } = useApp();
  const status = snap.status;
  const [showHost, setShowHost] = React.useState(false);
  const elapsed = useElapsed(state === "connected" ? status?.connected_since : null);

  const power: PowerState =
    state === "connected" ? "on" : state === "disconnecting" ? "stopping" : state === "connecting" || state === "authenticating" || state === "reconnecting" ? "busy" : "off";
  const serviceReady = snap.service === "available";
  const failed = state === "failed" || (state === "disconnected" && localError !== null);
  const shownError = localError ?? (state === "failed" || state === "reconnecting" ? status?.last_error : null) ?? null;
  const label = failed ? t("state.failed") : t(stateKey(state));
  const powerLabel = power === "on" ? t("main.disconnect") : power === "busy" ? t("main.cancel") : t("main.connect");
  const connected = state === "connected";
  const stats = status?.stats;

  return (
    <div className="flex h-full flex-col">
      <header className="flex h-12 shrink-0 items-center justify-between px-4" data-tauri-drag-region>
        <div className="flex items-center gap-2" data-tauri-drag-region>
          <AppIcon size={20} />
          <span className="text-sm font-semibold tracking-[-0.01em]">POSTECH VPN</span>
        </div>
        <Button variant="subtle" size="icon-sm" onClick={onSettings} aria-label={t("main.settings")} title={t("main.settings")}>
          <Settings strokeWidth={1.75} />
        </Button>
      </header>

      <section className="flex flex-1 flex-col items-center justify-center px-6 pb-2" aria-live="polite">
        <PowerButton
          state={power}
          cancellable
          disabled={!serviceReady && power === "off"}
          onClick={onPower}
          aria-label={powerLabel}
          title={powerLabel}
          className="disabled:cursor-not-allowed disabled:opacity-60"
        />
        <h1 className="mt-5 text-[22px] leading-7 font-semibold tracking-[-0.015em]" data-testid="status">
          {label}
        </h1>
        <div className="mt-1 flex h-5 items-center text-xs text-muted-foreground tabular-nums">
          {connected && elapsed !== null ? (
            <span data-testid="elapsed">{formatElapsed(elapsed)}</span>
          ) : browserPending && !connected ? (
            <span>{t(browserPending === "browser" ? "main.browserPendingSystem" : "main.browserPending")}</span>
          ) : shownError && (failed || state === "reconnecting") ? (
            <button
              type="button"
              onClick={onDiagnostics}
              className={cn("max-w-[300px] truncate text-center hover:underline", failed ? "text-danger" : "text-muted-foreground")}
              title={t("error.details")}
              data-testid="status-error"
            >
              {t(errorKey(shownError.code))}
            </button>
          ) : null}
        </div>
      </section>

      {snap.service === "unavailable" || snap.service === "unauthorized" ? (
        <ServiceNotice unauthorized={snap.service === "unauthorized"} installing={installing} onInstall={onInstallService} />
      ) : null}

      <section className="px-4 pb-1">
        <InfoRow
          role="button"
          tabIndex={0}
          className="-mx-2 cursor-default rounded-sm px-2 hover:bg-surface-2"
          label={t("main.server")}
          value={showHost ? snap.server_host : "POSTECH"}
          title={t("main.serverHint")}
          onClick={() => setShowHost((v) => !v)}
          onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setShowHost((v) => !v))}
          data-testid="server-row"
        />
        <InfoRow className="-mx-2 px-2" label={t("main.latency")} value={connected && stats?.latency_ms != null ? `${stats.latency_ms} ms` : "—"} />
        <InfoRow
          className="-mx-2 px-2"
          label={t("main.traffic")}
          value={connected && stats ? formatBytes(stats.rx_bytes + stats.tx_bytes) : "—"}
          title={connected && stats ? t("main.trafficDetail", { rx: formatBytes(stats.rx_bytes), tx: formatBytes(stats.tx_bytes) }) : undefined}
        />
        <InfoRow className="-mx-2 px-2" label={t("main.speed")} value={<Speeds rates={connected ? (stats?.rates ?? null) : null} />} data-testid="speed-row" />
      </section>

      <div className="px-4">
        <Separator />
      </div>
      <button
        type="button"
        onClick={onRouting}
        className="mx-2 my-1.5 flex h-9 items-center gap-2.5 rounded-sm px-2 text-sm transition-colors duration-150 hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-ring"
        data-testid="routing-row"
      >
        <Route className="size-4 text-muted-foreground" strokeWidth={1.75} aria-hidden />
        <span className="flex-1 text-left">{snap.mode === "split" ? t("main.split") : t("main.full")}</span>
        <ChevronRight className="size-4 text-faint-foreground" strokeWidth={1.75} aria-hidden />
      </button>
    </div>
  );
}

function ServiceNotice({ unauthorized, installing, onInstall }: { unauthorized: boolean; installing: boolean; onInstall: () => void }) {
  const { t } = useApp();
  return (
    <div className="mx-4 mb-3 flex items-center gap-2.5 rounded-md border border-warning/25 bg-warning-subtle px-3 py-2" role="status">
      <ShieldAlert className="size-4 shrink-0 text-warning" strokeWidth={1.75} aria-hidden />
      <div className="min-w-0 flex-1 text-xs">
        <p className="text-foreground">{unauthorized ? t("main.serviceUnauthorized") : t("main.serviceMissing")}</p>
        {unauthorized && <p className="text-muted-foreground">{t("main.serviceUnauthorizedHint")}</p>}
      </div>
      {!unauthorized && (
        <Button size="sm" variant="outline" onClick={onInstall} disabled={installing}>
          {installing ? t("main.installing") : t("main.install")}
        </Button>
      )}
    </div>
  );
}

type Rates = NonNullable<NonNullable<ReturnType<typeof useApp>["snap"]["status"]>["stats"]["rates"]>;

/** VPN and direct throughput, each as down / up. */
function Speeds({ rates }: { rates: Rates | null }) {
  const { t } = useApp();
  if (!rates) return <>—</>;
  const direct = rates.direct_rx_bps != null && rates.direct_tx_bps != null;
  return (
    <span className="inline-flex items-center gap-2 text-xs">
      <span className="inline-flex items-center gap-1 text-accent-text" title={t("main.speedVpn")} data-testid="speed-vpn">
        <ShieldCheck className="size-3.5" strokeWidth={1.75} aria-label="VPN" />
        {formatRatePair(rates.vpn_rx_bps, rates.vpn_tx_bps)}
      </span>
      {direct && (
        <>
          <span className="h-3 w-px bg-border-strong" aria-hidden />
          <span className="inline-flex items-center gap-1 text-info" title={t("main.speedDirect")} data-testid="speed-direct">
            <Globe className="size-3.5" strokeWidth={1.75} aria-label={t("main.speedDirect")} />
            {formatRatePair(rates.direct_rx_bps!, rates.direct_tx_bps!)}
          </span>
        </>
      )}
    </span>
  );
}

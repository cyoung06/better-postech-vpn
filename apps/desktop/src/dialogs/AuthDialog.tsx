import * as React from "react";
import { Eye, EyeOff, ExternalLink } from "lucide-react";
import { Button } from "@bpvpn/ui/components/button";
import { Checkbox } from "@bpvpn/ui/components/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@bpvpn/ui/components/dialog";
import { Input } from "@bpvpn/ui/components/input";
import { Label } from "@bpvpn/ui/components/label";
import { Segmented } from "@bpvpn/ui/components/segmented";
import { api } from "../lib/api";
import type { AuthUi } from "../lib/connect-flow";
import { errorKey } from "../lib/i18n";
import { useApp } from "../lib/store";
import type { FieldView, NativePrompt, PromptView } from "../lib/types";

export interface AuthDialogProps {
  auth: AuthUi;
  onSubmit: (values: Record<string, string>, remember: boolean) => void;
  onCancel: () => void;
  onOpenBrowser: () => void;
  onSignInWithBrowser: (url: string) => void;
  onDismiss: () => void;
}

export function AuthDialog({ auth, onSubmit, onCancel, onOpenBrowser, onSignInWithBrowser, onDismiss }: AuthDialogProps) {
  const { t, snap } = useApp();
  // On macOS prompts are shown as a native sheet so system AutoFill (Passwords,
  // Bitwarden and other credential providers) can fill them. If the sheet
  // cannot be shown, fall back to the web form.
  const [nativeFailed, setNativeFailed] = React.useState(false);
  const native = snap.platform === "macos" && !nativeFailed && auth.kind === "prompt";
  const open = auth.kind !== "closed" && !native;
  return (
    <>
      {native && auth.kind === "prompt" && (
        <NativeSheet
          prompt={auth.prompt}
          busy={auth.busy}
          error={auth.error?.code ?? auth.prompt.error}
          onSubmit={onSubmit}
          onCancel={onCancel}
          onSignInWithBrowser={onSignInWithBrowser}
          onUnavailable={() => setNativeFailed(true)}
        />
      )}
      <Dialog open={open} onOpenChange={(o) => !o && (auth.kind === "browser" && auth.opened ? onDismiss() : onCancel())}>
        <DialogContent closeLabel={t("diag.close")} onOpenAutoFocus={(e) => auth.kind === "browser" && e.preventDefault()} data-testid="auth-dialog">
          {auth.kind === "prompt" && <PromptForm key={promptKey(auth.prompt)} prompt={auth.prompt} busy={auth.busy} error={auth.error?.code ?? auth.prompt.error} onSubmit={onSubmit} onCancel={onCancel} onSignInWithBrowser={onSignInWithBrowser} />}
          {auth.kind === "browser" && (
            <>
              <DialogHeader>
                <DialogTitle>{t("auth.browserTitle")}</DialogTitle>
                <DialogDescription>{auth.reason === "enrollment" ? t("auth.browserEnrollment") : auth.reason === "manual" ? t("auth.browserManual") : t("auth.browserUnsupported")}</DialogDescription>
              </DialogHeader>
              {auth.error && <p className="text-xs text-danger">{t(errorKey(auth.error.code))}</p>}
              {auth.opened && <p className="text-xs text-muted-foreground">{t("main.browserPending")}</p>}
              <DialogFooter>
                <Button variant="ghost" onClick={onCancel}>
                  {t("auth.cancel")}
                </Button>
                <Button onClick={onOpenBrowser}>
                  <ExternalLink strokeWidth={1.75} />
                  {t("auth.openPage")}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}

/**
 * Shows the current prompt as a native sheet and reports the answer. The sheet
 * stays open (busy) while an answer is checked, is updated in place when the
 * server asks again, and closes when this component unmounts.
 */
function NativeSheet({
  prompt,
  busy,
  error,
  onSubmit,
  onCancel,
  onSignInWithBrowser,
  onUnavailable,
}: {
  prompt: PromptView;
  busy: boolean;
  error: string | null | undefined;
  onSubmit: AuthDialogProps["onSubmit"];
  onCancel: () => void;
  onSignInWithBrowser: (url: string) => void;
  onUnavailable: () => void;
}) {
  const { t, snap } = useApp();
  // The last request shown; guards against StrictMode running effects twice.
  const shown = React.useRef<string | null>(null);
  const latest = React.useRef({ onSubmit, onCancel, onSignInWithBrowser, onUnavailable });
  latest.current = { onSubmit, onCancel, onSignInWithBrowser, onUnavailable };

  React.useEffect(() => {
    if (busy) {
      // An answer is being checked: show the sheet again afterwards even if
      // the server repeats the same prompt and error.
      shown.current = null;
      return;
    }
    const key = `${promptKey(prompt)}:${error ?? ""}`;
    if (shown.current === key) return;
    shown.current = key;
    const logon = prompt.kind === "logon";
    const hasPassword = prompt.fields.some((f) => f.role === "password");
    const request: NativePrompt = {
      title: logon ? t("auth.title") : prompt.kind === "challenge" ? t("auth.challengeTitle") : t("auth.otherTitle"),
      subtitle: logon ? snap.server_host : (prompt.title ?? snap.server_host),
      message: prompt.message,
      error: error ? t(errorKey(error as never)) : null,
      fields: prompt.fields.map((f) => ({
        name: f.name,
        kind: f.kind,
        content: f.role === "username" ? "username" : f.role === "password" ? "password" : f.role === "otp" ? "otp" : null,
        label: fieldLabel(f, t),
        value: f.value,
        options: f.options,
      })),
      submit: logon ? t("auth.connect") : t("auth.verify"),
      cancel: t("auth.cancel"),
      remember_label: logon && hasPassword ? t("auth.remember") : null,
      remember: prompt.remember,
      browser_label: logon ? t("auth.openOfficial") : null,
    };
    api.authNativePrompt(request).then(
      (answer) => {
        const cb = latest.current;
        if (answer.type === "submit") cb.onSubmit(answer.values, answer.remember);
        else if (answer.type === "cancel") cb.onCancel();
        else if (answer.type === "browser") cb.onSignInWithBrowser(`https://${snap.server_host}/`);
        // "closed": replaced by a newer request or closed by the app.
      },
      () => latest.current.onUnavailable(),
    );
  }, [prompt, busy, error, snap.server_host, t]);

  React.useEffect(
    () => () => {
      shown.current = null;
      api.authNativeClose().catch(() => {});
    },
    [],
  );

  return null;
}

function fieldLabel(field: FieldView, t: ReturnType<typeof useApp>["t"]): string {
  return field.role === "username"
    ? t("auth.username")
    : field.role === "password"
      ? t("auth.password")
      : field.role === "mfa_method"
        ? t("auth.mfa")
        : field.role === "otp"
          ? (field.label ?? t("auth.code"))
          : (field.label ?? field.name);
}

function promptKey(p: PromptView): string {
  return `${p.kind}:${p.fields.map((f) => f.name).join(",")}:${p.error ?? ""}`;
}

function PromptForm({
  prompt,
  busy,
  error,
  onSubmit,
  onCancel,
  onSignInWithBrowser,
}: {
  prompt: PromptView;
  busy: boolean;
  error: string | null | undefined;
  onSubmit: AuthDialogProps["onSubmit"];
  onCancel: () => void;
  onSignInWithBrowser: (url: string) => void;
}) {
  const { t, snap } = useApp();
  const [values, setValues] = React.useState<Record<string, string>>(() =>
    Object.fromEntries(prompt.fields.filter((f) => f.value != null).map((f) => [f.name, f.value as string])),
  );
  const [remember, setRemember] = React.useState(prompt.remember);
  const [showPassword, setShowPassword] = React.useState(false);
  const logon = prompt.kind === "logon";
  const set = (name: string, v: string) => setValues((s) => ({ ...s, [name]: v }));
  const hasPassword = prompt.fields.some((f) => f.role === "password");

  // Focus the first field that still needs input.
  const firstEmpty = prompt.fields.find((f) => f.kind !== "choice" && f.kind !== "checkbox" && !values[f.name])?.name;

  const complete = prompt.fields.every((f) => f.kind === "checkbox" || (values[f.name] ?? "").trim() !== "");
  const title = logon ? t("auth.title") : prompt.kind === "challenge" ? t("auth.challengeTitle") : t("auth.otherTitle");

  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (complete && !busy) onSubmit(values, remember);
      }}
    >
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{logon ? snap.server_host : (prompt.title ?? snap.server_host)}</DialogDescription>
      </DialogHeader>
      {prompt.message && <p className="-mt-2 text-xs whitespace-pre-line text-muted-foreground">{prompt.message}</p>}
      <div className="grid gap-3">
        {prompt.fields.map((f) => (
          <Field
            key={f.name}
            field={f}
            value={values[f.name] ?? ""}
            onChange={(v) => set(f.name, v)}
            autoFocus={f.name === firstEmpty}
            showPassword={showPassword}
            onTogglePassword={() => setShowPassword((s) => !s)}
            disabled={busy}
          />
        ))}
        {logon && hasPassword && (
          <div className="flex items-center gap-2">
            <Checkbox id="remember" checked={remember} onCheckedChange={(v) => setRemember(v === true)} disabled={busy} />
            <Label htmlFor="remember" className="text-xs font-normal text-muted-foreground">
              {t("auth.remember")}
            </Label>
          </div>
        )}
      </div>
      {error && (
        <p className="-mt-1 text-xs text-danger" role="alert" data-testid="auth-error">
          {t(errorKey(error as never))}
        </p>
      )}
      <DialogFooter>
        <Button type="button" variant="ghost" onClick={onCancel}>
          {t("auth.cancel")}
        </Button>
        <Button type="submit" disabled={!complete || busy} className="min-w-[72px]">
          {busy ? t("auth.working") : logon ? t("auth.connect") : t("auth.verify")}
        </Button>
      </DialogFooter>
      {logon && (
        <button
          type="button"
          onClick={() => onSignInWithBrowser(`https://${snap.server_host}/`)}
          disabled={busy}
          className="-mt-1 inline-flex items-center justify-center gap-1.5 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline disabled:opacity-50"
        >
          <ExternalLink className="size-3.5" strokeWidth={1.75} />
          {t("auth.openOfficial")}
        </button>
      )}
    </form>
  );
}

function Field({
  field,
  value,
  onChange,
  autoFocus,
  showPassword,
  onTogglePassword,
  disabled,
}: {
  field: FieldView;
  value: string;
  onChange: (v: string) => void;
  autoFocus: boolean;
  showPassword: boolean;
  onTogglePassword: () => void;
  disabled: boolean;
}) {
  const { t } = useApp();
  const id = `f-${field.name}`;
  const label = fieldLabel(field, t);

  if (field.kind === "choice") {
    if (field.options.length <= 3) {
      return (
        <div className="grid gap-1.5">
          <span className="text-xs font-medium" id={`${id}-label`}>
            {label}
          </span>
          <Segmented aria-label={label} value={value} onValueChange={onChange} options={field.options.map((o) => ({ value: o.value, label: o.label, disabled }))} />
        </div>
      );
    }
    return (
      <div className="grid gap-1.5">
        <Label htmlFor={id}>{label}</Label>
        <select
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          disabled={disabled}
          className="h-8 rounded-sm border border-border bg-surface px-2 text-sm shadow-sm outline-none focus-visible:border-accent focus-visible:ring-[3px] focus-visible:ring-ring/60"
        >
          <option value="" disabled />
          {field.options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
    );
  }
  if (field.kind === "checkbox") {
    return (
      <div className="flex items-center gap-2">
        <Checkbox id={id} checked={value === "on"} onCheckedChange={(v) => onChange(v === true ? "on" : "")} disabled={disabled} />
        <Label htmlFor={id} className="text-xs font-normal">
          {label}
        </Label>
      </div>
    );
  }
  const isPassword = field.kind === "password";
  const isOtp = field.role === "otp";
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <div className="relative">
        <Input
          id={id}
          name={field.name}
          type={isPassword && !showPassword ? "password" : "text"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoFocus={autoFocus}
          disabled={disabled}
          autoComplete={field.role === "username" ? "username" : isPassword ? "current-password" : isOtp ? "one-time-code" : "off"}
          inputMode={isOtp ? "numeric" : undefined}
          spellCheck={false}
          autoCapitalize="off"
          className={isPassword ? "pr-9" : isOtp ? "tabular-nums" : undefined}
        />
        {isPassword && (
          <button
            type="button"
            onClick={onTogglePassword}
            className="absolute top-1/2 right-1 inline-flex size-6 -translate-y-1/2 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
            aria-label={showPassword ? t("auth.hidePassword") : t("auth.showPassword")}
            title={showPassword ? t("auth.hidePassword") : t("auth.showPassword")}
          >
            {showPassword ? <EyeOff className="size-4" strokeWidth={1.75} /> : <Eye className="size-4" strokeWidth={1.75} />}
          </button>
        )}
      </div>
    </div>
  );
}

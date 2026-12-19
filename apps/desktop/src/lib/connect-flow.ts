import * as React from "react";
import { api, onBrowserSignInError, toAppError } from "./api";
import type { AppError, AuthOutcome, PromptView } from "./types";

export type AuthUi =
  | { kind: "closed" }
  | { kind: "prompt"; prompt: PromptView; busy: boolean; error: AppError | null }
  | {
      kind: "browser";
      reason: "enrollment" | "unsupported_page" | "manual";
      url: string;
      /** Opened in the system browser rather than an app window. */
      external: boolean;
      opened: boolean;
      error: AppError | null;
    };

/**
 * Drives sign-in: the backend answers each step with the next prompt, a
 * request to continue on the official page, or "connected".
 */
export function useConnectFlow() {
  const [auth, setAuth] = React.useState<AuthUi>({ kind: "closed" });
  /** An error from the last attempt that ended without a dialog. */
  const [error, setError] = React.useState<AppError | null>(null);
  const [starting, setStarting] = React.useState(false);

  const apply = React.useCallback((o: AuthOutcome) => {
    if (o.type === "connected") setAuth({ kind: "closed" });
    else if (o.type === "browser") setAuth({ kind: "browser", reason: o.reason, url: o.url, external: false, opened: false, error: null });
    else {
      const { type: _type, ...prompt } = o;
      setAuth({ kind: "prompt", prompt, busy: false, error: null });
    }
  }, []);

  const start = React.useCallback(async () => {
    setError(null);
    setStarting(true);
    try {
      apply(await api.connect());
    } catch (e) {
      setError(toAppError(e));
      setAuth({ kind: "closed" });
    } finally {
      setStarting(false);
    }
  }, [apply]);

  const submit = React.useCallback(
    async (values: Record<string, string>, remember: boolean) => {
      setAuth((a) => (a.kind === "prompt" ? { ...a, busy: true, error: null } : a));
      try {
        apply(await api.authSubmit(values, remember));
      } catch (e) {
        const err = toAppError(e);
        // The sign-in is over on the server side; show why and let the user retry.
        setAuth((a) => (a.kind === "prompt" ? { ...a, busy: false, error: err } : a));
      }
    },
    [apply],
  );

  const openBrowser = React.useCallback(async () => {
    if (auth.kind !== "browser") return;
    try {
      await (auth.external ? api.authOpenSystemBrowser() : api.authOpenBrowser(auth.url));
      setAuth((a) => (a.kind === "browser" ? { ...a, opened: true } : a));
    } catch (e) {
      const err = toAppError(e);
      setAuth((a) => (a.kind === "browser" ? { ...a, error: err } : a));
    }
  }, [auth]);

  /** Sign in on the official page in the system browser instead of the in-app
   *  form, so browser password managers work. The page's VPN link hands the
   *  session back to the app. */
  const signInWithBrowser = React.useCallback(async (url: string) => {
    // Abandon any in-progress in-app sign-in; the browser takes over.
    await api.authCancel().catch(() => {});
    setAuth({ kind: "browser", reason: "manual", url, external: true, opened: false, error: null });
    try {
      await api.authOpenSystemBrowser();
      setAuth((a) => (a.kind === "browser" ? { ...a, opened: true } : a));
    } catch (e) {
      setAuth((a) => (a.kind === "browser" ? { ...a, error: toAppError(e) } : a));
    }
  }, []);

  // The browser hand-off failed after the dialog may have been dismissed.
  React.useEffect(() => {
    const un = onBrowserSignInError((e) => {
      setAuth({ kind: "closed" });
      setError(e);
    });
    return () => {
      un.then((f) => f());
    };
  }, []);

  const cancel = React.useCallback(async () => {
    setAuth({ kind: "closed" });
    await api.authCancel().catch(() => {});
  }, []);

  /** Closes the dialog without cancelling a browser sign-in in progress. */
  const dismiss = React.useCallback(() => setAuth({ kind: "closed" }), []);

  return { auth, error, setError, starting, start, submit, openBrowser, signInWithBrowser, cancel, dismiss };
}

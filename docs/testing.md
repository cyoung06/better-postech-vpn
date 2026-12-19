# Testing

## Automated

```sh
cargo test --workspace                 # Rust unit + integration tests
pnpm --filter @bpvpn/desktop test      # UI unit tests (Vitest)
pnpm --filter @bpvpn/desktop test:e2e  # UI flows (Playwright, in-memory backend)
pnpm --filter @bpvpn/website test:e2e  # Website (Playwright)
sudo scripts/e2e/linux-netns.sh target/debug/pvpn
```

The Linux netns script runs the daemon in a private network + mount namespace
with a fake OpenConnect (a real TUN device and the real `pvpn hook`) and asserts
routes, transport protection, exclusions, DNS takeover, mode switching,
throughput, clean disconnect, and crash recovery. It never touches the host's
routes or `/etc/resolv.conf`.

## Manual HEMOS integration test

Real authentication against `vpn.postech.ac.kr` cannot be exercised in CI because
it requires live HEMOS credentials, which are never committed. Verify it by hand:

1. Install the network service: `sudo pvpn service install` (adds you to the
   `better-postech-vpn` group / registers the launchd/Windows service).
2. `pvpn connect` (or the desktop app). Enter your HEMOS ID and password.
   - **Expected:** sign-in completes with ID and password only — no second
     factor is requested. POSTECH's logon page carries a required `auth` method
     field (SMTP / QR); the client submits it automatically (default `QR`, which
     triggers no email) together with the hidden `vhost=standard`, and the server
     takes the account straight to the network-access webtop. The User-Agent does
     not affect this: the logon page is byte-identical for any UA, and whether a
     challenge follows is decided by the account's own policy after the id/pw POST.
   - If the account **does** have a second factor enrolled, the server answers the
     id/pw POST with a challenge page; the prompt is then rendered from the
     server's own form (email code or authenticator app) — enter the code. To
     prefer the email method, set the account's MFA method to `SMTP` (CLI `--mfa
     SMTP`, or Settings in the app).
   - **macOS app:** the prompt appears as a native sheet on the main window,
     not the in-app form, so system AutoFill can fill it. Click into the HEMOS ID
     field and check that AutoFill offers saved logins (Passwords, or any
     credential provider that supports passwords).
3. Confirm the session: `pvpn status` shows **Connected**, a latency figure, and
   live VPN / direct throughput.
4. Verify routing:
   - `pvpn explain vpn.postech.ac.kr` → direct (transport), via the physical
     interface.
   - `pvpn explain library.postech.ac.kr` → VPN.
   - A non-campus host (e.g. `pvpn explain example.com`) → direct.
   - From a shell, check a campus resource is reachable and that general traffic
     still uses your normal connection.
5. `pvpn disconnect` (or quit the app) and confirm routes and DNS are restored
   (`ip route show proto 213` is empty on Linux; `/etc/resolv.conf` unchanged).
6. Kill the daemon mid-session (`kill -9`) and restart it; confirm it recovers —
   stale routes/DNS removed, orphaned OpenConnect stopped.

Record the OpenConnect version and platform; attach `pvpn diagnostics` output
(which already redacts credentials, cookies, and tokens) to any bug report.

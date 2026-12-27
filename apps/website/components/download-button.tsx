"use client";

import * as React from "react";
import { Download } from "lucide-react";
import { buttonVariants } from "@bpvpn/ui/components/button";
import { REPO_URL, RELEASES_URL } from "@/lib/config";

type OS = "windows" | "mac" | "linux" | "android";

const LABEL: Record<OS, string> = {
  windows: "Windows용 다운로드",
  mac: "macOS용 다운로드",
  linux: "Linux용 다운로드",
  android: "Android용 다운로드",
};

function detectOS(): OS | null {
  if (typeof navigator === "undefined") return null;
  const ua = `${navigator.userAgent} ${(navigator as { platform?: string }).platform ?? ""}`.toLowerCase();
  if (ua.includes("android")) return "android";
  if (ua.includes("iphone") || ua.includes("ipad")) return null;
  if (ua.includes("win")) return "windows";
  if (ua.includes("mac")) return "mac";
  if (ua.includes("linux") || ua.includes("x11")) return "linux";
  return null;
}

type Asset = { name: string; browser_download_url: string };
type Release = { draft: boolean; prerelease: boolean; assets: Asset[] };

/** Pick the installer for the detected OS from a release's assets. */
function pickInstaller(os: OS, assets: Asset[]): Asset | undefined {
  const find = (pred: (name: string) => boolean) => assets.find((a) => pred(a.name.toLowerCase()));
  if (os === "windows") return find((n) => n.endsWith("-setup.exe")) ?? find((n) => n.endsWith(".msi"));
  if (os === "mac") return find((n) => n.endsWith(".dmg"));
  if (os === "android") return find((n) => n.endsWith(".apk"));
  return find((n) => n.endsWith(".appimage")) ?? find((n) => n.endsWith(".deb"));
}

/**
 * Download control that links straight to the installer for the visitor's
 * platform, from the newest release that has one. Desktop skips pre-releases;
 * Android, which so far ships only in pre-releases, does not. Until the
 * platform is known (or if the lookup fails), it links to the releases page.
 */
export function DownloadButton({ className, children }: { className?: string; children?: React.ReactNode }) {
  const [os, setOS] = React.useState<OS | null>(null);
  const [href, setHref] = React.useState<string>(RELEASES_URL);

  React.useEffect(() => {
    const detected = detectOS();
    if (!detected) return;
    setOS(detected);
    const controller = new AbortController();
    fetch(`https://api.github.com/repos/${REPO_URL.split("github.com/")[1]}/releases?per_page=20`, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((releases: Release[]) => {
        for (const r of releases) {
          if (r.draft || (r.prerelease && detected !== "android")) continue;
          const asset = pickInstaller(detected, r.assets ?? []);
          if (asset) {
            setHref(asset.browser_download_url);
            return;
          }
        }
      })
      .catch(() => {
        /* keep the releases-page fallback */
      });
    return () => controller.abort();
  }, []);

  return (
    <a href={href} data-testid="download" className={className ?? buttonVariants({ size: "lg" })}>
      {children ?? (
        <>
          <Download className="size-4" strokeWidth={1.75} aria-hidden />
          {os ? LABEL[os] : "다운로드"}
        </>
      )}
    </a>
  );
}

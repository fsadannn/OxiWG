// Which GitHub releases belong to each program, and how they are shown. Used when the page is
// built and again in the visitor's browser, so a release shows up without building it again.

export const REPO = "https://github.com/fsadannn/OxiWG";
const API = "https://api.github.com/repos/fsadannn/OxiWG/releases";

export interface Asset {
  name: string;
  size: number;
  browser_download_url: string;
  digest?: string | null;
}

export interface Release {
  tag_name: string;
  html_url: string;
  draft: boolean;
  prerelease: boolean;
  published_at: string | null;
  assets: Asset[];
}

export interface Product {
  id: string;
  name: string;
  platform: string;
  about: string;
  /** What comes before the version in its tags: the only thing that tells the programs apart. */
  tagPrefix: string;
  guide?: { text: string; url: string };
}

export const PRODUCTS: Product[] = [
  {
    id: "desktop",
    name: "Desktop client",
    platform: "Windows",
    about:
      "The WireGuard client: tray icon, kill switch, DNS protection and live stats. On Linux and macOS, build it from source for now.",
    tagPrefix: "v",
    guide: { text: "How to install and use it", url: `${REPO}#getting-oxiwg` },
  },
  {
    id: "server",
    name: "Server tool",
    platform: "Linux x64",
    about:
      "Manages the devices of a WireGuard server that uses wg-quick, from the command line or a web panel.",
    tagPrefix: "server-v",
    guide: { text: "How to install and use it", url: `${REPO}/blob/main/docs/server.md` },
  },
  {
    id: "android",
    name: "Android app",
    platform: "Android 8 or later, 64-bit",
    about: "The WireGuard client for phones and tablets, as an APK to install by hand.",
    tagPrefix: "android-v",
  },
];

/** Every release, a page of 100 at a time. */
export async function fetchReleases(token?: string): Promise<Release[]> {
  const all: Release[] = [];
  for (let page = 1; ; page++) {
    const response = await fetch(`${API}?per_page=100&page=${page}`, {
      headers: {
        Accept: "application/vnd.github+json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
    const releases: Release[] = await response.json();
    all.push(...releases);
    if (releases.length < 100) return all;
  }
}

function version(product: Product, release: Release): string {
  return release.tag_name.slice(product.tagPrefix.length);
}

/** Newest first; 1.0.0-beta goes before 1.0.0. */
function compareVersions(a: string, b: string): number {
  const [aCore, aPre] = a.split(/-(.*)/);
  const [bCore, bPre] = b.split(/-(.*)/);
  const byCore = bCore.localeCompare(aCore, "en", { numeric: true });
  if (byCore) return byCore;
  if (!aPre || !bPre) return aPre ? 1 : bPre ? -1 : 0;
  return bPre.localeCompare(aPre, "en", { numeric: true });
}

/** A program's published releases with something to download, newest version first. */
export function releasesOf(product: Product, releases: Release[]): Release[] {
  return releases
    .filter(
      (r) =>
        !r.draft &&
        r.assets.length > 0 &&
        r.tag_name.startsWith(product.tagPrefix) &&
        /^\d/.test(version(product, r)),
    )
    .sort((a, b) => compareVersions(version(product, a), version(product, b)));
}

export function assetLabel(name: string): string {
  const label = [
    [/windows.*-setup\.exe$/, "Windows installer"],
    [/windows.*\.zip$/, "Windows, without installing (.zip)"],
    [/macos-arm64/, "macOS, Apple silicon"],
    [/linux-x64/, "Linux x64"],
    [/\.apk$/, "APK"],
  ].find(([pattern]) => (pattern as RegExp).test(name))?.[1] as string | undefined;
  if (!label) return name;
  return name.includes("-usagelog") ? `${label}, with a local usage log` : label;
}

/** The installer first, then in the order GitHub gives them. */
function sortedAssets(release: Release): Asset[] {
  const rank = (a: Asset) => (a.name.endsWith("-setup.exe") ? 0 : 1);
  return [...release.assets].sort((a, b) => rank(a) - rank(b));
}

const escapes: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
const esc = (text: string) => text.replace(/[&<>"']/g, (c) => escapes[c]);

const date = (iso: string | null) =>
  iso
    ? `<time datetime="${esc(iso)}">${new Date(iso).toLocaleDateString("en-GB", {
        day: "numeric",
        month: "short",
        year: "numeric",
        timeZone: "UTC",
      })}</time>`
    : "";

const size = (bytes: number) =>
  bytes < 1e6 ? `${Math.round(bytes / 1e3)} KB` : `${(bytes / 1e6).toFixed(1)} MB`;

const badge = (release: Release) =>
  release.prerelease ? ` <span class="badge">Pre-release</span>` : "";

/** The part of a program's card that depends on its releases, as HTML. */
export function renderReleases(product: Product, all: Release[]): string {
  const [latest, ...older] = releasesOf(product, all);
  if (!latest) return `<p class="none">Not released yet.</p>`;

  const assets = sortedAssets(latest);
  const downloads = assets
    .map(
      (a, i) =>
        `<li><a class="download${i ? "" : " main"}" href="${esc(a.browser_download_url)}">` +
        `<span>${esc(assetLabel(a.name))}</span><small>${size(a.size)}</small></a></li>`,
    )
    .join("");
  const sums = assets
    .filter((a) => a.digest?.startsWith("sha256:"))
    .map((a) => `<dt>${esc(a.name)}</dt><dd>${esc(a.digest!.slice(7))}</dd>`)
    .join("");
  const previous = older
    .map(
      (r) =>
        `<li><a href="${esc(r.html_url)}">${esc(version(product, r))}</a>${badge(r)} ${date(r.published_at)}</li>`,
    )
    .join("");

  return (
    `<p class="version"><strong>${esc(version(product, latest))}</strong>${badge(latest)} ${date(latest.published_at)}` +
    ` <a href="${esc(latest.html_url)}">What's new</a></p>` +
    `<ul class="downloads">${downloads}</ul>` +
    (previous ? `<details><summary>Older versions</summary><ul class="older">${previous}</ul></details>` : "") +
    (sums ? `<details><summary>SHA-256 checksums</summary><dl class="sums">${sums}</dl></details>` : "")
  );
}

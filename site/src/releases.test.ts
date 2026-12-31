import assert from "node:assert/strict";
import { test } from "node:test";
import { assetLabel, PRODUCTS, releasesOf, renderReleases, type Release } from "./releases.ts";

const [desktop, server, android] = PRODUCTS;

const release = (tag_name: string, extra: Partial<Release> = {}): Release => ({
  tag_name,
  html_url: `https://example.com/${tag_name}`,
  draft: false,
  prerelease: false,
  published_at: "2026-01-02T03:04:05Z",
  assets: [{ name: `${tag_name}.zip`, size: 1_500_000, browser_download_url: "https://example.com/f" }],
  ...extra,
});
const tags = (list: Release[]) => list.map((r) => r.tag_name);

test("each program gets only its own tags", () => {
  const all = [release("server-v0.5.0"), release("v0.1.5"), release("android-v0.1.0"), release("vnext")];
  assert.deepEqual(tags(releasesOf(desktop, all)), ["v0.1.5"]);
  assert.deepEqual(tags(releasesOf(server, all)), ["server-v0.5.0"]);
  assert.deepEqual(tags(releasesOf(android, all)), ["android-v0.1.0"]);
});

test("newest version first, whatever order they were published in", () => {
  const all = ["v0.9.0", "v0.10.0-beta.2", "v0.10.0", "v0.10.0-beta.10", "v0.2.1"].map((t) => release(t));
  assert.deepEqual(tags(releasesOf(desktop, all)), [
    "v0.10.0",
    "v0.10.0-beta.10",
    "v0.10.0-beta.2",
    "v0.9.0",
    "v0.2.1",
  ]);
});

test("drafts and releases without files are left out", () => {
  const all = [release("v3.0.0", { draft: true }), release("v2.0.0", { assets: [] }), release("v1.0.0")];
  assert.deepEqual(tags(releasesOf(desktop, all)), ["v1.0.0"]);
});

test("a program without releases says so", () => {
  assert.match(renderReleases(android, [release("v1.0.0")]), /Not released yet/);
});

test("text from GitHub is escaped", () => {
  const html = renderReleases(desktop, [
    release("v1.0.0", {
      assets: [{ name: `<img src=x>"`, size: 1, browser_download_url: `https://e.com/"><script>` }],
    }),
  ]);
  assert.doesNotMatch(html, /<img|<script/);
});

test("file names become readable labels", () => {
  assert.equal(assetLabel("oxiwg-0.1.5-windows-x64-setup.exe"), "Windows installer");
  assert.equal(assetLabel("oxiwg-6a26755-windows-x64.zip"), "Windows, without installing (.zip)");
  assert.equal(assetLabel("oxiwg-server-linux-x64.tar.gz"), "Linux x64");
  assert.equal(assetLabel("something.else"), "something.else");
});

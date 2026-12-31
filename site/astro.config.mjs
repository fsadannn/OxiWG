import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://fsadannn.github.io",
  base: "/OxiWG",
  // The icon and the screenshot come from the rest of the repository.
  vite: { server: { fs: { allow: [".."] } } },
});

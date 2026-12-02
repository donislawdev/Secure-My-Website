import { defineConfig } from "vite";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
const local = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const packageInfo = JSON.parse(readFileSync(local("../../package.json"), "utf8")) as {
  version: string;
};
// The author the executable's file details name, so the About screen says the same.
const windowConfig = JSON.parse(readFileSync(local("src-tauri/tauri.conf.json"), "utf8")) as {
  bundle: { publisher: string };
};
export default defineConfig({
  root: local("./"),
  clearScreen: false,
  define: {
    __APP_VERSION__: JSON.stringify(packageInfo.version),
    __APP_AUTHOR__: JSON.stringify(windowConfig.bundle.publisher),
  },
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    fs: {
      allow: [
        local("./"),
        local("../../resources"),
        local("../../node_modules"),
        // The example report of the social preview.
        local("../../.github/social-preview"),
      ],
    },
  },
  build: { outDir: local("../../dist"), emptyOutDir: true, target: "es2022" },
});

import { defineConfig } from "vite";
import { fileURLToPath } from "node:url";
const local = (path: string) => fileURLToPath(new URL(path, import.meta.url));
export default defineConfig({
  root: local("./"),
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    fs: { allow: [local("./"), local("../../resources"), local("../../node_modules")] },
  },
  build: { outDir: local("../../dist"), emptyOutDir: true, target: "es2022" },
});

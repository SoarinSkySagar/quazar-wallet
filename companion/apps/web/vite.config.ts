import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { execSync } from "node:child_process";

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url));
// the source revision of this build, compared with the device firmware's (Settings, Device check)
const build = (() => {
  try {
    return execSync("git describe --always --dirty --tags", { cwd: r("../../..") }).toString().trim();
  } catch {
    return "unknown";
  }
})();
export default defineConfig({
  plugins: [react()],
  define: { __QUAZAR_BUILD__: JSON.stringify(build) },
  resolve: { alias: { "@quazar/core": r("../../packages/core/src/index.ts"), "@quazar/ui": r("../../packages/ui/src/index.tsx") } },
  server: { host: "127.0.0.1", port: 5173, strictPort: true },
  preview: { host: "127.0.0.1", port: 5173, strictPort: true },
});

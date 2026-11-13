// Build the extension into dist/ (load it in chrome://extensions as "unpacked").
import { build } from "esbuild";
import { cpSync, mkdirSync } from "node:fs";
import { execSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const out = join(here, "dist");
mkdirSync(out, { recursive: true });
// the source revision of this build, compared with the device firmware's (Settings, Device check)
function quazarBuild() {
  try {
    return execSync("git describe --always --dirty --tags", { cwd: root }).toString().trim();
  } catch {
    return "unknown";
  }
}
cpSync(join(here, "public"), out, { recursive: true });
await build({
  entryPoints: ["background.ts", "content.ts", "inpage.ts", "popup.tsx", "approve.tsx"].map((f) => join(here, "src", f)),
  outdir: out,
  bundle: true,
  format: "iife",
  target: "chrome120",
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"', __QUAZAR_BUILD__: JSON.stringify(quazarBuild()) },
  alias: { "@quazar/core": join(root, "packages/core/src/index.ts"), "@quazar/ui": join(root, "packages/ui/src/index.tsx") },
  minify: false,
  logLevel: "info",
});
console.log(`extension built in ${out}`);

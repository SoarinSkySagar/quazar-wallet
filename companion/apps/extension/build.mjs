// Build the extension into dist/ (load it in chrome://extensions as "unpacked").
import { build } from "esbuild";
import { cpSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const out = join(here, "dist");
mkdirSync(out, { recursive: true });
cpSync(join(here, "public"), out, { recursive: true });
await build({
  entryPoints: ["background.ts", "content.ts", "inpage.ts", "popup.tsx", "approve.tsx"].map((f) => join(here, "src", f)),
  outdir: out,
  bundle: true,
  format: "iife",
  target: "chrome120",
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"' },
  alias: { "@quazar/core": join(root, "packages/core/src/index.ts"), "@quazar/ui": join(root, "packages/ui/src/index.tsx") },
  minify: false,
  logLevel: "info",
});
console.log(`extension built in ${out}`);

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The demo dApp: a plain site that talks to whatever wallet announces itself (EIP-6963),
// the way any dApp talks to MetaMask. It shares no code with the wallet.
export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5175, strictPort: true },
  preview: { host: "127.0.0.1", port: 5175, strictPort: true },
});

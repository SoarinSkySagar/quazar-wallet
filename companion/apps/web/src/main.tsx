// Quazar companion web app: the full wallet in a browser tab, talking to the devnet and to the
// Dabao through the local bridge (tools/quazar_display.py). No extension needed.
import React from "react";
import { createRoot } from "react-dom/client";
import { WalletApp, localStore } from "@quazar/ui";

// `?popup` renders the extension popup layout (360 px) for previewing it outside Chrome
const mode = new URLSearchParams(location.search).has("popup") ? "popup" : "web";
createRoot(document.getElementById("root")!).render(<WalletApp store={localStore} mode={mode} />);

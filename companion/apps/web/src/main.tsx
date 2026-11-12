// Quazar companion web app: the full wallet in a browser tab, talking to the devnet and to the
// Dabao through the local bridge (tools/quazar_display.py). No extension needed.
import React from "react";
import { createRoot } from "react-dom/client";
import { WalletApp, localStore } from "@quazar/ui";

createRoot(document.getElementById("root")!).render(<WalletApp store={localStore} mode="web" />);

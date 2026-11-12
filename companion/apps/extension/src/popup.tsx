import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { WalletApp } from "@quazar/ui";
import { broadcast, chromeStore, connectedSites, setConnectedSites } from "./store";

const full = new URLSearchParams(location.search).has("full");

function ConnectedSites() {
  const [sites, setSites] = useState<string[]>([]);
  useEffect(() => {
    connectedSites().then(setSites);
  }, []);
  return (
    <div>
      <label className="qz-label">Connected sites</label>
      {sites.length === 0 && <div className="qz-muted">None</div>}
      <div className="qz-list">
        {sites.map((s) => (
          <div className="qz-item" key={s}>
            <span style={{ flex: 1 }}>{s}</span>
            <button
              className="qz-btn ghost small"
              onClick={async () => {
                const next = sites.filter((x) => x !== s);
                await setConnectedSites(next);
                setSites(next);
                await broadcast("accountsChanged", [], s);
              }}
            >
              Disconnect
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <WalletApp
    store={chromeStore}
    mode={full ? "web" : "popup"}
    headerExtra={
      !full && (
        <button
          className="qz-btn ghost small"
          title="Open in a tab"
          onClick={() => chrome.tabs.create({ url: chrome.runtime.getURL("popup.html?full=1") })}
        >
          ⤢
        </button>
      )
    }
    settingsExtra={<ConnectedSites />}
  />,
);

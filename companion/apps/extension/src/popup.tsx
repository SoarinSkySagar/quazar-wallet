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
      <h2 className="qz-h2">Connected sites</h2>
      <p className="qz-lede">Sites that can see your account address and ask for signatures.</p>
      {sites.length === 0 ? (
        <div className="qz-empty" style={{ paddingTop: 0 }}>No sites connected.</div>
      ) : (
        <div className="qz-list">
          {sites.map((s) => (
            <div className="qz-li" key={s}>
              <span className="qz-li-main qz-mono qz-small">{s}</span>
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
      )}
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
          className="qz-iconbtn"
          title="Open in a tab"
          aria-label="Open in a tab"
          onClick={() => chrome.tabs.create({ url: chrome.runtime.getURL("popup.html?full=1") })}
        >
          ⤢
        </button>
      )
    }
    settingsExtra={<ConnectedSites />}
    onAccountChange={async (address) => {
      // like MetaMask: connected sites see the newly selected account
      for (const site of await connectedSites()) await broadcast("accountsChanged", [address], site);
    }}
  />,
);

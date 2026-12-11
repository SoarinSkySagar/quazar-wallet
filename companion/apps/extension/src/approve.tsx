// Approval window for a dApp request: the user confirms here, then on the Dabao screen.
import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { ApprovalView, deviceStore, recordActivity, selectedAddress, sendCallsOf, short, walletFor, type DappRequest } from "@quazar/ui";
import type { Address, Hex } from "viem";
import { broadcast, chromeStore, connectedSites, setConnectedSites } from "./store";

const id = new URLSearchParams(location.search).get("id") ?? "";

function resolve(result: unknown) {
  return chrome.runtime.sendMessage({ type: "resolveRequest", id, result });
}
function reject(message = "User rejected the request.", code = 4001) {
  return chrome.runtime.sendMessage({ type: "resolveRequest", id, error: { code, message } });
}

function App() {
  const [req, setReq] = useState<DappRequest | null | undefined>(undefined);
  useEffect(() => {
    chrome.runtime.sendMessage({ type: "getRequest", id }, (r) => setReq(r));
  }, []);
  if (req === undefined) return null;
  if (req === null) return <div style={{ padding: 16 }}>This request is no longer pending.</div>;

  const approve = async (progress: (t: string) => void) => {
    const wallet = await walletFor(chromeStore);
    switch (req.method) {
      case "eth_requestAccounts": {
        progress("Reading the account from the device...");
        const addr = await selectedAddress(chromeStore);
        await setConnectedSites([...new Set([...(await connectedSites()), req.origin])]);
        await resolve([addr]);
        await broadcast("accountsChanged", [addr], req.origin);
        break;
      }
      case "eth_sendTransaction": {
        const t = req.params[0] ?? {};
        if (!t.to) throw new Error("contract deployment from a dApp is not supported yet");
        const tx = await wallet.send(
          [{ to: t.to as Address, value: BigInt(t.value ?? 0), data: (t.data ?? t.input ?? "0x") as Hex }],
          progress,
        );
        await recordActivity(await deviceStore(chromeStore), tx, `dApp tx to ${short(t.to, 4)}`, req.origin);
        await resolve(tx.hash);
        break;
      }
      case "wallet_sendCalls": {
        const calls = sendCallsOf(req);
        if (calls.length === 0) throw new Error("no calls to send");
        if (calls.some((c) => !c.to)) throw new Error("contract deployment from a dApp is not supported yet");
        const tx = await wallet.send(calls, progress);
        await recordActivity(
          await deviceStore(chromeStore),
          tx,
          calls.length === 1 ? `dApp tx to ${short(calls[0].to, 4)}` : `dApp batch of ${calls.length} calls`,
          req.origin,
        );
        await resolve({ id: tx.hash });
        break;
      }
      case "personal_sign": {
        progress("Approve the message on the Quazar device screen...");
        await resolve(await wallet.signPersonal(req.params[0] as Hex));
        break;
      }
      case "eth_signTypedData_v4": {
        progress("Approve the typed data on the Quazar device screen...");
        const td = typeof req.params[1] === "string" ? JSON.parse(req.params[1]) : req.params[1];
        await resolve(await wallet.signTypedData(td));
        break;
      }
      default:
        throw new Error(`unsupported ${req.method}`);
    }
    setTimeout(() => window.close(), 600);
    return "Done";
  };

  return (
    <ApprovalView
      request={req}
      onApprove={async (p) => {
        try {
          return await approve(p);
        } catch (e: any) {
          // device rejection or failure: tell the dApp, keep the window so the user sees why
          await reject(e?.message ?? String(e), e?.code === 9 ? 4001 : -32603);
          throw e;
        }
      }}
      onReject={async () => {
        await reject();
        window.close();
      }}
    />
  );
}

createRoot(document.getElementById("root")!).render(<App />);

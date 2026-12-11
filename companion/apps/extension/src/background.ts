// Background service worker: answers provider requests from pages.
//  * read-only calls are proxied to the devnet RPC;
//  * connecting, sending and signing open an approval window (approve.html) where the user
//    confirms, and the Dabao then shows the request and must be approved on its screen.
import { QuazarWallet } from "@quazar/core";
import { loadConfig, selectedAddress, walletFor, type DappRequest } from "@quazar/ui";
import { chromeStore, connectedSites } from "./store";

const PROXIED = new Set([
  "eth_blockNumber", "eth_call", "eth_estimateGas", "eth_gasPrice", "eth_getBalance", "eth_getBlockByHash",
  "eth_getBlockByNumber", "eth_getCode", "eth_getLogs", "eth_getStorageAt", "eth_getTransactionByHash",
  "eth_getTransactionCount", "eth_getTransactionReceipt", "eth_maxPriorityFeePerGas", "eth_feeHistory",
  "eth_syncing", "web3_clientVersion",
]);
const NEEDS_APPROVAL = new Set(["eth_requestAccounts", "eth_sendTransaction", "wallet_sendCalls", "personal_sign", "eth_signTypedData_v4"]);

interface Pending {
  req: DappRequest;
  resolve: (v: any) => void;
  reject: (e: { code: number; message: string }) => void;
  windowId?: number;
}
const pending = new Map<string, Pending>();

class RpcError {
  constructor(readonly code: number, readonly message: string) {}
}

/** The account the user selected in the popup (every account comes from the device's seed). */
async function myAddress(): Promise<string> {
  // the last device the popup or an approval saw: no device round trip for every eth_accounts
  return selectedAddress(chromeStore, false);
}

function openApproval(req: DappRequest): Promise<any> {
  return new Promise((resolve, reject) => {
    const p: Pending = { req, resolve, reject };
    pending.set(req.id, p);
    chrome.windows.create({ url: `approve.html?id=${req.id}`, type: "popup", width: 420, height: 660 }, (w) => {
      p.windowId = w?.id;
    });
  });
}

chrome.windows.onRemoved.addListener((windowId) => {
  for (const [id, p] of pending) {
    if (p.windowId === windowId) {
      pending.delete(id);
      p.reject({ code: 4001, message: "User rejected the request." });
    }
  }
});

async function handle(origin: string, method: string, params: any[]): Promise<any> {
  const cfg = await loadConfig(chromeStore);
  const connected = (await connectedSites()).includes(origin);
  switch (method) {
    case "eth_chainId":
      return `0x${cfg.chainId.toString(16)}`;
    case "net_version":
      return String(cfg.chainId);
    case "eth_accounts":
      return connected ? [await myAddress()] : [];
    case "eth_coinbase":
      return connected ? await myAddress() : null;
    case "wallet_switchEthereumChain": {
      const want = parseInt(params?.[0]?.chainId ?? "0", 16);
      if (want === cfg.chainId) return null;
      throw new RpcError(4902, `Quazar only supports ${cfg.chainName} (chain ${cfg.chainId})`);
    }
    case "wallet_addEthereumChain":
      throw new RpcError(4200, "Quazar is fixed to its devnet");
    // EIP-5792: batches of calls in one transaction (one frame each, one VERIFY frame)
    case "wallet_getCapabilities":
      return { [`0x${cfg.chainId.toString(16)}`]: { atomic: { status: "supported" } } };
    case "wallet_getCallsStatus": {
      const id = String(params?.[0] ?? "");
      const rc = await new QuazarWallet(cfg).rpc<any>("eth_getTransactionReceipt", [id]).catch(() => null);
      const ok = rc && (rc.status === undefined || rc.status === "0x1" || rc.status === 1);
      return {
        version: "2.0.0",
        id,
        chainId: `0x${cfg.chainId.toString(16)}`,
        atomic: true,
        status: !rc ? 100 : ok ? 200 : 500,
        receipts: rc ? [{ logs: rc.logs ?? [], status: ok ? "0x1" : "0x0", blockHash: rc.blockHash, blockNumber: rc.blockNumber, gasUsed: rc.gasUsed, transactionHash: id }] : [],
      };
    }
    case "wallet_requestPermissions":
      await handle(origin, "eth_requestAccounts", []);
      return [{ parentCapability: "eth_accounts" }];
    case "wallet_getPermissions":
      return connected ? [{ parentCapability: "eth_accounts" }] : [];
  }
  if (NEEDS_APPROVAL.has(method)) {
    if (method === "eth_requestAccounts" && connected) return [await myAddress()];
    if (method !== "eth_requestAccounts" && !connected) throw new RpcError(4100, "Connect the site to Quazar first");
    return openApproval({ id: crypto.randomUUID(), origin, method, params });
  }
  if (PROXIED.has(method)) return new QuazarWallet(cfg).rpc(method, params);
  throw new RpcError(4200, `Quazar does not support ${method}`);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "rpc") {
    const origin = sender.origin ?? (sender.url ? new URL(sender.url).origin : "unknown");
    handle(origin, msg.payload.method, Array.isArray(msg.payload.params) ? msg.payload.params : [msg.payload.params])
      .then((result) => sendResponse({ result }))
      .catch((e: any) => sendResponse({ error: { code: e?.code ?? -32603, message: e?.message ?? String(e) } }));
    return true;
  }
  if (msg?.type === "getRequest") {
    sendResponse(pending.get(msg.id)?.req ?? null);
    return false;
  }
  if (msg?.type === "resolveRequest") {
    const p = pending.get(msg.id);
    if (p) {
      pending.delete(msg.id);
      if (msg.error) p.reject(msg.error);
      else p.resolve(msg.result);
    }
    sendResponse(true);
    return false;
  }
  return false;
});

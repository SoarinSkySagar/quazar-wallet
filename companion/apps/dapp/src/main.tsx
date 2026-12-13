// Quazar Notice Board: a demo dApp that uses the Quazar extension the way a site uses MetaMask.
//   * Sign-In with Ethereum (EIP-4361): the message is signed on the device, then checked on chain
//     through the account's ERC-1271 isValidSignature (the signature is a leanSPHINCS one).
//   * Contract calls: eth_sendTransaction to the DemoBoard contract (post a note, bump a counter).
//   * Batched calls (EIP-5792 wallet_sendCalls): several calls, one signature on the device.
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { createPublicClient, encodeFunctionData, hashMessage, http, parseAbi, toHex, parseUnits, type Address, type Hex } from "viem";
import cfg from "../../../packages/core/src/devnet.json";
import "./style.css";

const BOARD = (cfg.contracts as Record<string, string>).demoBoard as Address;
const TUSD = cfg.tokens.find((t) => t.symbol === "tUSD")!;
const boardAbi = parseAbi([
  "function post(string text) returns (uint256)",
  "function bump()",
  "function noteCount() view returns (uint256)",
  "function notes(uint256) view returns (address author, uint64 time, string text)",
  "function bumps(address) view returns (uint256)",
  "function totalBumps() view returns (uint256)",
]);
const tokenAbi = parseAbi(["function mint(address to, uint256 value)", "function balanceOf(address) view returns (uint256)"]);
const erc1271 = parseAbi(["function isValidSignature(bytes32, bytes) view returns (bytes4)"]);
const chain = { id: cfg.chainId, name: "Hegota devnet", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [cfg.rpcUrl] } } } as const;
const client = createPublicClient({ chain, transport: http(cfg.rpcUrl) });

interface Eip6963 { info: { uuid: string; name: string; icon: string }; provider: any }

/** EIP-4361 message, in the exact text format the spec defines. */
function siweMessage(address: string, nonce: string, issuedAt: string): string {
  return [
    `${location.host} wants you to sign in with your Ethereum account:`,
    address,
    "",
    "Sign in to the Quazar Notice Board. No transaction is sent and nothing is spent.",
    "",
    `URI: ${location.origin}`,
    "Version: 1",
    `Chain ID: ${cfg.chainId}`,
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
  ].join("\n");
}
const nonce = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
const short = (a: string) => `${a.slice(0, 8)}…${a.slice(-6)}`;

interface Note { author: string; time: number; text: string }

function App() {
  const [wallets, setWallets] = useState<Eip6963[]>([]);
  const [w, setW] = useState<Eip6963 | null>(null);
  const [account, setAccount] = useState("");
  const [session, setSession] = useState<{ address: string; message: string; valid: boolean } | null>(null);
  const [preview, setPreview] = useState("");
  const [text, setText] = useState("Hello from a post-quantum wallet");
  const [notes, setNotes] = useState<Note[]>([]);
  const [total, setTotal] = useState(0n);
  const [mine, setMine] = useState(0n);
  const [usd, setUsd] = useState(0n);
  const [busy, setBusy] = useState("");
  const [log, setLog] = useState<{ t: string; e?: boolean }[]>([]);
  const add = (t: string, e?: boolean) => setLog((l) => [{ t: `${new Date().toLocaleTimeString()}  ${t}`, e }, ...l].slice(0, 40));

  useEffect(() => {
    const on = (e: any) => setWallets((ws) => (ws.some((x) => x.info.uuid === e.detail.info.uuid) ? ws : [...ws, e.detail]));
    window.addEventListener("eip6963:announceProvider", on);
    window.dispatchEvent(new Event("eip6963:requestProvider"));
    return () => window.removeEventListener("eip6963:announceProvider", on);
  }, []);
  useEffect(() => {
    if (!w && wallets.length === 1) setW(wallets[0]);
  }, [wallets, w]);
  useEffect(() => {
    if (!w) return;
    // the wallet repeats accountsChanged (after connecting, after a signature): the sign-in only ends when the
    // account is really another one, not for the same address again (in any letter case)
    const onAcc = (a: string[]) => {
      const next = a[0] ?? "";
      setAccount(next);
      setSession((s) => (s && next && s.address.toLowerCase() === next.toLowerCase() ? s : null));
    };
    w.provider.on?.("accountsChanged", onAcc);
    w.provider.request({ method: "eth_accounts" }).then(onAcc).catch(() => {});
    return () => w.provider.removeListener?.("accountsChanged", onAcc);
  }, [w]);

  const req = (method: string, params: unknown[] = []) => w!.provider.request({ method, params });

  const refresh = useCallback(async () => {
    const n = Number(await client.readContract({ address: BOARD, abi: boardAbi, functionName: "noteCount" }));
    const ids = Array.from({ length: Math.min(n, 8) }, (_, i) => n - 1 - i);
    const rows = await Promise.all(ids.map((i) => client.readContract({ address: BOARD, abi: boardAbi, functionName: "notes", args: [BigInt(i)] })));
    setNotes(rows.map(([author, time, text]) => ({ author, time: Number(time), text })));
    setTotal(await client.readContract({ address: BOARD, abi: boardAbi, functionName: "totalBumps" }));
    if (account) {
      setMine(await client.readContract({ address: BOARD, abi: boardAbi, functionName: "bumps", args: [account as Address] }));
      setUsd(await client.readContract({ address: TUSD.address as Address, abi: tokenAbi, functionName: "balanceOf", args: [account as Address] }));
    }
  }, [account]);
  useEffect(() => { refresh().catch((e) => add(`could not read the board: ${e.shortMessage ?? e.message}`, true)); }, [refresh]);

  const run = async (label: string, f: () => Promise<void>) => {
    setBusy(label);
    try { add(`${label}…`); await f(); }
    catch (e: any) { add(`${label}: ${e?.code === 4001 ? "rejected" : e?.message ?? e}`, true); }
    finally { setBusy(""); }
  };

  /** Wait for the receipt of a transaction (a frame transaction's hash is a normal tx hash). */
  const mined = async (hash: string) => {
    for (let i = 0; i < 60; i++) {
      const rc: any = await client.request({ method: "eth_getTransactionReceipt", params: [hash as Hex] }).catch(() => null);
      if (rc) return rc.status === "0x1" || rc.status === undefined;
      await new Promise((r) => setTimeout(r, 2000));
    }
    throw new Error("timed out waiting for the transaction");
  };
  const done = async (hash: string) => {
    add(`sent ${short(hash)}, waiting for it to be mined`);
    add((await mined(hash)) ? `mined ${short(hash)}` : `reverted ${short(hash)}`, false);
    await refresh();
  };

  const connect = () => run("connect", async () => {
    const a: string[] = await req("eth_requestAccounts");
    setAccount(a[0]);
  });

  const signIn = () => run("sign in", async () => {
    const msg = siweMessage(account, nonce(), new Date().toISOString());
    setPreview(msg);
    const sig: Hex = await req("personal_sign", [toHex(msg), account]);
    add(`signature: ${(sig.length - 2) / 2} bytes (leanSPHINCS)`);
    const r = await client.readContract({ address: account as Address, abi: erc1271, functionName: "isValidSignature", args: [hashMessage(msg), sig] });
    const valid = r === "0x1626ba7e";
    setSession({ address: account, message: msg, valid });
    add(valid ? "the account's isValidSignature accepted it: signed in" : "isValidSignature rejected the signature", !valid);
  });

  const post = () => run("post note", async () => {
    const data = encodeFunctionData({ abi: boardAbi, functionName: "post", args: [text] });
    await done(await req("eth_sendTransaction", [{ from: account, to: BOARD, data }]));
  });
  const bump = () => run("bump", async () => {
    const data = encodeFunctionData({ abi: boardAbi, functionName: "bump" });
    await done(await req("eth_sendTransaction", [{ from: account, to: BOARD, data }]));
  });
  const mint = () => run("mint tUSD", async () => {
    const data = encodeFunctionData({ abi: tokenAbi, functionName: "mint", args: [account as Address, parseUnits("100", TUSD.decimals)] });
    await done(await req("eth_sendTransaction", [{ from: account, to: TUSD.address, data }]));
  });
  const batch = () => run("batch", async () => {
    const calls = [
      { to: BOARD, data: encodeFunctionData({ abi: boardAbi, functionName: "post", args: [text] }) },
      { to: BOARD, data: encodeFunctionData({ abi: boardAbi, functionName: "bump" }) },
      { to: TUSD.address, data: encodeFunctionData({ abi: tokenAbi, functionName: "mint", args: [account as Address, parseUnits("100", TUSD.decimals)] }) },
    ];
    const r = await req("wallet_sendCalls", [{ version: "2.0.0", from: account, chainId: toHex(cfg.chainId), atomicRequired: true, calls }]);
    await done(typeof r === "string" ? r : r.id);
  });

  const signedIn = !!session?.valid && session.address.toLowerCase() === account.toLowerCase();
  const needs = useMemo(() => (!w ? "wallet" : !account ? "connect" : !signedIn ? "signin" : ""), [w, account, signedIn]);

  return (
    <main>
      <div className="top">
        <div>
          <h1>Quazar Notice Board</h1>
          <p className="lead">A small dApp for trying the wallet: sign in with Ethereum, write to a contract, and send several calls with one signature. Everything is approved on the device.</p>
        </div>
        <div className="wallet">
          {wallets.length === 0 && <span className="muted">No wallet found. Load the Quazar extension and reload.</span>}
          {wallets.length > 1 && !w && wallets.map((x) => <button key={x.info.uuid} className="ghost" onClick={() => setW(x)}>{x.info.name}</button>)}
          {w && <div>{w.info.name}</div>}
          {account ? <div className="addr">{account}</div> : w && <button onClick={connect} disabled={!!busy}>Connect</button>}
        </div>
      </div>

      <section>
        <h2>1. Sign in with Ethereum</h2>
        <p>The site asks your wallet to sign a standard sign-in message (EIP-4361). Read it on the device, approve it, and the site checks the signature on chain with your account contract.</p>
        {preview && <pre className="siwe">{preview}</pre>}
        <div className="row">
          <button onClick={signIn} disabled={!account || !!busy}>{signedIn ? "Sign in again" : "Sign in with Quazar"}</button>
          {session && <span className={`pill ${session.valid ? "ok" : "bad"}`}>{session.valid ? `signed in as ${short(session.address)}` : "signature not valid"}</span>}
          {signedIn && <button className="ghost" onClick={() => { setSession(null); setPreview(""); }}>Sign out</button>}
        </div>
      </section>

      <section>
        <h2>2. Write to a contract</h2>
        <p>Each button is one contract call, sent with <code>eth_sendTransaction</code>. The device shows the decoded call before you approve. {needs && <b>({needs === "signin" ? "Sign in first." : "Connect a wallet first."})</b>}</p>
        <div className="row">
          <input value={text} maxLength={140} onChange={(e) => setText(e.target.value)} aria-label="Note" />
          <button onClick={post} disabled={!signedIn || !!busy || !text}>Post note</button>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="ghost" onClick={bump} disabled={!signedIn || !!busy}>Bump the counter</button>
          <button className="ghost" onClick={mint} disabled={!signedIn || !!busy}>Mint 100 tUSD</button>
        </div>
      </section>

      <section>
        <h2>3. Several calls, one signature</h2>
        <p>Post the note above, bump the counter and mint 100 tUSD in a single transaction (<code>wallet_sendCalls</code>, EIP-5792). The device lists each call on its own page and signs once, with one VERIFY frame.</p>
        <button onClick={batch} disabled={!signedIn || !!busy || !text}>Send all three</button>
      </section>

      <div className="cols">
        <section>
          <h2>Board</h2>
          <p>Read straight from the chain, latest first.</p>
          {notes.length === 0 ? <div className="muted">No notes yet.</div> : (
            <ul className="notes">
              {notes.map((n, i) => (
                <li key={i}>{n.text}<small>{short(n.author)} · {new Date(n.time * 1000).toLocaleTimeString()}</small></li>
              ))}
            </ul>
          )}
        </section>
        <section>
          <h2>Counter</h2>
          <div className="count">{String(total)}</div>
          <p>{account ? `${mine} from you · ${(Number(usd) / 10 ** TUSD.decimals).toLocaleString()} tUSD in your account` : "Connect to see your own numbers."}</p>
          <div className="muted" style={{ fontSize: 13 }}>Board contract<br /><span className="addr" style={{ fontFamily: "ui-monospace,monospace" }}>{BOARD}</span></div>
        </section>
      </div>

      <section>
        <h2>Log</h2>
        <pre className="log">{log.length === 0 ? "Nothing yet." : log.map((l, i) => <div key={i} className={l.e ? "e" : ""}>{l.t}</div>)}</pre>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);

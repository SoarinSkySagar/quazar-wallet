import React, { useCallback, useEffect, useMemo, useState } from "react";
import { formatEther, isAddress, parseEther, type Address, type Hex } from "viem";
import { DEFAULT_CONFIG, QuazarWallet, type Call, type MultisigInfo, type QuazarConfig, type SentTx } from "@quazar/core";
import { CSS } from "./style";

export { CSS };

// ------------------------------------------------------------ persistence

/** Small async key/value store: chrome.storage in the extension, localStorage on the web. */
export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T): Promise<void>;
}

export const localStore: Store = {
  async get(key) {
    const v = localStorage.getItem(`quazar:${key}`);
    return v ? JSON.parse(v) : undefined;
  },
  async set(key, value) {
    localStorage.setItem(`quazar:${key}`, JSON.stringify(value));
  },
};

export interface ActivityItem {
  hash: Hex;
  summary: string;
  time: number;
  success: boolean;
  block: string;
  signMs: number;
  origin?: string;
}

export async function loadConfig(store: Store): Promise<QuazarConfig> {
  const saved = await store.get<Partial<QuazarConfig>>("config");
  return { ...DEFAULT_CONFIG, ...saved, contracts: { ...DEFAULT_CONFIG.contracts, ...(saved?.contracts ?? {}) } };
}

export async function recordActivity(store: Store, tx: SentTx, summary: string, origin?: string) {
  const list = (await store.get<ActivityItem[]>("activity")) ?? [];
  list.unshift({
    hash: tx.hash,
    summary,
    time: Date.now(),
    success: tx.success,
    block: tx.blockNumber.toString(),
    signMs: tx.signMs,
    origin,
  });
  await store.set("activity", list.slice(0, 100));
}

// ------------------------------------------------------------ helpers

export const short = (a: string, n = 6) => (a.length > 2 * n + 2 ? `${a.slice(0, n + 2)}...${a.slice(-n)}` : a);
export const eth = (wei: bigint, digits = 4) => {
  const s = formatEther(wei);
  const [i, f = ""] = s.split(".");
  return f ? `${i}.${f.slice(0, digits)}` : i;
};

type Status = { kind: "info" | "ok" | "err"; text: string } | null;

function StatusLine({ s }: { s: Status }) {
  if (!s) return null;
  return <div className={`qz-status ${s.kind === "err" ? "err" : s.kind === "ok" ? "ok" : ""}`}>{s.text}</div>;
}

function useTask() {
  const [status, setStatus] = useState<Status>(null);
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (fn: (progress: (t: string) => void) => Promise<string | void>) => {
    setBusy(true);
    setStatus({ kind: "info", text: "Working..." });
    try {
      const done = await fn((t) => setStatus({ kind: "info", text: t }));
      setStatus(done ? { kind: "ok", text: done } : null);
    } catch (e: any) {
      setStatus({ kind: "err", text: e?.message ?? String(e) });
    } finally {
      setBusy(false);
    }
  }, []);
  return { status, busy, run, setStatus };
}

function TxLink({ cfg, hash }: { cfg: QuazarConfig; hash: string }) {
  return (
    <a href={`${cfg.explorerUrl}/tx/${hash}`} target="_blank" rel="noreferrer">
      {short(hash, 5)}
    </a>
  );
}

// ------------------------------------------------------------ account / home

interface AccountView {
  address?: Address;
  deployed?: boolean;
  balance?: bigint;
  device?: { used: number; remaining: number } | null;
  error?: string;
}

function useAccount(wallet: QuazarWallet, tick: number): AccountView {
  const [v, setV] = useState<AccountView>({});
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const st = await wallet.accountState();
        const device = await wallet.deviceStatus().catch(() => null);
        if (live) setV({ address: st.address, deployed: st.deployed, balance: st.balance, device });
      } catch (e: any) {
        if (live) setV({ error: e?.message ?? String(e) });
      }
    })();
    return () => {
      live = false;
    };
  }, [wallet, tick]);
  return v;
}

function Home({ wallet, acct, refresh }: { wallet: QuazarWallet; acct: AccountView; refresh: () => void }) {
  const { status, busy, run } = useTask();
  const [copied, setCopied] = useState(false);
  if (acct.error)
    return (
      <div className="qz-card">
        <div className="qz-status err">{acct.error}</div>
        <div className="qz-muted">
          Connect the Dabao, start <code>tools/quazar_display.py</code>, and check Settings (bridge and RPC URLs).
        </div>
        <button className="qz-btn ghost" onClick={refresh}>Retry</button>
      </div>
    );
  if (!acct.address) return <div className="qz-muted">Loading the device account...</div>;
  return (
    <>
      <div className="qz-card">
        <div className="qz-muted">Quazar account (post-quantum, SPHINCS- C12)</div>
        <div className="qz-big">{acct.balance !== undefined ? eth(acct.balance) : "..."} ETH</div>
        <div className="qz-row">
          <span className="qz-addr grow">{acct.address}</span>
          <button
            className="qz-btn ghost small"
            onClick={() => {
              navigator.clipboard?.writeText(acct.address!);
              setCopied(true);
              setTimeout(() => setCopied(false), 1200);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <div className="qz-row qz-muted">
          <span className="qz-pill">{acct.deployed ? "deployed" : "not deployed"}</span>
          {acct.device ? (
            <span className="qz-pill">{acct.device.remaining} signatures left on this key</span>
          ) : (
            <span className="qz-pill bad">device not reachable</span>
          )}
          <span className="qz-pq">EIP-8141 frame account</span>
        </div>
      </div>
      <div className="qz-card">
        <div className="qz-muted">Devnet tools</div>
        <div className="qz-row">
          {!acct.deployed && (
            <button
              className="qz-btn"
              disabled={busy}
              onClick={() =>
                run(async (p) => {
                  p("Deploying the account (paid by the devnet faucet)...");
                  await wallet.deployAccount();
                  refresh();
                  return "Account deployed";
                })
              }
            >
              Deploy account
            </button>
          )}
          <button
            className="qz-btn ghost"
            disabled={busy}
            onClick={() =>
              run(async (p) => {
                p("Requesting 1 ETH from the devnet faucet...");
                await wallet.faucetFund(acct.address!, "1");
                refresh();
                return "Received 1 ETH";
              })
            }
          >
            Faucet: +1 ETH
          </button>
          <button className="qz-btn ghost" disabled={busy} onClick={refresh}>Refresh</button>
        </div>
        <StatusLine s={status} />
      </div>
    </>
  );
}

// ------------------------------------------------------------ send

function Send({ wallet, store, refresh }: { wallet: QuazarWallet; store: Store; refresh: () => void }) {
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("0.01");
  const [data, setData] = useState("");
  const { status, busy, run } = useTask();
  const valid = isAddress(to) && /^\d*\.?\d+$/.test(amount || "0");
  return (
    <div className="qz-card">
      <div>
        <label className="qz-label">To</label>
        <input className="qz-input" placeholder="0x..." value={to} onChange={(e) => setTo(e.target.value.trim())} />
      </div>
      <div>
        <label className="qz-label">Amount (ETH)</label>
        <input className="qz-input" value={amount} onChange={(e) => setAmount(e.target.value.trim())} />
      </div>
      <div>
        <label className="qz-label">Data (optional, hex calldata)</label>
        <textarea className="qz-textarea" placeholder="0x" value={data} onChange={(e) => setData(e.target.value.trim())} />
      </div>
      <button
        className="qz-btn"
        disabled={!valid || busy}
        onClick={() =>
          run(async (p) => {
            const call: Call = { to: to as Address, value: parseEther(amount || "0"), data: (data || "0x") as Hex };
            const tx = await wallet.send([call], p);
            await recordActivity(store, tx, `Send ${amount} ETH to ${short(to, 4)}`);
            refresh();
            return `${tx.success ? "Confirmed" : "Mined with a failed frame"} in block ${tx.blockNumber} (${tx.hash.slice(0, 12)}...)`;
          })
        }
      >
        Review on device
      </button>
      <div className="qz-muted">The Dabao shows the recipient, amount and fee; approve there to sign.</div>
      <StatusLine s={status} />
    </div>
  );
}

// ------------------------------------------------------------ activity

function Activity({ store, cfg, tick }: { store: Store; cfg: QuazarConfig; tick: number }) {
  const [items, setItems] = useState<ActivityItem[]>([]);
  useEffect(() => {
    store.get<ActivityItem[]>("activity").then((v) => setItems(v ?? []));
  }, [store, tick]);
  if (!items.length) return <div className="qz-muted">No transactions yet.</div>;
  return (
    <div className="qz-list">
      {items.map((a) => (
        <div className="qz-item" key={a.hash}>
          <span className={`qz-pill ${a.success ? "ok" : "bad"}`}>{a.success ? "ok" : "failed"}</span>
          <div className="grow" style={{ flex: 1 }}>
            <div>{a.summary}</div>
            <div className="qz-muted">
              block {a.block} · signed in {(a.signMs / 1000).toFixed(1)} s on the device
              {a.origin ? ` · ${a.origin}` : ""} · {new Date(a.time).toLocaleString()}
            </div>
          </div>
          <TxLink cfg={cfg} hash={a.hash} />
        </div>
      ))}
    </div>
  );
}

// ------------------------------------------------------------ multisig

function Multisig({ wallet, store, me, refresh }: { wallet: QuazarWallet; store: Store; me?: Address; refresh: () => void }) {
  const [list, setList] = useState<Address[]>([]);
  const [sel, setSel] = useState<Address | null>(null);
  const [info, setInfo] = useState<MultisigInfo | null>(null);
  const [owners, setOwners] = useState("");
  const [threshold, setThreshold] = useState("2");
  const [importAddr, setImportAddr] = useState("");
  const [pTo, setPTo] = useState("");
  const [pAmount, setPAmount] = useState("0.01");
  const [pData, setPData] = useState("");
  const { status, busy, run } = useTask();

  useEffect(() => {
    store.get<Address[]>("multisigs").then((v) => setList(v ?? []));
  }, [store]);
  const save = async (l: Address[]) => {
    setList(l);
    await store.set("multisigs", l);
  };
  const load = useCallback(async (a: Address) => {
    setSel(a);
    setInfo(null);
    try {
      setInfo(await wallet.multisigInfo(a));
    } catch (e: any) {
      setInfo(null);
    }
  }, [wallet]);

  const act = (label: string, call: Call) =>
    run(async (p) => {
      const tx = await wallet.send([call], p);
      await recordActivity(store, tx, label);
      if (sel) await load(sel);
      refresh();
      return `${label}: ${tx.success ? "confirmed" : "failed"} in block ${tx.blockNumber}`;
    });

  return (
    <>
      <div className="qz-card">
        <div className="qz-muted">Your multisig wallets</div>
        {list.length === 0 && <div className="qz-muted">None yet: create one or import an address.</div>}
        <div className="qz-list">
          {list.map((a) => (
            <div className="qz-item" key={a}>
              <span className="qz-addr" style={{ flex: 1 }}>{a}</span>
              <button className="qz-btn ghost small" onClick={() => load(a)}>Open</button>
            </div>
          ))}
        </div>
        <div className="qz-row">
          <input className="qz-input grow" placeholder="import multisig 0x..." value={importAddr} onChange={(e) => setImportAddr(e.target.value.trim())} />
          <button className="qz-btn ghost small" disabled={!isAddress(importAddr)} onClick={() => save([...new Set([...list, importAddr as Address])])}>
            Import
          </button>
        </div>
      </div>

      <div className="qz-card">
        <div className="qz-muted">Create a multisig (your Quazar account is an owner)</div>
        <label className="qz-label">Other owners (one address per line)</label>
        <textarea className="qz-textarea" value={owners} onChange={(e) => setOwners(e.target.value)} placeholder="0x...&#10;0x..." />
        <div className="qz-row">
          <label className="qz-label">Threshold</label>
          <input className="qz-input" style={{ width: 80 }} value={threshold} onChange={(e) => setThreshold(e.target.value.trim())} />
          <button
            className="qz-btn"
            disabled={busy || !me}
            onClick={() =>
              run(async (p) => {
                const others = owners.split(/\s+/).filter(Boolean);
                if (!others.every((o) => isAddress(o))) throw new Error("an owner address is invalid");
                const all = [me!, ...others.filter((o) => o.toLowerCase() !== me!.toLowerCase())] as Address[];
                const t = Number(threshold);
                if (!(t >= 1 && t <= all.length)) throw new Error(`threshold must be 1..${all.length}`);
                const { address, tx } = await wallet.createMultisig(all, t);
                await recordActivity(store, tx, `Create ${t}-of-${all.length} multisig ${short(address, 4)}`);
                if (!tx.success) throw new Error(`the create frame failed in block ${tx.blockNumber} (${tx.hash.slice(0, 12)}...)`);
                await save([...new Set([...list, address])]);
                await load(address);
                return `Multisig ${short(address)} created in block ${tx.blockNumber}`;
              })
            }
          >
            Create on device
          </button>
        </div>
      </div>

      {sel && (
        <div className="qz-card">
          <div className="qz-row">
            <div className="grow">
              <div className="qz-muted">Multisig</div>
              <div className="qz-addr">{sel}</div>
            </div>
            <button className="qz-btn ghost small" onClick={() => load(sel)}>Reload</button>
          </div>
          {!info ? (
            <div className="qz-muted">Loading...</div>
          ) : (
            <>
              <div className="qz-kv">
                <span>Balance</span>
                <span>{eth(info.balance)} ETH</span>
                <span>Threshold</span>
                <span>
                  {info.threshold} of {info.owners.length}
                </span>
                <span>Owners</span>
                <span>
                  {info.owners.map((o) => (
                    <div className="qz-addr" key={o}>
                      {o}
                      {me && o.toLowerCase() === me.toLowerCase() ? "  (you)" : ""}
                    </div>
                  ))}
                </span>
              </div>
              <div className="qz-muted">Proposals</div>
              {info.proposals.length === 0 && <div className="qz-muted">No proposals yet.</div>}
              <div className="qz-list">
                {info.proposals.map((p) => (
                  <div className="qz-item" key={p.id} style={{ alignItems: "flex-start" }}>
                    <span className="qz-pill">#{p.id}</span>
                    <div style={{ flex: 1 }}>
                      <div>
                        {eth(p.value)} ETH to <span className="qz-addr">{short(p.to, 4)}</span>
                        {p.data !== "0x" ? ` · call ${p.data.slice(0, 10)}` : ""}
                      </div>
                      <div className="qz-muted">
                        {p.approvals}/{info.threshold} approvals · {p.executed ? "executed" : "pending"}
                        {p.approvedByMe ? " · you approved" : ""}
                      </div>
                    </div>
                    {!p.executed && (
                      <div className="qz-row">
                        {!p.approvedByMe && (
                          <button className="qz-btn ok small" disabled={busy} onClick={() => act(`Approve multisig proposal #${p.id}`, wallet.multisigCall(sel, "approve", [BigInt(p.id)]))}>
                            Approve
                          </button>
                        )}
                        {p.approvedByMe && (
                          <button className="qz-btn ghost small" disabled={busy} onClick={() => act(`Revoke multisig approval #${p.id}`, wallet.multisigCall(sel, "revoke", [BigInt(p.id)]))}>
                            Revoke
                          </button>
                        )}
                        {p.approvals >= info.threshold && (
                          <button className="qz-btn small" disabled={busy} onClick={() => act(`Execute multisig proposal #${p.id}`, wallet.multisigCall(sel, "execute", [BigInt(p.id)]))}>
                            Execute
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <div className="qz-muted">New proposal</div>
              <input className="qz-input" placeholder="to 0x..." value={pTo} onChange={(e) => setPTo(e.target.value.trim())} />
              <div className="qz-row">
                <input className="qz-input grow" placeholder="ETH" value={pAmount} onChange={(e) => setPAmount(e.target.value.trim())} />
                <input className="qz-input grow" placeholder="data 0x (optional)" value={pData} onChange={(e) => setPData(e.target.value.trim())} />
              </div>
              <button
                className="qz-btn"
                disabled={busy || !isAddress(pTo)}
                onClick={() =>
                  act(
                    `Propose ${pAmount} ETH to ${short(pTo, 4)} from multisig`,
                    wallet.multisigCall(sel, "propose", [pTo as Address, parseEther(pAmount || "0"), (pData || "0x") as Hex]),
                  )
                }
              >
                Propose (counts as your approval)
              </button>
              <button
                className="qz-btn ghost"
                disabled={busy}
                onClick={() =>
                  run(async (p) => {
                    p("Funding the multisig with 1 ETH from the devnet faucet...");
                    await wallet.faucetFund(sel, "1");
                    await load(sel);
                    return "Multisig funded with 1 ETH";
                  })
                }
              >
                Faucet: fund multisig +1 ETH
              </button>
            </>
          )}
        </div>
      )}
      <StatusLine s={status} />
    </>
  );
}

// ------------------------------------------------------------ settings

function Settings({ cfg, onSave, extra }: { cfg: QuazarConfig; onSave: (c: QuazarConfig) => void; extra?: React.ReactNode }) {
  const [c, setC] = useState(cfg);
  const field = (label: string, value: string, set: (v: string) => void) => (
    <div>
      <label className="qz-label">{label}</label>
      <input className="qz-input" value={value} onChange={(e) => set(e.target.value.trim())} />
    </div>
  );
  return (
    <div className="qz-card">
      {field("Devnet RPC URL", c.rpcUrl, (v) => setC({ ...c, rpcUrl: v }))}
      {field("Explorer (Dora) URL", c.explorerUrl, (v) => setC({ ...c, explorerUrl: v }))}
      {field("Quazar bridge URL", c.bridgeUrl, (v) => setC({ ...c, bridgeUrl: v }))}
      {field("Chain ID", String(c.chainId), (v) => setC({ ...c, chainId: Number(v) || c.chainId }))}
      {field("Account factory", c.contracts.accountFactory, (v) => setC({ ...c, contracts: { ...c.contracts, accountFactory: v as Address } }))}
      {field("Multisig factory", c.contracts.multisigFactory, (v) => setC({ ...c, contracts: { ...c.contracts, multisigFactory: v as Address } }))}
      <div>
        <label className="qz-label">Keccak engine on the device</label>
        <select className="qz-select" value={c.engine} onChange={(e) => setC({ ...c, engine: Number(e.target.value) })}>
          <option value={2}>combohash engine + CPU (fastest, ~4 s)</option>
          <option value={1}>combohash engine only</option>
          <option value={0}>CPU only</option>
        </select>
      </div>
      <button className="qz-btn" onClick={() => onSave(c)}>Save</button>
      {extra}
    </div>
  );
}

// ------------------------------------------------------------ the app

export type Tab = "home" | "send" | "activity" | "multisig" | "settings";

export function WalletApp({
  store,
  mode,
  headerExtra,
  settingsExtra,
}: {
  store: Store;
  mode: "popup" | "web";
  headerExtra?: React.ReactNode;
  settingsExtra?: React.ReactNode;
}) {
  const [cfg, setCfg] = useState<QuazarConfig | null>(null);
  const [tab, setTab] = useState<Tab>("home");
  const [tick, setTick] = useState(0);
  useEffect(() => {
    loadConfig(store).then(setCfg);
  }, [store]);
  const wallet = useMemo(() => (cfg ? new QuazarWallet(cfg) : null), [cfg]);
  const refresh = useCallback(() => setTick((t) => t + 1), []);
  const acct = useAccount(wallet ?? new QuazarWallet(DEFAULT_CONFIG), tick);
  if (!cfg || !wallet) return null;
  const tabs: [Tab, string][] = [
    ["home", "Account"],
    ["send", "Send"],
    ["activity", "Activity"],
    ["multisig", "Multisig"],
    ["settings", "Settings"],
  ];
  return (
    <div className={`qz ${mode === "popup" ? "qz-popup" : "qz-web"}`}>
      <style>{CSS}</style>
      <div className="qz-header">
        <div className="qz-logo">Q</div>
        <div>
          <div className="qz-title">Quazar</div>
          <div className="qz-muted">post-quantum hardware wallet</div>
        </div>
        <span className="qz-chip">
          <span className={`qz-dot ${acct.device ? "ok" : ""}`} />
          {cfg.chainName}
        </span>
        {headerExtra}
      </div>
      <div className="qz-tabs">
        {tabs.map(([t, label]) => (
          <button key={t} className={`qz-tab ${tab === t ? "on" : ""}`} onClick={() => setTab(t)}>
            {label}
          </button>
        ))}
      </div>
      <div className="qz-body">
        {tab === "home" && <Home wallet={wallet} acct={acct} refresh={refresh} />}
        {tab === "send" && <Send wallet={wallet} store={store} refresh={refresh} />}
        {tab === "activity" && <Activity store={store} cfg={cfg} tick={tick} />}
        {tab === "multisig" && <Multisig wallet={wallet} store={store} me={acct.address} refresh={refresh} />}
        {tab === "settings" && (
          <Settings
            cfg={cfg}
            extra={settingsExtra}
            onSave={async (c) => {
              await store.set("config", c);
              setCfg(c);
              refresh();
            }}
          />
        )}
      </div>
    </div>
  );
}

// ------------------------------------------------------------ dApp request approval (extension)

export interface DappRequest {
  id: string;
  origin: string;
  method: string;
  params: any[];
}

export function describeRequest(r: DappRequest): { title: string; rows: [string, string][] } {
  switch (r.method) {
    case "eth_requestAccounts":
      return { title: "Connect to this site?", rows: [["Site", r.origin], ["Shares", "your Quazar account address"]] };
    case "eth_sendTransaction": {
      const t = r.params?.[0] ?? {};
      return {
        title: "Send transaction",
        rows: [
          ["Site", r.origin],
          ["To", t.to ?? "(contract deployment: not supported)"],
          ["Value", `${eth(BigInt(t.value ?? 0))} ETH`],
          ["Data", t.data && t.data !== "0x" ? `${t.data.slice(0, 10)}... (${(t.data.length - 2) / 2} bytes)` : "none"],
        ],
      };
    }
    case "personal_sign": {
      const m: string = r.params?.[0] ?? "";
      let text = m;
      try {
        if (m.startsWith("0x")) text = new TextDecoder().decode(Uint8Array.from((m.slice(2).match(/../g) ?? []).map((b) => parseInt(b, 16))));
      } catch {}
      return { title: "Sign message", rows: [["Site", r.origin], ["Message", text]] };
    }
    case "eth_signTypedData_v4": {
      let td: any = r.params?.[1];
      try {
        td = typeof td === "string" ? JSON.parse(td) : td;
      } catch {}
      return {
        title: "Sign typed data (EIP-712)",
        rows: [
          ["Site", r.origin],
          ["Domain", td?.domain?.name ?? "?"],
          ["Type", td?.primaryType ?? "?"],
          ["Message", JSON.stringify(td?.message ?? {}, null, 1).slice(0, 400)],
        ],
      };
    }
    default:
      return { title: r.method, rows: [["Site", r.origin]] };
  }
}

export function ApprovalView({
  request,
  onApprove,
  onReject,
}: {
  request: DappRequest;
  onApprove: (progress: (t: string) => void) => Promise<string | void>;
  onReject: () => void;
}) {
  const d = describeRequest(request);
  const { status, busy, run } = useTask();
  const needsDevice = request.method !== "eth_requestAccounts";
  return (
    <div className="qz qz-popup">
      <style>{CSS}</style>
      <div className="qz-header">
        <div className="qz-logo">Q</div>
        <div className="qz-title">{d.title}</div>
      </div>
      <div className="qz-body">
        <div className="qz-card">
          <div className="qz-kv">
            {d.rows.map(([k, v]) => (
              <React.Fragment key={k}>
                <span>{k}</span>
                <span style={{ wordBreak: "break-all", whiteSpace: "pre-wrap" }}>{v}</span>
              </React.Fragment>
            ))}
          </div>
        </div>
        {needsDevice && (
          <div className="qz-muted">After you continue, review and approve on the Quazar device screen. Nothing is signed without it.</div>
        )}
        <div className="qz-row">
          <button className="qz-btn ghost grow" disabled={busy} onClick={onReject}>
            Reject
          </button>
          <button className="qz-btn grow" disabled={busy} onClick={() => run(onApprove)}>
            {needsDevice ? "Continue on device" : "Connect"}
          </button>
        </div>
        <StatusLine s={status} />
      </div>
    </div>
  );
}

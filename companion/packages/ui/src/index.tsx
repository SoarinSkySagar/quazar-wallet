import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { formatEther, formatUnits, isAddress, parseEther, parseUnits, toFunctionSelector, type Address, type Hex } from "viem";
import {
  DEFAULT_CONFIG,
  MAX_ACCOUNTS,
  MAX_GENERATIONS,
  QuazarWallet,
  WAIT_STOPPED,
  decodeSponsorRequest,
  sponsoredTxHash,
  type ChainTx,
  type Progress,
  encodeSponsorRequest,
  type Call,
  type SponsorRequest,
  type KeyStatus,
  type DeviceSecurity,
  type MultisigInfo,
  type QuazarConfig,
  type SentTx,
  type TokenInfo,
} from "@quazar/core";
import { CSS } from "./style";

declare const __QUAZAR_BUILD__: string | undefined;
/** The source revision this app was built from (set by the web and extension builds). */
const APP_BUILD = typeof __QUAZAR_BUILD__ === "string" ? __QUAZAR_BUILD__ : "unknown";

export { CSS };

// ------------------------------------------------------------ persistence

/** Small async key/value store: chrome.storage in the extension, localStorage on the web. */
export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T): Promise<void>;
  /** Remove everything this app saved except the `keep` keys (reset the app). */
  clear?(keep: string[]): Promise<void>;
}

export const localStore: Store = {
  async get(key) {
    const v = localStorage.getItem(`quazar:${key}`);
    return v ? JSON.parse(v) : undefined;
  },
  async set(key, value) {
    localStorage.setItem(`quazar:${key}`, JSON.stringify(value));
  },
  async clear(keep) {
    for (const k of Object.keys(localStorage)) {
      if (k.startsWith("quazar:") && !keep.includes(k.slice(7))) localStorage.removeItem(k);
    }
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
  /** Account index that signed it (older entries: account 0). */
  account?: number;
  /** Who paid the gas, when it was not this account (its tx was sponsored). */
  paidBy?: Address;
  /** Whose tx this account paid the gas for (it was the sponsor). */
  paidFor?: Address;
}

/** The addresses and RPC of this build's devnet (devnet.json): what a saved config is tied to. */
const buildStamp = () => JSON.stringify([DEFAULT_CONFIG.rpcUrl, DEFAULT_CONFIG.contracts]);

export async function loadConfig(store: Store): Promise<QuazarConfig> {
  let saved = await store.get<Partial<QuazarConfig> & { build?: string }>("config");
  // a saved config belongs to the devnet build it was saved under: after a redeploy or a devnet
  // restart (new addresses, new RPC port) it would point at contracts and a chain that are gone
  if (saved && saved.build !== buildStamp()) saved = undefined;
  // the listed tokens always come from the build (a saved config could name another devnet's)
  return { ...DEFAULT_CONFIG, ...saved, contracts: { ...DEFAULT_CONFIG.contracts, ...(saved?.contracts ?? {}) }, tokens: DEFAULT_CONFIG.tokens };
}

export async function recordActivity(
  store: Store,
  tx: SentTx,
  summary: string,
  origin?: string,
  gas?: { paidBy?: Address; paidFor?: Address },
) {
  await addActivity(store, [
    {
      hash: tx.hash,
      summary,
      time: Date.now(),
      success: tx.success,
      block: tx.blockNumber.toString(),
      signMs: tx.signMs,
      origin,
      account: tx.account,
      ...gas,
    },
  ]);
}

/** Add entries (newest first); an entry already there for the same tx and account is kept. */
async function addActivity(store: Store, items: ActivityItem[]) {
  const list = (await store.get<ActivityItem[]>("activity")) ?? [];
  const key = (a: ActivityItem) => `${a.hash.toLowerCase()}:${a.account ?? 0}`;
  const seen = new Set(list.map(key));
  const fresh = items.filter((a) => !seen.has(key(a)) && (seen.add(key(a)), true));
  if (!fresh.length) return;
  const all = [...fresh, ...list].sort((a, b) => Number(BigInt(b.block) - BigInt(a.block)) || b.time - a.time);
  await store.set("activity", all.slice(0, 200));
}

/** Sponsored requests this device signed as the sender, by the hash the sponsored tx will have
 *  (to name it in Activity once a sponsor sends it). */
interface SponsoredOut {
  hash: Hex;
  summary: string;
  account: number;
  sponsor: Address;
}

async function rememberSponsored(store: Store, o: SponsoredOut) {
  const list = (await store.get<SponsoredOut[]>("sponsorOutbox")) ?? [];
  await store.set("sponsorOutbox", [o, ...list.filter((x) => x.hash !== o.hash)].slice(0, 50));
}

const RECORD_SPONSOR = toFunctionSelector("recordSponsor(bytes32)");
const TOKEN_TRANSFER = "0xa9059cbb";

/** A tx found on chain, in words (no summary was recorded for it here). */
function describeCalls(calls: ChainTx["calls"], name: (a: string) => string): string {
  const one = (c: ChainTx["calls"][number]) => {
    if (c.data.startsWith(RECORD_SPONSOR)) return `Approve paying the gas for ${name(c.to ?? "")}`;
    if (c.data.startsWith(TOKEN_TRANSFER) && c.data.length >= 138) return `Token transfer to ${name(`0x${c.data.slice(34, 74)}`)}`;
    if (c.data === "0x" || c.data === "0x0") return `Send ${eth(c.value)} ETH to ${name(c.to ?? "")}`;
    return `Call ${name(c.to ?? "")}${c.value ? ` with ${eth(c.value)} ETH` : ""}`;
  };
  if (!calls.length) return "Transaction";
  return calls.length === 1 ? one(calls[0]) : `${one(calls[0])} and ${calls.length - 1} more`;
}

/** Bring Activity up to date with the chain: every frame tx sent or paid for by one of the device's accounts, also
 *  the ones this app did not see finish (a sponsored tx the sponsor sent, a tx it stopped waiting for, the extension). */
async function syncActivity(store: Store, wallet: QuazarWallet, accounts: AccountEntry[]) {
  if (!accounts.length) return;
  const head = await wallet.chainHead();
  const st = await store.get<{ genesis: string; block: string }>("activityScan");
  // a restarted devnet starts again from block 0; the first scan looks back at most 5,000 blocks
  let from = st && st.genesis === head.genesis ? BigInt(st.block) + 1n : head.number > 5000n ? head.number - 5000n : 0n;
  if (from > head.number + 1n) from = 0n;
  const to = from + 2000n < head.number ? from + 2000n : head.number;
  if (from > to) return;
  const txs = await wallet.scanFrameTxs(from, to, accounts.map((a) => a.address));
  const own = new Map(accounts.map((a) => [a.address.toLowerCase(), a.index]));
  const name = (a: string) => (own.has(a.toLowerCase()) ? accountName(own.get(a.toLowerCase())!) : short(a, 4));
  const outbox = (await store.get<SponsoredOut[]>("sponsorOutbox")) ?? [];
  const items: ActivityItem[] = [];
  for (const t of txs) {
    const sponsored = t.payer.toLowerCase() !== t.from.toLowerCase();
    const known = outbox.find((o) => o.hash.toLowerCase() === t.hash.toLowerCase())?.summary;
    const what = known ?? describeCalls(t.calls, name);
    const base = { hash: t.hash, time: t.time || Date.now(), success: t.success, block: t.blockNumber.toString(), signMs: 0 };
    const sender = own.get(t.from.toLowerCase());
    if (sender !== undefined) items.push({ ...base, account: sender, summary: what, ...(sponsored ? { paidBy: t.payer } : {}) });
    const payer = own.get(t.payer.toLowerCase());
    if (sponsored && payer !== undefined) items.push({ ...base, account: payer, summary: `Paid gas for ${name(t.from)}: ${what}`, paidFor: t.from });
  }
  await addActivity(store, items);
  await store.set("activityScan", { genesis: head.genesis, block: to.toString() });
}

// ------------------------------------------------------------ accounts (all from the device's one seed)

/** An account the user added: index on the device and its (CREATE2) account address. */
export interface AccountEntry {
  index: number;
  address: Address;
}

export const accountName = (index: number) => `Account ${index + 1}`;

/** Device-specific data (accounts, activity, multisig lists) lives under the connected device's
 *  id (its first public key and the account factory), so the board and the emulator, two
 *  boards, or two contract deployments never mix. */
function scoped(base: Store, id: string): Store & { id: string } {
  return {
    id,
    get: (key) => base.get(`device:${id}:${key}`),
    set: (key, value) => base.set(`device:${id}:${key}`, value),
  };
}

/** The store for the connected device (checks which device it is when `cfg` is given; falls
 *  back to the last device seen when it can't be reached). */
export async function deviceStore(base: Store, cfg?: QuazarConfig): Promise<Store & { id?: string }> {
  let id = await base.get<string>("deviceId");
  if (cfg) {
    try {
      const k = await new QuazarWallet(cfg, 0).deviceKey();
      // device key + account factory: addresses depend on both, so a new factory starts fresh
      const now = `${k.pkSeed.slice(2, 18)}-${cfg.contracts.accountFactory.slice(2, 10).toLowerCase()}`;
      if (now !== id) {
        // another device, or another wallet on it (restored, erased, passphrase): say so once
        if (id) await base.set("deviceChanged", true);
        id = now;
        await base.set("deviceId", id);
      }
    } catch {
      // device not reachable: keep the last one
    }
  }
  return id ? scoped(base, id) : base;
}

export async function loadAccounts(store: Store): Promise<{ list: AccountEntry[]; selected: number }> {
  const list = (await store.get<AccountEntry[]>("accounts")) ?? [];
  const selected = (await store.get<number>("selectedAccount")) ?? 0;
  return { list, selected: list.some((a) => a.index === selected) ? selected : (list[0]?.index ?? 0) };
}

/** The wallet for the selected account of the connected device (`base`: the app's store). */
export async function walletFor(base: Store): Promise<QuazarWallet> {
  const cfg = await loadConfig(base);
  const { selected } = await loadAccounts(await deviceStore(base, cfg));
  return new QuazarWallet(cfg, selected);
}

/** Address of the selected account; asks the device (and remembers it) the first time.
 *  `verify`: check which device is connected (false: the last one seen, no device call). */
export async function selectedAddress(base: Store, verify = true): Promise<Address> {
  const cfg = await loadConfig(base);
  const store = await deviceStore(base, verify ? cfg : undefined);
  const { list, selected } = await loadAccounts(store);
  const known = list.find((a) => a.index === selected);
  if (known) return known.address;
  const address = await new QuazarWallet(cfg, selected).accountAddress();
  await store.set("accounts", [...list, { index: selected, address }].sort((a, b) => a.index - b.index));
  return address;
}

// ------------------------------------------------------------ helpers

export const short = (a: string, n = 6) => (a.length > 2 * n + 2 ? `${a.slice(0, n + 2)}...${a.slice(-n)}` : a);
export const eth = (wei: bigint, digits = 4) => {
  const s = formatEther(wei);
  const [i, f = ""] = s.split(".");
  return f ? `${i}.${f.slice(0, digits)}` : i;
};

/** ETH with exactly four decimals, for the seven-segment LCD ("0.0000", "12.5000"). */
export const lcdEth = (wei: bigint) => {
  const [i, f = ""] = eth(wei, 4).split(".");
  return `${i}.${f.padEnd(4, "0")}`;
};

/** Any token amount with exactly four decimals, for the LCD. */
const lcdUnits = (v: bigint, decimals: number) => {
  const [i, f = ""] = formatUnits(v, decimals).split(".");
  return `${i}.${f.slice(0, 4).padEnd(4, "0")}`;
};

type Status = { kind: "info" | "ok" | "err"; text: string; stop?: () => void } | null;

/** Which stage of a signing the progress text of the wallet core is in. */
function signStage(s: Status): "wait" | "done" | null {
  if (!s || s.kind !== "info") return null;
  if (/^Approve .*on the Quazar device/i.test(s.text)) return "wait";
  if (/^(Signed on the device|Broadcasting|Sent 0x|Sending their)/i.test(s.text)) return "done";
  return null;
}

/** Full-screen progress while the device signs: "please sign" first, then a spinner once it is signed.
 *  While it waits for a block, "Stop waiting" is the way out (the tx may still be mined; Activity finds it). */
function SigningScreen({ stage, text, stop }: { stage: "wait" | "done"; text: string; stop?: () => void }) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    setSlow(false);
    if (stage !== "done") return;
    const t = setTimeout(() => setSlow(true), 20_000);
    return () => clearTimeout(t);
  }, [stage]);
  return (
    <div className="qz-signing" role="status" aria-live="polite">
      <div className="qz-spinner" aria-hidden="true" />
      <div className="qz-signing-title">{stage === "wait" ? "Waiting for signing" : "Signed on the device"}</div>
      <div className="qz-signing-text">{stage === "wait" ? "Please sign on the device." : text}</div>
      {stage === "done" && stop && (
        <>
          {slow && (
            <div className="qz-signing-text">
              The devnet is slow to include it. The wallet keeps re-sending it for up to 3 minutes; you can stop waiting, it then shows up in
              Activity if it is mined.
            </div>
          )}
          <button className="qz-btn ghost small" onClick={stop}>
            Stop waiting
          </button>
        </>
      )}
    </div>
  );
}

function StatusLine({ s }: { s: Status }) {
  if (!s) return null;
  const stage = signStage(s);
  if (stage) return <SigningScreen stage={stage} text={s.text} stop={s.stop} />;
  return (
    <div className={`qz-status ${s.kind}`} role={s.kind === "err" ? "alert" : "status"}>
      {s.text}
    </div>
  );
}

function useTask() {
  const [status, setStatus] = useState<Status>(null);
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (fn: (progress: Progress) => Promise<string | void>) => {
    setBusy(true);
    const ctrl = new AbortController();
    const stop = () => ctrl.abort();
    setStatus({ kind: "info", text: "Working..." });
    const progress: Progress = Object.assign((t: string) => !ctrl.signal.aborted && setStatus({ kind: "info", text: t, stop }), {
      signal: ctrl.signal,
    });
    // "Stop waiting" frees the screen at once, even if the wallet is inside a slow devnet call
    const stopped = new Promise<never>((_, reject) =>
      ctrl.signal.addEventListener("abort", () =>
        reject(new Error("Stopped waiting for a block. The transaction may still be mined: it then shows up in Activity.")),
      ),
    );
    try {
      const done = await Promise.race([fn(progress), stopped]);
      setStatus(done ? { kind: "ok", text: done } : null);
    } catch (e: any) {
      setStatus({ kind: "err", text: e?.code === WAIT_STOPPED ? e.message : (e?.message ?? String(e)) });
    } finally {
      ctrl.abort(); // ends the race promise's listener; the task is over
      setBusy(false);
    }
  }, []);
  return { status, busy, run, setStatus };
}

function TxLink({ cfg, hash }: { cfg: QuazarConfig; hash: string }) {
  return (
    <a className="qz-mono qz-small" href={`${cfg.explorerUrl}/tx/${hash}`} target="_blank" rel="noreferrer">
      {short(hash, 4)}
    </a>
  );
}

// ------------------------------------------------------------ seven-segment digits (as on the device)

const SEGMENTS: Record<string, number> = {
  "0": 0b0111111, "1": 0b0000110, "2": 0b1011011, "3": 0b1001111, "4": 0b1100110, "5": 0b1101101,
  "6": 0b1111101, "7": 0b0000111, "8": 0b1111111, "9": 0b1101111, "-": 0b1000000, " ": 0,
};

/** The device's seven-segment digits (same geometry as firmware screen.rs), as SVG. */
export function SevenSeg({ value, height, color = "var(--lcd-ink)", ghost }: { value: string; height: number; color?: string; ghost?: string }) {
  const h = height;
  const t = Math.max(h / 7, 2.5);
  const w = h * 0.55;
  const gap = Math.max(t / 4, 0.8);
  const hh = t / 2;
  const adv = (c: string) => (c === "." ? t * 1.7 + 2 : c === "1" && !ghost ? t * 2.5 : w + t);
  const polys: { pts: string; on: boolean }[] = [];
  let x = 0;
  const bar = (x0: number, y0: number, x1: number, y1: number, on: boolean) => {
    let pts: number[][];
    if (y0 === y1) {
      const a = x0 + gap, b = x1 - gap;
      pts = [[a, y0], [a + hh, y0 - hh], [b - hh, y0 - hh], [b, y0], [b - hh, y0 + hh], [a + hh, y0 + hh]];
    } else {
      const a = y0 + gap, b = y1 - gap;
      pts = [[x0, a], [x0 + hh, a + hh], [x0 + hh, b - hh], [x0, b], [x0 - hh, b - hh], [x0 - hh, a + hh]];
    }
    polys.push({ pts: pts.map((p) => p.map((n) => n.toFixed(2)).join(",")).join(" "), on });
  };
  for (const c of value) {
    if (c === ".") {
      polys.push({ pts: `${x},${h - t} ${x + t},${h - t} ${x + t},${h} ${x},${h}`, on: true });
    } else {
      const bits = SEGMENTS[c] ?? 0;
      const ox = c === "1" && !ghost ? x + t * 1.25 - w : x;
      const l = ox + hh, r = ox + w - hh, top = hh, mid = h / 2, bot = h - hh;
      const segs = [[l, top, r, top], [r, top, r, mid], [r, mid, r, bot], [l, bot, r, bot], [l, mid, l, bot], [l, top, l, mid], [l, mid, r, mid]];
      segs.forEach(([a, b, cc, d], i) => {
        const on = ((bits >> i) & 1) === 1;
        if (on || (ghost && !(c === "1" && !ghost))) bar(a, b, cc, d, on);
      });
    }
    x += adv(c);
  }
  const width = Math.max(x - t, 1);
  return (
    <svg width={width} height={h} viewBox={`0 0 ${width} ${h}`} role="img" aria-label={value} style={{ display: "block", overflow: "visible" }}>
      {polys.map((p, i) => (
        <polygon key={i} points={p.pts} fill={p.on ? color : ghost} />
      ))}
    </svg>
  );
}

/** A 20-byte address in 4-character groups, alternate groups tinted (as on the device). */
export function Address({ value }: { value: string }) {
  const hex = value.replace(/^0x/, "");
  const groups = hex.match(/.{1,4}/g) ?? [];
  return (
    <code aria-label={value} title={value}>
      <span className="qz-muted">0x</span>
      {groups.map((g, i) => (
        <React.Fragment key={i}>
          {" "}
          <span className={i % 2 ? "qz-hex-alt" : undefined}>{g}</span>
        </React.Fragment>
      ))}
    </code>
  );
}

// ------------------------------------------------------------ account / device panel

interface AccountView {
  address?: Address;
  deployed?: boolean;
  balance?: bigint;
  device?: KeyStatus | null;
  error?: string;
}

function useAccount(wallet: QuazarWallet, tick: number): AccountView {
  const [v, setV] = useState<AccountView>({});
  const lastAccount = useRef(wallet.account);
  useEffect(() => {
    let live = true;
    setV((old) => (old.address && wallet.account !== lastAccount.current ? {} : old)); // switched: don't show the old balance
    lastAccount.current = wallet.account;
    (async () => {
      try {
        const st = await wallet.accountState();
        // also puts the balance and address on the device's home screen
        const device = await wallet.deviceStatus(st).catch(() => null);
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

/** A copy symbol (no text) that turns into a tick for a moment once the text is on the clipboard. */
function CopyIconButton({ text, label, className = "qz-iconbtn" }: { text: string; label: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className={className}
      aria-label={done ? "Copied" : label}
      title={done ? "Copied" : label}
      onClick={() => {
        navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
        {done ? (
          <path d="m5 12.5 4.5 4.5L19 7.5" />
        ) : (
          <>
            <rect x="9" y="9" width="11" height="11" rx="2" />
            <path d="M5 15V6a2 2 0 0 1 2-2h8" />
          </>
        )}
      </svg>
    </button>
  );
}

function AccountSwitcher({
  list,
  selected,
  onSelect,
  onAdd,
}: {
  list: AccountEntry[];
  selected: number;
  onSelect: (i: number) => void;
  onAdd: () => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState("");
  const current = list.find((a) => a.index === selected);
  const full = list.length >= MAX_ACCOUNTS;
  return (
    <div className="qz-accounts" onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
      <button className="qz-account-btn" aria-expanded={open} aria-haspopup="listbox" onClick={() => setOpen(!open)}>
        <span className="qz-account-name">{accountName(selected)}</span>
        {current && <span className="qz-mono qz-small qz-muted">{short(current.address, 4)}</span>}
        <span className="qz-caret" aria-hidden>
          {open ? "▴" : "▾"}
        </span>
      </button>
      {open && (
        <div className="qz-account-menu" role="listbox" aria-label="Accounts">
          {list.map((a) => (
            <div key={a.index} className="qz-account-row" role="presentation">
              <button
                role="option"
                aria-selected={a.index === selected}
                className="qz-account-opt"
                onClick={() => {
                  onSelect(a.index);
                  setOpen(false);
                }}
              >
                <span className="qz-account-name">{accountName(a.index)}</span>
                <span className="qz-mono qz-small qz-muted">{short(a.address, 4)}</span>
              </button>
              <CopyIconButton text={a.address} label={`Copy the address of ${accountName(a.index)}`} className="qz-iconbtn qz-account-copy" />
            </div>
          ))}
          <button
            className="qz-account-add"
            disabled={adding || full}
            onClick={async () => {
              setAdding(true);
              setError("");
              try {
                await onAdd();
                setOpen(false);
              } catch (e: any) {
                setError(e?.message ?? String(e));
              } finally {
                setAdding(false);
              }
            }}
          >
            {adding ? "Reading the new key from the device..." : full ? `All ${MAX_ACCOUNTS} accounts added` : "Add account"}
          </button>
          <div className="qz-account-note">Every account comes from the same recovery phrase on the device.</div>
          {error && <div className="qz-account-note" style={{ color: "var(--stop)" }}>{error}</div>}
        </div>
      )}
    </div>
  );
}

/** Switch the account to its next key on the device, and record it. */
async function rotate(wallet: QuazarWallet, store: Store, progress: (t: string) => void) {
  const g = await wallet.generation();
  const tx = await wallet.rotateKey(progress);
  await recordActivity(store, tx, `Switch ${accountName(wallet.account)} to key ${g + 2}`);
  if (!tx.success) throw new Error(`The key switch failed in block ${tx.blockNumber}.`);
  return `${accountName(wallet.account)} now signs with key ${g + 2} of ${MAX_GENERATIONS}. Address and funds are unchanged.`;
}

// ------------------------------------------------------------ the chip's security state

/** The device's security report, read once per device (it only changes on a reboot). */
function useSecurity(wallet: QuazarWallet | null, deviceUp: boolean, tick: number): { sec?: DeviceSecurity; error?: string } {
  const [state, setState] = useState<{ sec?: DeviceSecurity; error?: string }>({});
  useEffect(() => {
    if (!wallet || !deviceUp) return;
    let live = true;
    wallet.deviceSecurity().then(
      (sec) => live && setState({ sec }),
      (e) => live && setState({ error: (e as Error).message }),
    );
    return () => {
      live = false;
    };
  }, [wallet, deviceUp, tick]);
  return state;
}

function SecurityNotice({ sec }: { sec?: DeviceSecurity }) {
  if (!sec) return null;
  if (sec.possibleAttacks > 0)
    return (
      <div className="qz-notice bad" role="alert">
        <b>The chip recorded {sec.possibleAttacks} glitch or tamper alarm{sec.possibleAttacks === 1 ? "" : "s"}.</b> Someone may have
        attacked this device. Move your funds to a device you trust.
      </div>
    );
  if (!sec.chip)
    return (
      <div className="qz-notice warn">
        <b>Emulator.</b> The seed is in a file on this computer. Use it for testing only.
      </div>
    );
  return null;
}

function DeviceCheck({ sec, error, deviceUp }: { sec?: DeviceSecurity; error?: string; deviceUp: boolean }) {
  const yes = (b: boolean) => (b ? "On" : "Off");
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Device check</h1>
      <p className="qz-lede">
        What the Baochip reports about itself. Its lifecycle lives in one-way counters that only the boot code can advance, so
        firmware can read them but not reset them. To check the silicon and the boot code too, see "Verify your device" in the
        walkthrough.
      </p>
      {!deviceUp ? (
        <div className="qz-empty">Connect the device to check it.</div>
      ) : error ? (
        <div className="qz-small qz-muted">{error}</div>
      ) : !sec ? (
        <div className="qz-small qz-muted">This firmware doesn't report its security state. Flash the current firmware.</div>
      ) : (
        <dl className="qz-kv" style={{ margin: 0 }}>
          <dt>Chip</dt>
          <dd>{sec.chip ? "Baochip-1x" : "Emulator"}</dd>
          {sec.chip && (
            <>
              <dt>Boot</dt>
              <dd>{sec.developerMode ? "Developer mode: seed not protected" : "Secure boot"}</dd>
              <dt>Glitch alarms</dt>
              <dd>{sec.possibleAttacks}</dd>
              <dt>Paranoid mode</dt>
              <dd>{yes(sec.paranoid)}</dd>
              <dt>Post-quantum boot required</dt>
              <dd>{yes(sec.requirePq)}</dd>
            </>
          )}
          {sec.pinSet !== undefined && (
            <>
              <dt>PIN</dt>
              <dd>
                {!sec.pinSet ? "Not set" : sec.pinTriesLeft === 0 ? "Locked: reset it with your recovery words" : `Set: ${sec.pinTriesLeft} wrong tries left before signing locks`}
              </dd>
              <dt>Wallet</dt>
              <dd>{sec.passphrase ? "Passphrase wallet" : "Standard (no passphrase)"}</dd>
            </>
          )}
          <dt>Seed storage</dt>
          <dd>
            {
              {
                plain: "Plain, in the chip's key store",
                wrapped: "Encrypted with the chip's own key",
                hostfile: "File on this computer",
                unknown: "Unknown",
              }[sec.seedStorage]
            }
          </dd>
          <dt>Firmware</dt>
          <dd style={{ fontFamily: "var(--mono)", wordBreak: "break-all" }}>{sec.firmware}</dd>
          <dt>This app</dt>
          <dd style={{ fontFamily: "var(--mono)", wordBreak: "break-all" }}>
            {APP_BUILD}
            {sec.firmware !== APP_BUILD && sec.firmware !== "unknown" && APP_BUILD !== "unknown" && (
              <div className="qz-small" style={{ fontFamily: "var(--sans, inherit)", color: "var(--warn, #b07800)" }}>
                Built from a different revision than the firmware. Flash the matching firmware (make flash) if something misbehaves.
              </div>
            )}
          </dd>
        </dl>
      )}
    </section>
  );
}

// ------------------------------------------------------------ recovery (on the device)

/** A list of things to do: one tappable row each, no descriptions. */
function Menu({ items }: { items: { label: string; onClick: () => void; disabled?: boolean; danger?: boolean }[] }) {
  return (
    <div className="qz-menu" role="list">
      {items.map((it) => (
        <button key={it.label} role="listitem" className={`qz-menu-row ${it.danger ? "danger" : ""}`} disabled={it.disabled} onClick={it.onClick}>
          <span>{it.label}</span>
          <span aria-hidden>›</span>
        </button>
      ))}
    </div>
  );
}

function RecoverySection({
  wallet,
  generation,
  refresh,
  onWalletChanged,
  onEraseAll,
}: {
  wallet: QuazarWallet;
  generation: number;
  refresh: () => void;
  onWalletChanged: () => void;
  onEraseAll: () => Promise<void>;
}) {
  const { status, busy, run } = useTask();
  const flow = (label: string, f: () => Promise<string>, changes = false) =>
    run(async (p) => {
      p(`${label}: follow the device's screen (left button = 0 / back, right = 1 / next)`);
      const done = await f();
      if (changes) onWalletChanged();
      refresh();
      return done;
    });
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Recovery</h1>
      <Menu
        items={[
          { label: "Change PIN", disabled: busy, onClick: () => flow("Change PIN", async () => (await wallet.deviceSetPin(), "PIN changed")) },
          { label: "Forgot PIN", disabled: busy, onClick: () => flow("Forgot PIN", async () => (await wallet.deviceResetPin(), "New PIN set")) },
          {
            label: "View recovery words",
            disabled: busy,
            onClick: () => flow("Recovery words", async () => (await wallet.deviceShowPhrase(), "Shown on the device")),
          },
          {
            label: `View private key (${accountName(wallet.account)})`,
            disabled: busy,
            onClick: () => flow("Private key", async () => (await wallet.deviceShowKey(generation), "Shown on the device")),
          },
          {
            label: "Erase device",
            danger: true,
            disabled: busy,
            onClick: () => flow("Erase", async () => (await wallet.deviceWipe(), "Erased. Set the device up again"), true),
          },
          {
            label: "Erase everything",
            danger: true,
            disabled: busy,
            onClick: () =>
              run(async (p) => {
                p("Erase everything: confirm twice on the device (left = keep, right = erase)...");
                await wallet.deviceWipe();
                await onEraseAll();
                return "Erased the device and reset this app";
              }),
          },
        ]}
      />
      <StatusLine s={status} />
    </section>
  );
}

function ActionIcon({ kind }: { kind: "send" | "receive" | "sponsor" | "multisig" }) {
  const d =
    kind === "send"
      ? "M7 17 17 7M9 7h8v8"
      : kind === "receive"
        ? "M17 7 7 17M15 17H7V9"
        : kind === "multisig"
          ? "M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM3.5 19a5.5 5.5 0 0 1 11 0M16 5.3a3 3 0 0 1 0 5.4M17.5 14a5.5 5.5 0 0 1 3 5"
          : "M12 3.5c3 3.6 5.2 6.2 5.2 9.1A5.2 5.2 0 0 1 12 18a5.2 5.2 0 0 1-5.2-5.4c0-2.9 2.2-5.5 5.2-9.1ZM9.6 13.4a2.5 2.5 0 0 0 2.4 1.9";
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={d} />
    </svg>
  );
}

export type Flow = "send" | "receive" | "sponsor" | "multisig";
/** A full screen opened from the home screen: one of the four actions, or Settings. */
type View = Flow | "settings";

function DevicePanel({
  acct,
  lcd,
  unit,
  popup,
  switcher,
  security,
  notice,
  onAction,
}: {
  acct: AccountView;
  /** The balance of the asset picked in the Tokens tab, drawn on the LCD (ETH by default). */
  lcd: string;
  unit: string;
  popup: boolean;
  switcher: React.ReactNode;
  security?: DeviceSecurity;
  /** Account set-up progress (the automatic deployment). */
  notice?: Status;
  onAction: (f: Flow) => void;
}) {
  const actions: [Flow, string][] = [
    ["send", "Send"],
    ["receive", "Receive"],
    ["sponsor", "Sponsor"],
    ["multisig", "Multisig"],
  ];
  return (
    <section className="qz-device" aria-label="Quazar account">
      {switcher}
      <div className="qz-lcd">
        <div className="qz-lcd-label">
          <span>Balance</span>
          <span>{acct.address ? (acct.deployed ? "Post-quantum account" : "Setting up the account") : ""}</span>
        </div>
        <div className="qz-lcd-value">
          <SevenSeg value={lcd} height={popup ? 34 : 44} />
          <span className="qz-lcd-unit">{unit}</span>
        </div>
        {acct.device ? (
          <div className="qz-lcd-foot">
            <span>leanSPHINCS signatures</span>
          </div>
        ) : (
          <div className="qz-lcd-foot">
            <span>{acct.error ? "Can't reach the device or the devnet" : acct.address ? "Device not reachable" : "Reading the device..."}</span>
          </div>
        )}
        {acct.error && <div className="qz-lcd-error">{acct.error}</div>}
      </div>

      <div className="qz-actions" role="group" aria-label="Actions">
        {actions.map(([f, label]) => (
          <button key={f} className="qz-action" disabled={!acct.address} onClick={() => onAction(f)}>
            <span className="qz-action-ico">
              <ActionIcon kind={f} />
            </span>
            {label}
          </button>
        ))}
      </div>

      {acct.device && <SecurityNotice sec={security} />}
      {acct.address && (
        <div className="qz-address">
          <Address value={acct.address} />
          <CopyIconButton text={acct.address} label="Copy the address" />
        </div>
      )}
      {acct.error && (
        <div className="qz-small qz-muted">
          Start the device bridge (<code>tools/quazar_display.py</code>) and check the URLs in Settings.
        </div>
      )}
      <StatusLine s={notice ?? null} />
    </section>
  );
}

// ------------------------------------------------------------ send

/** A transaction went out: back to the home screen with this message (ok: it confirmed). */
type Done = (message: string, ok: boolean) => void;

/** Requests addressed to this device's own accounts (another account sponsors), so they show up
 *  in that account's Sponsor inbox without passing a code around. */
async function addToInbox(store: Store, r: SponsorRequest) {
  const list = (await store.get<SponsorRequest[]>("sponsorInbox")) ?? [];
  await store.set("sponsorInbox", [r, ...list.filter((x) => x.senderSig !== r.senderSig)].slice(0, 30));
}

function shareLink(code: string) {
  return location.protocol.startsWith("http") ? `${location.origin}${location.pathname}#sponsor=${encodeURIComponent(code)}` : null;
}

function Copy({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="qz-btn ghost small"
      onClick={() => {
        navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? "Copied" : label}
    </button>
  );
}

/** After the sender signed: share the request and wait for the sponsor. */
function SponsorPending({
  wallet,
  store,
  req,
  own,
  onSent,
}: {
  wallet: QuazarWallet;
  store: Store;
  req: SponsorRequest;
  own: boolean;
  onSent: Done;
}) {
  const [state, setState] = useState<"pending" | "paid" | "stale">("pending");
  useEffect(() => {
    let live = true;
    const t = setInterval(async () => {
      const st = await wallet.sponsorRequestState(req).catch(() => "pending" as const);
      if (!live || st === "pending") return;
      clearInterval(t);
      setState(st);
      if (st === "paid") {
        const tx = await wallet.sponsoredReceipt(req).catch(() => null);
        if (tx) {
          await recordActivity(store, tx, req.summary, undefined, { paidBy: tx.payer ?? req.sponsor });
          if (live) onSent(`${tx.success ? "The sponsor paid: confirmed" : "Sponsored, but a frame failed"} in block ${tx.blockNumber}`, tx.success);
        }
      }
    }, 4000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [wallet, store, req, onSent]);
  const code = encodeSponsorRequest(req);
  const link = shareLink(code);
  if (state === "paid") return <div className="qz-status ok">The sponsor paid. Your transaction is on chain.</div>;
  if (state === "stale")
    return <div className="qz-status err">This request can no longer be sent: the account sent another transaction since. Sign a new one.</div>;
  return (
    <div className="qz-sponsor-box">
      <div className="qz-status info">Signed by you. Waiting for the sponsor to approve the gas on their Quazar.</div>
      <p className="qz-small" style={{ margin: 0 }}>
        {own ? (
          <>
            The sponsor is one of your accounts on this device: switch to it and open <b>Sponsor</b>.
          </>
        ) : (
          <>Send this request to the sponsor. They open it in their Quazar wallet under Sponsor.</>
        )}
      </p>
      <code className="qz-code" style={{ maxHeight: 64 }}>{code.slice(0, 120)}...</code>
      <div className="qz-row">
        <Copy text={code} label="Copy request code" />
        {link && <Copy text={link} label="Copy link" />}
      </div>
    </div>
  );
}

/** An amount of a token for people: at most 6 decimals, no trailing zeros. */
function fmtUnits(v: bigint, decimals: number) {
  const t = formatUnits(v, decimals);
  const [i, f = ""] = t.split(".");
  const fr = f.slice(0, 6).replace(/0+$/, "");
  return fr ? `${i}.${fr}` : i;
}

/** Tokens added by the user, kept per device; the built-in list (the devnet's test tokens) is in the config. */
function useTokens(store: Store | null, cfg: QuazarConfig | null) {
  const [added, setAdded] = useState<TokenInfo[]>([]);
  useEffect(() => {
    store?.get<TokenInfo[]>("tokens").then((v) => setAdded(v ?? []));
  }, [store]);
  const builtin = cfg?.tokens ?? [];
  const all = useMemo(() => {
    const seen = new Set<string>();
    return [...builtin, ...added].filter((t) => {
      const k = t.address.toLowerCase();
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }, [builtin, added]);
  const add = async (t: TokenInfo) => {
    const next = [...added.filter((x) => x.address.toLowerCase() !== t.address.toLowerCase()), t];
    await store?.set("tokens", next);
    setAdded(next);
  };
  const remove = async (address: Address) => {
    const next = added.filter((x) => x.address.toLowerCase() !== address.toLowerCase());
    await store?.set("tokens", next);
    setAdded(next);
  };
  return { all, builtin, added, add, remove };
}

/** Token balances of this account, by lower-case contract address. */
function useTokenBalances(wallet: QuazarWallet | null, address: Address | undefined, tokens: TokenInfo[], tick: number) {
  const [balances, setBalances] = useState<Record<string, bigint | undefined>>({});
  useEffect(() => {
    if (!wallet || !address) return;
    let live = true;
    Promise.all(tokens.map(async (t) => [t.address.toLowerCase(), await wallet.tokenBalance(t.address, address).catch(() => undefined)] as const)).then(
      (rows) => live && setBalances(Object.fromEntries(rows)),
    );
    return () => {
      live = false;
    };
  }, [wallet, address, tokens, tick]);
  return balances;
}

/** ETH and every listed token with this account's balance. Clicking one shows it on the main
 *  balance above (and Send opens with it); a row at the top adds a token by contract address. */
function Tokens({
  wallet,
  address,
  ethBalance,
  tokens,
  builtin,
  balances,
  selected,
  onSelect,
  onAdd,
  onRemove,
  refresh,
}: {
  wallet: QuazarWallet;
  address?: Address;
  ethBalance?: bigint;
  tokens: TokenInfo[];
  builtin: TokenInfo[];
  balances: Record<string, bigint | undefined>;
  selected: Address | "eth";
  onSelect: (a: Address | "eth") => void;
  onAdd: (t: TokenInfo) => Promise<void>;
  onRemove: (a: Address) => Promise<void>;
  refresh: () => void;
}) {
  const { status, busy, run } = useTask();
  const isBuiltin = (t: TokenInfo) => builtin.some((b) => b.address.toLowerCase() === t.address.toLowerCase());

  // add a token: paste the contract address, the wallet reads it, then you confirm
  const [addr, setAddr] = useState("");
  const [found, setFound] = useState<TokenInfo | null>(null);
  const [problem, setProblem] = useState("");
  useEffect(() => {
    setFound(null);
    setProblem("");
    if (addr === "") return;
    if (!isAddress(addr)) return setProblem("Not an address: 0x followed by 40 hex characters.");
    let live = true;
    wallet
      .tokenInfo(addr as Address)
      .then((t) => live && setFound(t))
      .catch((e: any) => live && setProblem(e?.message ?? String(e)));
    return () => {
      live = false;
    };
  }, [addr, wallet]);
  const already = found && tokens.some((t) => t.address.toLowerCase() === found.address.toLowerCase());
  const sel = selected === "eth" ? undefined : tokens.find((t) => t.address.toLowerCase() === selected.toLowerCase());

  return (
    <section className="qz-section qz-tokens">
      <div className="qz-addrow">
        <input
          className="qz-input mono"
          placeholder="Add a token: paste its contract address 0x..."
          aria-label="Add a token by contract address"
          value={addr}
          aria-invalid={!!problem}
          onChange={(e) => setAddr(e.target.value.trim())}
        />
      </div>
      {problem && <em className="qz-token-problem">{problem}</em>}
      {found && (
        <div className="qz-token-found">
          <span className="qz-token-ico">{found.symbol.slice(0, 1).toUpperCase()}</span>
          <div className="qz-li-main">
            <div className="qz-token-name">
              <b>{found.symbol}</b> <span className="qz-muted">{found.name}</span>
            </div>
            <div className="qz-small qz-muted">{found.decimals} decimals. Anyone can make a token with any name: check the address with where you got it.</div>
          </div>
          <button
            className="qz-btn small"
            disabled={!!already}
            onClick={async () => {
              await onAdd(found);
              setAddr("");
            }}
          >
            {already ? "Listed" : "Add"}
          </button>
        </div>
      )}

      <div className="qz-tokenlist" role="list">
        <button className="qz-token" role="listitem" aria-pressed={selected === "eth"} onClick={() => onSelect("eth")}>
          <span className="qz-token-ico">Ξ</span>
          <span className="qz-token-name">
            <b>ETH</b> <span className="qz-muted">Ether</span>
          </span>
          <span className="qz-token-bal qz-mono">{ethBalance !== undefined ? eth(ethBalance) : "-"}</span>
        </button>
        {tokens.map((t) => {
          const bal = balances[t.address.toLowerCase()];
          return (
            <button className="qz-token" role="listitem" key={t.address} aria-pressed={sel?.address === t.address} onClick={() => onSelect(t.address)} title={t.address}>
              <span className="qz-token-ico">{t.symbol.slice(0, 1).toUpperCase()}</span>
              <span className="qz-token-name">
                <b>{t.symbol}</b> <span className="qz-muted">{t.name}</span>
              </span>
              <span className="qz-token-bal qz-mono">{bal !== undefined ? fmtUnits(bal, t.decimals) : "-"}</span>
            </button>
          );
        })}
      </div>
      <div className="qz-token-acts">
        <span className="qz-small qz-muted qz-mono">{sel ? short(sel.address, 6) : "Native asset"}</span>
        {!sel || isBuiltin(sel) ? (
          <button
            className="qz-btn ghost small"
            disabled={!address || busy}
            title={sel ? `Mint 100 ${sel.symbol} to this account (devnet test token)` : "Get 100 ETH from the devnet faucet"}
            onClick={() =>
              run(async (p) => {
                const sym = sel?.symbol ?? "ETH";
                p(`Getting 100 ${sym}...`);
                if (sel) await wallet.mintTestTokens(sel.address, address!, 100n * 10n ** BigInt(sel.decimals));
                else await wallet.faucetFund(address!, "100");
                refresh();
                return `Received 100 ${sym}`;
              })
            }
          >
            Get 100 {sel?.symbol ?? "ETH"}
          </button>
        ) : (
          <button
            className="qz-btn ghost small"
            onClick={async () => {
              await onRemove(sel.address);
              onSelect("eth");
            }}
          >
            Remove from the list
          </button>
        )}
      </div>
      <StatusLine s={status} />
    </section>
  );
}

/** One transfer of a send: an asset, a recipient and an amount. */
type Leg = { id: number; asset: Address | "eth"; to: string; amount: string; data: string };
/** The device shows each call of a batch on its own page, up to this many. */
const MAX_LEGS = 8;

const legToken = (leg: Leg, tokens: TokenInfo[]) =>
  leg.asset === "eth" ? undefined : tokens.find((t) => t.address.toLowerCase() === leg.asset.toLowerCase());

const legOk = (leg: Leg, tokens: TokenInfo[]) => {
  const decimals = legToken(leg, tokens)?.decimals ?? 18;
  return isAddress(leg.to) && /^\d*\.?\d+$/.test(leg.amount) && Number(leg.amount) > 0 && (leg.amount.split(".")[1]?.length ?? 0) <= decimals;
};

const legCall = (wallet: QuazarWallet, leg: Leg, tokens: TokenInfo[]): Call => {
  const token = legToken(leg, tokens);
  return token
    ? wallet.tokenTransferCall(token.address, leg.to as Address, parseUnits(leg.amount, token.decimals))
    : { to: leg.to as Address, value: parseEther(leg.amount || "0"), data: (leg.data || "0x") as Hex };
};

const legSummary = (leg: Leg, tokens: TokenInfo[]) => `${leg.amount} ${legToken(leg, tokens)?.symbol ?? "ETH"} to ${short(leg.to, 4)}`;

function TransferFields({
  wallet,
  leg,
  position,
  count,
  tokens,
  balance,
  onChange,
  onRemove,
}: {
  wallet: QuazarWallet;
  leg: Leg;
  position: number;
  count: number;
  tokens: TokenInfo[];
  balance?: bigint;
  onChange: (patch: Partial<Leg>) => void;
  onRemove: () => void;
}) {
  const [tokenBal, setTokenBal] = useState<bigint | undefined>();
  const token = legToken(leg, tokens);
  const symbol = token?.symbol ?? "ETH";
  const decimals = token?.decimals ?? 18;
  useEffect(() => setTokenBal(undefined), [token?.address]);
  useEffect(() => {
    if (!token) return;
    let live = true;
    const load = () => wallet.tokenBalance(token.address).then((b) => live && setTokenBal(b)).catch(() => {});
    load();
    // the gas of a send changes the ETH balance as well: read the token again then
    const t = setTimeout(load, 1500);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [wallet, token, balance]);
  const available = token ? tokenBal : balance;
  const toBad = leg.to !== "" && !isAddress(leg.to);
  const amountOk = /^\d*\.?\d+$/.test(leg.amount) && Number(leg.amount) > 0 && (leg.amount.split(".")[1]?.length ?? 0) <= decimals;
  return (
    <div className="qz-stack qz-leg" data-testid={`transfer-${position}`}>
      {count > 1 && (
        <div className="qz-row" style={{ justifyContent: "space-between" }}>
          <h2 className="qz-h2" style={{ margin: 0 }}>
            Transfer {position}
          </h2>
          <button type="button" className="qz-btn ghost small" onClick={onRemove} aria-label={`Remove transfer ${position}`}>
            Remove
          </button>
        </div>
      )}
      {tokens.length > 0 && (
        <label className="qz-field">
          <span>Asset</span>
          <select className="qz-select" value={leg.asset} onChange={(e) => onChange({ asset: e.target.value as Address | "eth" })}>
            <option value="eth">ETH</option>
            {tokens.map((t) => (
              <option key={t.address} value={t.address}>
                {t.symbol} · {t.name}
              </option>
            ))}
          </select>
        </label>
      )}
      <label className="qz-field">
        <span>Recipient</span>
        <input className="qz-input mono" placeholder="0x..." value={leg.to} aria-invalid={toBad} autoFocus={position === 1} onChange={(e) => onChange({ to: e.target.value.trim() })} />
        {toBad && <em style={{ color: "var(--stop)" }}>Not an address: 0x followed by 40 hex characters.</em>}
      </label>
      <label className="qz-field">
        <span>Amount</span>
        <div className="qz-amount" data-unit={symbol}>
          <input className="qz-input" inputMode="decimal" placeholder="0.0" value={leg.amount} onChange={(e) => onChange({ amount: e.target.value.trim() })} />
        </div>
        {available !== undefined && (
          <em>
            Available: {token ? fmtUnits(available, decimals) : eth(available)} {symbol}
          </em>
        )}
        {leg.amount !== "" && !amountOk && <em style={{ color: "var(--stop)" }}>An amount above 0 with at most {decimals} decimals.</em>}
      </label>
      {!token && count === 1 && (
        <details className="qz-details">
          <summary>Add call data</summary>
          <textarea className="qz-textarea" placeholder="0x" value={leg.data} onChange={(e) => onChange({ data: e.target.value.trim() })} />
        </details>
      )}
    </div>
  );
}

function Send({
  wallet,
  store,
  refresh,
  onSent,
  accounts,
  balance,
  tokens,
  initialAsset,
}: {
  wallet: QuazarWallet;
  store: Store;
  refresh: () => void;
  onSent: Done;
  accounts: AccountEntry[];
  balance?: bigint;
  tokens: TokenInfo[];
  initialAsset?: Address | "eth";
}) {
  const nextId = useRef(1);
  const [legs, setLegs] = useState<Leg[]>([{ id: 0, asset: initialAsset ?? "eth", to: "", amount: "", data: "" }]);
  const [sponsored, setSponsored] = useState(false);
  const [sponsor, setSponsor] = useState("");
  const [pending, setPending] = useState<{ req: SponsorRequest; own: boolean } | null>(null);
  const { status, busy, run } = useTask();
  const sponsorBad = sponsored && sponsor !== "" && !isAddress(sponsor);
  const valid = legs.every((l) => legOk(l, tokens)) && (!sponsored || isAddress(sponsor));
  const others = accounts.filter((a) => a.index !== wallet.account);
  const patch = (id: number, p: Partial<Leg>) => setLegs((ls) => ls.map((l) => (l.id === id ? { ...l, ...p } : l)));
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Send</h1>
      <p className="qz-lede">
        Your Quazar shows each transfer, the fee and signs only after you approve on the device. Several transfers go in one transaction
        with one signature.
      </p>
      <div className="qz-stack">
        {legs.map((leg, i) => (
          <TransferFields
            key={leg.id}
            wallet={wallet}
            leg={leg}
            position={i + 1}
            count={legs.length}
            tokens={tokens}
            balance={balance}
            onChange={(p) => patch(leg.id, p)}
            onRemove={() => setLegs((ls) => ls.filter((l) => l.id !== leg.id))}
          />
        ))}
        {legs.length < MAX_LEGS && (
          <button
            type="button"
            className="qz-btn ghost qz-add"
            onClick={() => setLegs((ls) => [...ls, { id: nextId.current++, asset: ls[ls.length - 1].asset, to: "", amount: "", data: "" }])}
          >
            <span aria-hidden>+</span> Add transaction
          </button>
        )}

        <div className="qz-field">
          <span>Who pays the gas</span>
          <div className="qz-seg" role="group" aria-label="Who pays the gas">
            <button type="button" aria-pressed={!sponsored} onClick={() => setSponsored(false)}>
              I pay
            </button>
            <button type="button" aria-pressed={sponsored} onClick={() => setSponsored(true)}>
              Ask a sponsor
            </button>
          </div>
          {sponsored && <em>Another Quazar account approves the fee on its own device (EIP-8141 sponsorship). You sign first, then send it the request.</em>}
        </div>
        {sponsored && (
          <label className="qz-field">
            <span>Sponsor's Quazar account</span>
            <input className="qz-input mono" placeholder="0x..." value={sponsor} aria-invalid={sponsorBad} onChange={(e) => setSponsor(e.target.value.trim())} />
            {others.length > 0 && (
              <div className="qz-row" style={{ gap: 6 }}>
                {others.map((a) => (
                  <button key={a.index} type="button" className="qz-btn ghost small" onClick={() => setSponsor(a.address)}>
                    {accountName(a.index)}
                  </button>
                ))}
              </div>
            )}
            {sponsorBad && <em style={{ color: "var(--stop)" }}>Not an address.</em>}
          </label>
        )}
        <button
          className="qz-btn"
          disabled={!valid || busy}
          onClick={() =>
            run(async (p) => {
              const calls = legs.map((l) => legCall(wallet, l, tokens));
              const summary =
                legs.length === 1 ? `Send ${legSummary(legs[0], tokens)}` : `Send ${legs.length} transfers: ${legSummary(legs[0], tokens)} and ${legs.length - 1} more`;
              if (sponsored) {
                setPending(null);
                const req = await wallet.requestSponsorship(calls, sponsor as Address, summary, p);
                const own = accounts.some((a) => a.address.toLowerCase() === sponsor.toLowerCase());
                if (own) await addToInbox(store, req);
                await rememberSponsored(store, { hash: sponsoredTxHash(req), summary, account: wallet.account, sponsor: sponsor as Address });
                setPending({ req, own });
                return;
              }
              const tx = await wallet.send(calls, p);
              await recordActivity(store, tx, summary);
              refresh();
              onSent(`${tx.success ? "Sent. Confirmed" : "Mined, but a frame failed"} in block ${tx.blockNumber}`, tx.success);
            })
          }
        >
          {sponsored
            ? legs.length > 1
              ? `Sign ${legs.length} transfers on device, then ask the sponsor`
              : "Sign on device, then ask the sponsor"
            : legs.length > 1
              ? `Review ${legs.length} transfers on device`
              : "Review on device"}
        </button>
        <StatusLine s={status} />
        {pending && <SponsorPending wallet={wallet} store={store} req={pending.req} own={pending.own} onSent={onSent} />}
      </div>
    </section>
  );
}

/** Show the account's address to receive funds; on the devnet also the faucet. */
function Receive({ wallet, address, name, chainName, refresh }: { wallet: QuazarWallet; address?: Address; name: string; chainName: string; refresh: () => void }) {
  const { status, busy, run } = useTask();
  const [copied, setCopied] = useState(false);
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Receive</h1>
      <p className="qz-lede">
        Send ETH on {chainName} to {name}'s address. Anyone can pay into it; only your Quazar can move the funds out.
      </p>
      <div className="qz-stack">
        {address ? (
          <>
            <div className="qz-receive-addr qz-mono" data-testid="receive-address">
              {address}
            </div>
            <button
              className="qz-btn"
              onClick={() => {
                navigator.clipboard?.writeText(address);
                setCopied(true);
                setTimeout(() => setCopied(false), 1200);
              }}
            >
              {copied ? "Copied" : "Copy address"}
            </button>
            <button
              className="qz-btn ghost"
              disabled={busy}
              onClick={() =>
                run(async (p) => {
                  p("Requesting 100 ETH from the devnet faucet...");
                  await wallet.faucetFund(address, "100");
                  refresh();
                  return "Received 100 ETH from the faucet";
                })
              }
            >
              Get 100 devnet ETH
            </button>
            <StatusLine s={status} />
          </>
        ) : (
          <div className="qz-empty">Reading the address from the device...</div>
        )}
      </div>
    </section>
  );
}

// ------------------------------------------------------------ sponsor (pay gas for others)

function Sponsor({
  wallet,
  store,
  me,
  refresh,
  onSent,
  incoming,
}: {
  wallet: QuazarWallet;
  store: Store;
  me?: Address;
  refresh: () => void;
  onSent: Done;
  incoming?: string;
}) {
  const [inbox, setInbox] = useState<SponsorRequest[]>([]);
  const [states, setStates] = useState<Record<string, string>>({});
  const [paste, setPaste] = useState(incoming ?? "");
  const [pasteErr, setPasteErr] = useState("");
  const { status, busy, run } = useTask();
  const load = useCallback(async () => {
    const all = (await store.get<SponsorRequest[]>("sponsorInbox")) ?? [];
    const mine = all.filter((r) => me && r.sponsor.toLowerCase() === me.toLowerCase());
    setInbox(mine);
    const st: Record<string, string> = {};
    for (const r of mine) st[r.senderSig] = await wallet.sponsorRequestState(r).catch(() => "pending");
    setStates(st);
  }, [store, me, wallet]);
  useEffect(() => {
    load();
  }, [load]);
  const open = async (text: string) => {
    setPasteErr("");
    try {
      const r = decodeSponsorRequest(text);
      if (me && r.sponsor.toLowerCase() !== me.toLowerCase())
        throw new Error(`This request is for sponsor ${short(r.sponsor, 4)}. Switch to that account, or it isn't yours to pay.`);
      await addToInbox(store, r);
      setPaste("");
      await load();
    } catch (e: any) {
      setPasteErr(e?.message ?? String(e));
    }
  };
  useEffect(() => {
    if (incoming && me) open(incoming);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incoming, me]);
  const dismiss = async (r: SponsorRequest) => {
    const all = (await store.get<SponsorRequest[]>("sponsorInbox")) ?? [];
    await store.set("sponsorInbox", all.filter((x) => x.senderSig !== r.senderSig));
    await load();
  };
  const fee = (r: SponsorRequest) => eth(BigInt(String(r.tx.maxFee).replace(/n$/, "")));
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Sponsor</h1>
      <p className="qz-lede">
        Pay the gas for someone else's transaction. Your Quazar shows whose transaction it is and the most it can cost you. Approving
        records that one transaction as sponsored by you (a small extra transaction you also pay for), then theirs goes out with you
        paying its gas. The approval covers only that transaction.
      </p>
      <div className="qz-stack">
        <label className="qz-field">
          <span>Open a request</span>
          <em>Paste the request code or link the sender gave you.</em>
          <div className="qz-row">
            <input className="qz-input mono qz-grow" placeholder="quazar-sponsor:..." value={paste} onChange={(e) => setPaste(e.target.value.trim())} />
            <button className="qz-btn ghost" disabled={!paste} onClick={() => open(paste)}>
              Open
            </button>
          </div>
          {pasteErr && <em style={{ color: "var(--stop)" }}>{pasteErr}</em>}
        </label>
        <h2 className="qz-h2" style={{ marginTop: 6 }}>Requests for {me ? short(me, 4) : "this account"}</h2>
        {inbox.length === 0 ? (
          <div className="qz-empty" style={{ paddingTop: 0 }}>No requests. When someone asks you to pay their gas, it shows up here.</div>
        ) : (
          <div className="qz-list">
            {inbox.map((r) => {
              const live = states[r.senderSig] === "pending" || states[r.senderSig] === undefined;
              return (
                <div className="qz-li" key={r.senderSig} style={{ alignItems: "flex-start" }}>
                  <div className="qz-li-main">
                    <div className="qz-li-title">{r.summary}</div>
                    <div className="qz-li-meta">
                      <span>
                        From <span className="qz-mono">{short(r.sender, 4)}</span>
                      </span>
                      <span>Their max fee {fee(r)} ETH</span>
                      <span>{live ? "Waiting for you" : states[r.senderSig] === "paid" ? "Paid" : "No longer valid"}</span>
                    </div>
                  </div>
                  <div className="qz-row">
                    {live && (
                      <button
                        className="qz-btn go small"
                        disabled={busy}
                        onClick={() =>
                          run(async (p) => {
                            const tx = await wallet.sponsor(r, p);
                            await recordActivity(store, tx, `Paid gas for ${short(r.sender, 4)}: ${r.summary}`, undefined, { paidFor: r.sender });
                            await load();
                            refresh();
                            onSent(`${tx.success ? "Paid. Their transaction confirmed" : "Mined, but a frame failed"} in block ${tx.blockNumber}`, tx.success);
                          })
                        }
                      >
                        Pay gas on device
                      </button>
                    )}
                    <button className="qz-btn ghost small" disabled={busy} onClick={() => dismiss(r)}>
                      Dismiss
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
        <StatusLine s={status} />
      </div>
    </section>
  );
}

// ------------------------------------------------------------ activity

function Activity({
  store,
  cfg,
  tick,
  account,
  wallet,
  accounts,
}: {
  store: Store;
  cfg: QuazarConfig;
  tick: number;
  account: number;
  wallet: QuazarWallet;
  accounts: AccountEntry[];
}) {
  const [items, setItems] = useState<ActivityItem[]>([]);
  const [poll, setPoll] = useState(0);
  useEffect(() => {
    let live = true;
    const show = () => store.get<ActivityItem[]>("activity").then((v) => live && setItems((v ?? []).filter((a) => (a.account ?? 0) === account)));
    show();
    // then what the chain has that this app did not record (sponsored txs, txs it stopped waiting for)
    syncActivity(store, wallet, accounts).then(show, () => {});
    return () => {
      live = false;
    };
  }, [store, tick, account, wallet, accounts, poll]);
  // keep it current while it is open (a sponsor may pay a request later)
  useEffect(() => {
    const t = setInterval(() => setPoll((n) => n + 1), 12_000);
    return () => clearInterval(t);
  }, []);
  const own = (a: string) => accounts.find((x) => x.address.toLowerCase() === a.toLowerCase());
  const who = (a: string) => {
    const o = own(a);
    return o ? `${accountName(o.index)} (${short(a, 4)})` : short(a, 4);
  };
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Activity</h1>
      <p className="qz-lede">Transactions {accountName(account)} signed on the device.</p>
      {!items.length ? (
        <div className="qz-empty">Nothing yet. Send ETH or approve a dApp request and it shows up here.</div>
      ) : (
        <div className="qz-list">
          {items.map((a) => (
            <div className="qz-li" key={`${a.hash}-${a.account ?? 0}`}>
              <span className={a.success ? "qz-mark-ok" : "qz-mark-bad"} aria-label={a.success ? "confirmed" : "failed"}>
                {a.success ? "✓" : "✕"}
              </span>
              <div className="qz-li-main">
                <div className="qz-li-title">{a.summary}</div>
                <div className="qz-li-meta">
                  <span>Block {a.block}</span>
                  {a.paidBy && <span className="qz-tag">Sponsored: gas paid by {who(a.paidBy)}</span>}
                  {a.paidFor && <span className="qz-tag">You sponsored {who(a.paidFor)}</span>}
                  {a.origin && <span>{a.origin}</span>}
                  <span>{new Date(a.time).toLocaleString()}</span>
                </div>
              </div>
              <TxLink cfg={cfg} hash={a.hash} />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

// ------------------------------------------------------------ multisig

function Pips({ have, need }: { have: number; need: number }) {
  return (
    <span className="qz-pips" aria-label={`${have} of ${need} approvals`}>
      {Array.from({ length: need }, (_, i) => (
        <i key={i} className={i < have ? "on" : undefined} />
      ))}
    </span>
  );
}

/** An ERC-20 `transfer(to, amount)` in a proposal's call data: (recipient, amount) or null. */
function decodeTokenTransfer(data: string): { to: Address; amount: bigint } | null {
  if (!/^0xa9059cbb[0-9a-fA-F]{128}$/.test(data)) return null;
  const to = `0x${data.slice(34, 74)}` as Address;
  return data.slice(10, 34).replace(/0/g, "") === "" ? { to, amount: BigInt(`0x${data.slice(74)}`) } : null;
}

/** What a multisig proposal does, in words (a token transfer is decoded). */
function proposalText(p: { to: Address; value: bigint; data: string }, tokens: TokenInfo[]): React.ReactNode {
  const t = decodeTokenTransfer(p.data);
  if (t) {
    const token = tokens.find((x) => x.address.toLowerCase() === p.to.toLowerCase());
    return token ? (
      <>
        {fmtUnits(t.amount, token.decimals)} {token.symbol} to <span className="qz-mono">{short(t.to, 4)}</span>
      </>
    ) : (
      <>
        Token transfer of {t.amount.toString()} (base units) to <span className="qz-mono">{short(t.to, 4)}</span>{" "}
        <span className="qz-muted">token {short(p.to, 4)}</span>
      </>
    );
  }
  return (
    <>
      {eth(p.value)} ETH to <span className="qz-mono">{short(p.to, 4)}</span>
      {p.data !== "0x" && <span className="qz-muted"> with call {p.data.slice(0, 10)}</span>}
    </>
  );
}

function Multisig({
  wallet,
  store,
  me,
  refresh,
  onSent,
  tokens,
}: {
  wallet: QuazarWallet;
  store: Store;
  me?: Address;
  refresh: () => void;
  onSent: Done;
  tokens: TokenInfo[];
}) {
  // each account keeps its own list (account 0 keeps the original key)
  const listKey = wallet.account === 0 ? "multisigs" : `multisigs:${wallet.account}`;
  const [list, setList] = useState<Address[]>([]);
  const [sel, setSel] = useState<Address | null>(null);
  const [info, setInfo] = useState<MultisigInfo | null>(null);
  const [owners, setOwners] = useState("");
  const [threshold, setThreshold] = useState("2");
  const [importAddr, setImportAddr] = useState("");
  const [pTo, setPTo] = useState("");
  const [pAmount, setPAmount] = useState("0.01");
  const [pData, setPData] = useState("");
  const [pAsset, setPAsset] = useState<Address | "eth">("eth");
  const [tokenBals, setTokenBals] = useState<Record<string, bigint>>({});
  const { status, busy, run } = useTask();
  const pToken = pAsset === "eth" ? undefined : tokens.find((t) => t.address.toLowerCase() === pAsset.toLowerCase());

  useEffect(() => {
    let live = true;
    setSel(null);
    setInfo(null);
    (async () => {
      const saved = (await store.get<Address[]>(listKey)) ?? [];
      if (live) setList(saved);
      // multisigs created by another owner (e.g. another account on this device) show up too
      const found = await wallet.discoverMultisigs().catch(() => [] as Address[]);
      const merged = [...saved];
      for (const a of found) if (!merged.some((m) => m.toLowerCase() === a.toLowerCase())) merged.push(a);
      if (live && merged.length !== saved.length) {
        setList(merged);
        await store.set(listKey, merged);
      }
    })();
    return () => {
      live = false;
    };
  }, [store, listKey, wallet]);
  const save = async (l: Address[]) => {
    setList(l);
    await store.set(listKey, l);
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
      onSent(`${label}: ${tx.success ? "confirmed" : "failed"} in block ${tx.blockNumber}`, tx.success);
    });
  const isMe = (o: string) => !!me && o.toLowerCase() === me.toLowerCase();
  // the wallet's own token balances
  useEffect(() => {
    if (!sel || !info) return;
    let live = true;
    Promise.all(tokens.map((t) => wallet.tokenBalance(t.address, sel).then((b) => [t.address, b] as const).catch(() => [t.address, 0n] as const))).then((rows) => {
      if (live) setTokenBals(Object.fromEntries(rows));
    });
    return () => {
      live = false;
    };
  }, [wallet, sel, info, tokens]);
  const pAmountOk = /^\d*\.?\d+$/.test(pAmount) && Number(pAmount) > 0 && (pAmount.split(".")[1]?.length ?? 0) <= (pToken?.decimals ?? 18);

  return (
    <>
      <section className="qz-section">
        <h1 className="qz-h1">Multisig</h1>
        <p className="qz-lede">Shared wallets where your Quazar account is one of the owners. Every approval you give is signed on the device.</p>
        {list.length === 0 ? (
          <div className="qz-empty">No multisig wallets yet. Create one below or add an existing address.</div>
        ) : (
          <div className="qz-list">
            {list.map((a) => (
              <div className="qz-li" key={a}>
                <div className="qz-li-main qz-address">
                  <Address value={a} />
                </div>
                <button className={`qz-btn small ${sel === a ? "" : "ghost"}`} onClick={() => load(a)}>
                  {sel === a ? "Open" : "Open"}
                </button>
              </div>
            ))}
          </div>
        )}
        <div className="qz-row" style={{ marginTop: 14 }}>
          <input className="qz-input mono qz-grow" placeholder="Add an existing multisig 0x..." value={importAddr} onChange={(e) => setImportAddr(e.target.value.trim())} />
          <button className="qz-btn ghost" disabled={!isAddress(importAddr)} onClick={() => { save([...new Set([...list, importAddr as Address])]); setImportAddr(""); }}>
            Add
          </button>
        </div>
      </section>

      {sel && (
        <section className="qz-section">
          <div className="qz-row" style={{ alignItems: "flex-start" }}>
            <div className="qz-grow">
              <h2 className="qz-h2">Multisig wallet</h2>
              <div className="qz-address">
                <Address value={sel} />
              </div>
            </div>
            <button className="qz-btn ghost small" onClick={() => load(sel)}>Reload</button>
          </div>
          {!info ? (
            <div className="qz-empty">Reading the wallet from the devnet...</div>
          ) : (
            <div className="qz-stack" style={{ marginTop: 16 }}>
              <dl className="qz-kv" style={{ margin: 0 }}>
                <dt>Balance</dt>
                <dd className="qz-stack" style={{ gap: 2 }}>
                  <b>{eth(info.balance)} ETH</b>
                  {tokens
                    .filter((t) => (tokenBals[t.address] ?? 0n) > 0n)
                    .map((t) => (
                      <b key={t.address}>
                        {fmtUnits(tokenBals[t.address], t.decimals)} {t.symbol}
                      </b>
                    ))}
                </dd>
                <dt>Approvals needed</dt>
                <dd>
                  {info.threshold} of {info.owners.length} owners
                </dd>
                <dt>Owners</dt>
                <dd className="qz-stack" style={{ gap: 6 }}>
                  {info.owners.map((o) => (
                    <div className="qz-address qz-small" key={o}>
                      <Address value={o} />
                      {isMe(o) && <span className="qz-tag you">You</span>}
                    </div>
                  ))}
                </dd>
              </dl>

              <div>
                <h2 className="qz-h2" style={{ marginTop: 8 }}>Proposals</h2>
                {info.proposals.length === 0 ? (
                  <div className="qz-empty" style={{ paddingTop: 8 }}>No proposals yet. Propose a transfer below.</div>
                ) : (
                  <div className="qz-list">
                    {info.proposals.map((p) => (
                      <div className="qz-li" key={p.id} style={{ alignItems: "flex-start" }}>
                        <span className="qz-tag">#{p.id}</span>
                        <div className="qz-li-main">
                          <div className="qz-li-title">{proposalText(p, tokens)}</div>
                          <div className="qz-li-meta">
                            <span>
                              <Pips have={Math.min(p.approvals, info.threshold)} need={info.threshold} /> {p.approvals} of {info.threshold}
                            </span>
                            <span>{p.executed ? "Executed" : "Pending"}</span>
                            {p.approvedByMe && <span>You approved</span>}
                          </div>
                        </div>
                        {!p.executed && (
                          <div className="qz-row">
                            {!p.approvedByMe && (
                              <button className="qz-btn go small" disabled={busy} onClick={() => act(`Approve multisig proposal #${p.id}`, wallet.multisigCall(sel, "approve", [BigInt(p.id)]))}>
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
                )}
              </div>

              <div className="qz-stack" style={{ gap: 10 }}>
                <h2 className="qz-h2" style={{ marginTop: 8 }}>Propose a transfer</h2>
                <input className="qz-input mono" placeholder="Recipient 0x..." value={pTo} onChange={(e) => setPTo(e.target.value.trim())} />
                {tokens.length > 0 && (
                  <select className="qz-select" aria-label="Asset" value={pAsset} onChange={(e) => setPAsset(e.target.value as Address | "eth")}>
                    <option value="eth">ETH</option>
                    {tokens.map((t) => (
                      <option key={t.address} value={t.address}>
                        {t.symbol} · {t.name}
                      </option>
                    ))}
                  </select>
                )}
                <div className="qz-row">
                  <div className="qz-amount qz-grow" data-unit={pToken?.symbol ?? "ETH"}>
                    <input className="qz-input" inputMode="decimal" value={pAmount} onChange={(e) => setPAmount(e.target.value.trim())} />
                  </div>
                </div>
                {!pToken && (
                  <input className="qz-input mono" placeholder="Call data 0x (optional)" value={pData} onChange={(e) => setPData(e.target.value.trim())} />
                )}
                <div className="qz-row">
                  <button
                    className="qz-btn"
                    disabled={busy || !isAddress(pTo) || !pAmountOk}
                    onClick={() => {
                      if (pToken) {
                        // a token payout: the multisig calls transfer(recipient, amount) on the token
                        const t = wallet.tokenTransferCall(pToken.address, pTo as Address, parseUnits(pAmount, pToken.decimals));
                        return act(
                          `Propose ${pAmount} ${pToken.symbol} to ${short(pTo, 4)} from multisig`,
                          wallet.multisigCall(sel, "propose", [pToken.address, 0n, t.data as Hex]),
                        );
                      }
                      return act(
                        `Propose ${pAmount} ETH to ${short(pTo, 4)} from multisig`,
                        wallet.multisigCall(sel, "propose", [pTo as Address, parseEther(pAmount || "0"), (pData || "0x") as Hex]),
                      );
                    }}
                  >
                    Propose on device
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
                    Fund with 1 devnet ETH
                  </button>
                  {pToken && (
                    <button
                      className="qz-btn ghost"
                      disabled={busy}
                      onClick={() =>
                        run(async (q) => {
                          q(`Minting 100 ${pToken.symbol} to the multisig (devnet)...`);
                          await wallet.mintTestTokens(pToken.address, sel, parseUnits("100", pToken.decimals));
                          await load(sel);
                          return `Multisig funded with 100 ${pToken.symbol}`;
                        })
                      }
                    >
                      Fund with 100 {pToken.symbol}
                    </button>
                  )}
                </div>
                <div className="qz-small qz-muted">Proposing counts as your approval.</div>
              </div>
            </div>
          )}
        </section>
      )}

      <section className="qz-section">
        <h2 className="qz-h2">Create a multisig</h2>
        <p className="qz-lede">Your Quazar account is added as the first owner.</p>
        <div className="qz-stack">
          <label className="qz-field">
            <span>Other owners</span>
            <em>One address per line.</em>
            <textarea className="qz-textarea" value={owners} onChange={(e) => setOwners(e.target.value)} placeholder={"0x...\n0x..."} />
          </label>
          <label className="qz-field" style={{ maxWidth: 220 }}>
            <span>Approvals needed</span>
            <input className="qz-input" inputMode="numeric" value={threshold} onChange={(e) => setThreshold(e.target.value.trim())} />
          </label>
          <button
            className="qz-btn"
            style={{ alignSelf: "flex-start" }}
            disabled={busy || !me}
            onClick={() =>
              run(async (p) => {
                const others = owners.split(/\s+/).filter(Boolean);
                if (!others.every((o) => isAddress(o))) throw new Error("One of the owner addresses is not valid.");
                const all = [me!, ...others.filter((o) => o.toLowerCase() !== me!.toLowerCase())] as Address[];
                const t = Number(threshold);
                if (!(t >= 1 && t <= all.length)) throw new Error(`Approvals needed must be between 1 and ${all.length}.`);
                const { address, tx } = await wallet.createMultisig(all, t);
                await recordActivity(store, tx, `Create ${t}-of-${all.length} multisig ${short(address, 4)}`);
                if (!tx.success) throw new Error(`The create frame failed in block ${tx.blockNumber} (${tx.hash.slice(0, 12)}...).`);
                await save([...new Set([...list, address])]);
                await load(address);
                onSent(`Multisig ${short(address)} created in block ${tx.blockNumber}`, true);
              })
            }
          >
            Create on device
          </button>
        </div>
      </section>
      {status && (
        <div style={{ marginTop: 16 }}>
          <StatusLine s={status} />
        </div>
      )}
    </>
  );
}

// ------------------------------------------------------------ signing key

function KeySection({ wallet, store, acct, refresh }: { wallet: QuazarWallet; store: Store; acct: AccountView; refresh: () => void }) {
  const { status, busy, run } = useTask();
  const d = acct.device;
  const last = d ? d.generation + 1 >= MAX_GENERATIONS : false;
  return (
    <section className="qz-section">
      <h1 className="qz-h1">Signing key</h1>
      <p className="qz-lede">
        leanSPHINCS keys are stateless, so a key never runs out of signatures. {accountName(wallet.account)} has {MAX_GENERATIONS} keys
        from your recovery phrase and can switch to the next one at any time (to retire a key), keeping its address and funds.
      </p>
      {!d ? (
        <div className="qz-empty">Connect the device to see the key status.</div>
      ) : (
        <div className="qz-stack">
          <dl className="qz-kv" style={{ margin: 0 }}>
            <dt>Key in use</dt>
            <dd>
              Key {d.generation + 1} of {MAX_GENERATIONS}
            </dd>
            <dt>Scheme</dt>
            <dd>leanSPHINCS, stateless</dd>
          </dl>
          {!acct.deployed ? (
            <div className="qz-small qz-muted">Deploy the account first.</div>
          ) : last ? (
            <div className="qz-small qz-muted">This is the account's last key.</div>
          ) : (
            <button
              className="qz-btn ghost"
              style={{ alignSelf: "flex-start" }}
              disabled={busy}
              onClick={() =>
                run(async (p) => {
                  const done = await rotate(wallet, store, p);
                  refresh();
                  return done;
                })
              }
            >
              Switch to key {d.generation + 2} on device
            </button>
          )}
          <StatusLine s={status} />
        </div>
      )}
    </section>
  );
}

// ------------------------------------------------------------ settings

function Settings({ cfg, onSave, extra }: { cfg: QuazarConfig; onSave: (c: QuazarConfig) => void; extra?: React.ReactNode }) {
  const [c, setC] = useState(cfg);
  const [saved, setSaved] = useState(false);
  const field = (label: string, value: string, set: (v: string) => void, mono = true) => (
    <label className="qz-field">
      <span>{label}</span>
      <input className={`qz-input ${mono ? "mono" : ""}`} value={value} onChange={(e) => { setSaved(false); set(e.target.value.trim()); }} />
    </label>
  );
  return (
    <>
      <section className="qz-section">
        <h1 className="qz-h1">Network and device</h1>
        <p className="qz-lede">Where the wallet finds the devnet and the Quazar device.</p>
        <div className="qz-stack">
          <h2 className="qz-h2">Device</h2>
          {field("Bridge URL", c.bridgeUrl, (v) => setC({ ...c, bridgeUrl: v }))}
          <label className="qz-field">
            <span>Hashing on the device</span>
            <select className="qz-select" value={c.engine} onChange={(e) => { setSaved(false); setC({ ...c, engine: Number(e.target.value) }); }}>
              <option value={2}>Keccak engine and CPU together (fastest, about 4 s)</option>
              <option value={1}>Keccak engine only</option>
              <option value={0}>CPU only</option>
            </select>
          </label>
          <h2 className="qz-h2" style={{ marginTop: 10 }}>Network</h2>
          {field("Devnet RPC URL", c.rpcUrl, (v) => setC({ ...c, rpcUrl: v }))}
          {field("Block explorer URL", c.explorerUrl, (v) => setC({ ...c, explorerUrl: v }))}
          {field("Chain ID", String(c.chainId), (v) => setC({ ...c, chainId: Number(v) || c.chainId }))}
          <h2 className="qz-h2" style={{ marginTop: 10 }}>Contracts</h2>
          {field("Account factory", c.contracts.accountFactory, (v) => setC({ ...c, contracts: { ...c.contracts, accountFactory: v as Address } }))}
          {field("Multisig factory", c.contracts.multisigFactory, (v) => setC({ ...c, contracts: { ...c.contracts, multisigFactory: v as Address } }))}
          <div className="qz-row">
            <button className="qz-btn" onClick={() => { onSave(c); setSaved(true); }}>
              Save settings
            </button>
            {saved && <span className="qz-small" style={{ color: "var(--go)" }}>Settings saved</span>}
          </div>
        </div>
      </section>
      {extra && <section className="qz-section">{extra}</section>}
    </>
  );
}

// ------------------------------------------------------------ first launch: connect a Quazar

type Gate = "checking" | "no-device" | "setup" | "locked" | "pin" | "new" | "ready";

function Onboarding({
  gate,
  cfg,
  store,
  popup,
  onRetry,
  onReady,
}: {
  gate: Gate;
  cfg: QuazarConfig;
  store: Store | null;
  popup: boolean;
  onRetry: () => void;
  onReady: () => void;
}) {
  const { status, busy, run } = useTask();
  const [preview, setPreview] = useState<{ address: Address; deployed: boolean; balance: bigint } | null>(null);
  // look for the device every 3 s until it answers
  useEffect(() => {
    if (gate !== "no-device") return;
    const t = setInterval(onRetry, 3000);
    return () => clearInterval(t);
  }, [gate, onRetry]);
  useEffect(() => {
    if (gate !== "new") return;
    const w = new QuazarWallet(cfg, 0);
    Promise.all([w.accountState(), w.deviceStatus()])
      .then(([st]) => setPreview({ address: st.address, deployed: st.deployed, balance: st.balance }))
      .catch(() => setPreview(null));
  }, [gate, cfg]);
  const found = gate === "new" || gate === "setup" || gate === "pin" || gate === "locked";
  return (
    <div className={`qz ${popup ? "qz-popup" : "qz-web"}`}>
      <style>{CSS}</style>
      <header className="qz-bar">
        <span className="qz-mark">QUAZAR</span>
        <div className="qz-bar-right">
          <span className={`qz-led ${found ? "on" : gate === "no-device" ? "off" : ""}`}>{found ? "Device" : "No device"}</span>
        </div>
      </header>
      <main className="qz-welcome">
        <div className="qz-lcd qz-welcome-lcd" aria-hidden>
          <div className="qz-lcd-label">
            <span>
              {gate === "setup"
                ? "New Quazar found"
                : found
                  ? "Quazar found"
                  : gate === "checking"
                    ? "Looking for a Quazar"
                    : "Waiting for a Quazar"}
            </span>
            <span>{found && preview ? "Account 1" : ""}</span>
          </div>
          <div className="qz-lcd-value">
            <SevenSeg value={found && preview ? lcdEth(preview.balance) : "----"} height={popup ? 38 : 52} ghost={found ? undefined : "var(--lcd-ghost)"} />
            {found && preview && <span className="qz-lcd-unit">ETH</span>}
          </div>
        </div>
        {gate === "setup" ? (
          <>
            <h1 className="qz-h1">Set up your Quazar</h1>
            <p className="qz-lede">
              This Quazar has no wallet yet. Your recovery words and keys are made, shown and kept on the device itself; this app only
              ever sees public keys and addresses. Choose how to start:
            </p>
            <div className="qz-stack">
              <div className="qz-row">
                <button
                  className="qz-btn"
                  disabled={busy}
                  onClick={() =>
                    run(async (p) => {
                      p("Look at the Quazar: it shows your 24 recovery words, 6 per page. Write them on paper.");
                      await new QuazarWallet(cfg, 0).deviceNewWallet();
                      onRetry();
                      return "Wallet created on the device";
                    })
                  }
                >
                  Create a new wallet
                </button>
                <span className="qz-small qz-muted">The device makes the wallet and shows the 24 words on its own screen.</span>
              </div>
              <div className="qz-row">
                <button
                  className="qz-btn ghost"
                  disabled={busy}
                  onClick={() =>
                    run(async (p) => {
                      p("Enter your 24 recovery words on the Quazar with its two buttons (about 12 presses a word)...");
                      await new QuazarWallet(cfg, 0).deviceRestore();
                      onRetry();
                      return "Wallet restored on the device";
                    })
                  }
                >
                  Restore from recovery words
                </button>
                <span className="qz-small qz-muted">You type nothing here: the words go in on the device.</span>
              </div>
              <StatusLine s={status} />
            </div>
          </>
        ) : gate === "locked" ? (
          <>
            <h1 className="qz-h1">Your Quazar is locked</h1>
            <p className="qz-lede">
              The tripwire wire between pin 4 and pin 5 was cut or taken out, so the device locked itself. Putting the wire back does not
              unlock it. Make sure the wire is in place, then reset the PIN with your 24 recovery words on the device.
            </p>
            <div className="qz-row">
              <button
                className="qz-btn"
                disabled={busy}
                onClick={() =>
                  run(async (p) => {
                    p("Enter your 24 recovery words on the device, then a new PIN...");
                    await new QuazarWallet(cfg, 0).deviceResetPin();
                    onRetry();
                    return "Unlocked";
                  })
                }
              >
                Reset PIN with my 24 words
              </button>
              <button
                className="qz-btn"
                disabled={busy}
                onClick={() =>
                  run(async (p) => {
                    p("Confirm twice on the device to erase this wallet...");
                    await new QuazarWallet(cfg, 0).deviceWipe();
                    onRetry();
                    return "Erased";
                  })
                }
              >
                I lost the words: erase the wallet
              </button>
            </div>
            <p className="qz-lede">Erasing deletes the keys on this device. Without your 24 words the funds on it can't be recovered.</p>
            <StatusLine s={status} />
          </>
        ) : gate === "pin" ? (
          <>
            <h1 className="qz-h1">Set your signing PIN</h1>
            <p className="qz-lede">
              Your Quazar asks for a PIN after you approve each signature, so a lost device can't sign for anyone else. You set it on
              the device with its two buttons: 8 presses, left for 0 and right for 1, then the same 8 again.
            </p>
            <ul className="qz-steps">
              <li>{5} wrong PINs in a row lock signing until you reset the PIN with your 24 recovery words.</li>
              <li>Forgot it later? Settings, Recovery, Forgot PIN.</li>
            </ul>
            <button
              className="qz-btn"
              style={{ alignSelf: "flex-start" }}
              disabled={busy}
              onClick={() =>
                run(async (p) => {
                  p("Choose the PIN on the device (left = 0, right = 1), then enter it again...");
                  await new QuazarWallet(cfg, 0).deviceSetPin();
                  onRetry();
                  return "PIN set";
                })
              }
            >
              Set PIN on the device
            </button>
            <StatusLine s={status} />
          </>
        ) : !found ? (
          <>
            <h1 className="qz-h1">Connect your Quazar</h1>
            <p className="qz-lede">
              This wallet only works with a Quazar hardware wallet. Your keys are made and kept on the device; this app never holds a
              recovery phrase or a private key.
            </p>
            <ol className="qz-steps">
              <li>Plug the Quazar (Dabao board) into this computer over USB-C.</li>
              <li>
                Start the Quazar bridge: <code>tools/quazar_display.py</code>
              </li>
              <li>Keep this page open. It finds the device by itself.</li>
            </ol>
            <div className="qz-row">
              <button className="qz-btn" onClick={onRetry}>
                Look for my Quazar
              </button>
              <span className="qz-small qz-muted">Bridge: {cfg.bridgeUrl}</span>
            </div>
          </>
        ) : (
          <>
            <h1 className="qz-h1">Create your wallet</h1>
            <p className="qz-lede">
              Your recovery words stay on the Quazar: they never reach this app. You can view them again in Settings, Recovery, after
              your PIN, on the device's own screen. Every account and key comes from them.
            </p>
            {preview && (
              <dl className="qz-kv" style={{ margin: 0 }}>
                <dt>Account 1</dt>
                <dd className="qz-address qz-small">
                  <Address value={preview.address} />
                </dd>
                <dt>On chain</dt>
                <dd>{preview.deployed ? "Already deployed" : "Not yet: created when you continue (the devnet faucet pays)"}</dd>
                <dt>Signing</dt>
                <dd>leanSPHINCS signatures</dd>
              </dl>
            )}
            <button
              className="qz-btn"
              style={{ alignSelf: "flex-start" }}
              disabled={busy || !store || !preview}
              onClick={() =>
                run(async (p) => {
                  const w = new QuazarWallet(cfg, 0);
                  const st = await w.accountState();
                  if (!st.deployed) {
                    p("Creating Account 1 on the devnet...");
                    await w.deployAccount();
                  }
                  await store!.set("accounts", [{ index: 0, address: st.address }]);
                  await store!.set("selectedAccount", 0);
                  await store!.set("setupDone", true);
                  onReady();
                })
              }
            >
              Create wallet
            </button>
            <StatusLine s={status} />
          </>
        )}
      </main>
    </div>
  );
}

// ------------------------------------------------------------ the app

export type Tab = "tokens" | "activity";

export function WalletApp({
  store: base,
  mode,
  headerExtra,
  settingsExtra,
  onAccountChange,
}: {
  store: Store;
  mode: "popup" | "web";
  headerExtra?: React.ReactNode;
  settingsExtra?: React.ReactNode;
  /** Called with the new address when the user switches account (the extension tells sites). */
  onAccountChange?: (address: Address) => void;
}) {
  const [cfg, setCfg] = useState<QuazarConfig | null>(null);
  // the connected device's data (accounts, activity, multisigs); settings stay in `base`
  const [store, setStore] = useState<(Store & { id?: string }) | null>(null);
  const [accounts, setAccounts] = useState<{ list: AccountEntry[]; selected: number } | null>(null);
  // a sponsorship link (#sponsor=...) opens the Sponsor section with that request
  const [incoming] = useState(() => {
    try {
      const h = location.hash;
      return h.startsWith("#sponsor=") ? decodeURIComponent(h.slice(9)) : undefined;
    } catch {
      return undefined;
    }
  });
  // the home screen (balance, Send / Receive / Sponsor, then these tabs) or one of the three flows
  const [flow, setFlow] = useState<View | null>(incoming ? "sponsor" : null);
  // which group of Settings is open (null: the list of groups)
  const [group, setGroup] = useState<"key" | "recovery" | "device" | "network" | "sites" | null>(null);
  const [tab, setTab] = useState<Tab>("tokens");
  // the asset Send opens with (set by the Send button on a token's row)
  const [sendAsset, setSendAsset] = useState<Address | "eth" | undefined>();
  // the asset shown on the main balance (picked in the Tokens tab; ETH by default)
  const [asset, setAsset] = useState<Address | "eth">("eth");
  const [tick, setTick] = useState(0);
  // the outcome of the last transaction, shown on the home screen it returns to
  const [sent, setSent] = useState<Status>(null);
  useEffect(() => {
    if (!sent) return;
    const t = setTimeout(() => setSent(null), 12_000);
    return () => clearTimeout(t);
  }, [sent]);
  useEffect(() => {
    loadConfig(base).then(setCfg);
  }, [base]);
  useEffect(() => {
    if (!cfg) return;
    let live = true;
    deviceStore(base, cfg).then((ds) => live && setStore((old) => (old && old.id === ds.id ? old : ds)));
    return () => {
      live = false;
    };
  }, [base, cfg, tick]);
  useEffect(() => {
    if (store) loadAccounts(store).then(setAccounts);
  }, [store]);
  // first launch / no device: the connect-your-Quazar screen comes first
  const [gate, setGate] = useState<Gate>("checking");
  const [gateTick, setGateTick] = useState(0);
  const retry = useCallback(() => setGateTick((t) => t + 1), []);
  useEffect(() => {
    if (!cfg || gate === "ready") return;
    let live = true;
    (async () => {
      const w = new QuazarWallet(cfg, 0);
      // a brand new or erased device has no wallet yet: create or restore one on the device first
      let sec: Awaited<ReturnType<QuazarWallet["deviceSecurity"]>>;
      try {
        sec = await w.deviceSecurity();
      } catch {
        if (live) setGate("no-device");
        return;
      }
      if (sec?.walletSet === false) {
        if (live) setGate("setup");
        return;
      }
      // the tripwire tripped: the device is locked (it refuses everything else, so it must be asked first)
      try {
        if ((await w.deviceTripwire()).tripped) {
          if (live) setGate("locked");
          return;
        }
      } catch {
        // an older firmware without the command: carry on
      }
      try {
        await w.deviceKey();
      } catch {
        if (live) setGate("no-device");
        return;
      }
      // no signing PIN yet (a new or erased device): setting one comes first
      if (sec?.pinSet === false) {
        if (live) setGate("pin");
        return;
      }
      const ds = await deviceStore(base, cfg);
      // returning devices (accounts saved before onboarding existed) count as set up
      const done = (await ds.get<boolean>("setupDone")) || ((await ds.get<AccountEntry[]>("accounts")) ?? []).length > 0;
      if (!live) return;
      setStore((old) => (old && old.id === ds.id ? old : ds));
      // no "create your wallet" step after the PIN: the home page opens at once, and the account is made on the
      // devnet in the background (see `ensureAccount` below)
      void done;
      setGate("ready");
    })();
    return () => {
      live = false;
    };
  }, [base, cfg, gateTick, gate]);
  const selected = accounts?.selected ?? 0;
  const wallet = useMemo(() => (cfg ? new QuazarWallet(cfg, selected) : null), [cfg, selected]);
  const refresh = useCallback(() => setTick((t) => t + 1), []);
  // a transaction went out: back to the home screen (balance + actions), with its Activity tab open
  const onSent = useCallback<Done>((text, ok) => {
    setTick((t) => t + 1);
    setSent({ kind: ok ? "ok" : "err", text });
    setTab("activity");
    setFlow(null);
  }, []);
  const tokenList = useTokens(store, cfg);
  const acct = useAccount(wallet ?? new QuazarWallet(DEFAULT_CONFIG), tick);
  const balances = useTokenBalances(wallet, acct.address, tokenList.all, tick);
  const selToken = asset === "eth" ? undefined : tokenList.all.find((t) => t.address.toLowerCase() === asset.toLowerCase());
  const selBal = selToken ? balances[selToken.address.toLowerCase()] : undefined;
  // the device's own home screen follows the asset picked here (ETH goes back to its default)
  useEffect(() => {
    if (!wallet || gate !== "ready" || !acct.address || !acct.device) return;
    if (selToken && selBal === undefined) return; // wait for the balance
    wallet
      .deviceAsset(selToken ? { symbol: selToken.symbol, decimals: selToken.decimals, amount: selBal! } : null)
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wallet, gate, acct.address, !!acct.device, selToken?.address, selBal, tick]);
  const lcd = selToken ? (selBal !== undefined ? lcdUnits(selBal, selToken.decimals) : "-.----") : acct.balance !== undefined ? lcdEth(acct.balance) : "-.----";
  // before the early returns below: hooks must run on every render
  const security = useSecurity(wallet, !!acct.device, tick);
  // another device or another wallet than last time (deviceStore notices)
  const [changed, setChanged] = useState(false);
  useEffect(() => {
    base.get<boolean>("deviceChanged").then((c) => setChanged(!!c));
  }, [base, store]);
  // remember the address of the account in use (the first one is added on first run)
  useEffect(() => {
    if (gate !== "ready" || !store || !accounts || !acct.address || accounts.list.some((a) => a.index === selected)) return;
    const list = [...accounts.list, { index: selected, address: acct.address }].sort((a, b) => a.index - b.index);
    store.set("accounts", list);
    setAccounts({ list, selected });
  }, [accounts, acct.address, selected, store, gate]);
  // every account the wallet creates is deployed at once (on the devnet the faucet pays), so
  // there is no deploy step to see: a new account appears as "Setting up", then it is ready
  // The data above is loaded from the first render, while the set-up screens are still up (a device with no
  // wallet answers "no wallet"): load it again the moment the home page opens, so no old error stays.
  // The saved accounts are those of the device this store belongs to: after a new wallet they are read again
  // (the set-up screen's "continue" used to do this), or the old wallet's address would still be shown.
  useEffect(() => {
    if (gate !== "ready") return;
    if (store) loadAccounts(store).then(setAccounts);
    refresh();
  }, [gate, store, refresh]);
  // The device has made Account 1's key; its account contract is deployed on the devnet (the faucet pays) once,
  // in the background, when the home page first opens: there is no step for it.
  const ensured = useRef("");
  useEffect(() => {
    if (gate !== "ready" || !store || !cfg || !acct.address || ensured.current === acct.address) return;
    ensured.current = acct.address;
    (async () => {
      try {
        const w = new QuazarWallet(cfg, selected);
        const st = await w.accountState();
        if (!st.deployed) await w.deployAccount();
        await store.set("setupDone", true);
        refresh();
      } catch {
        ensured.current = ""; // the devnet or the device wasn't ready: tried again on the next refresh
      }
    })();
  }, [gate, store, cfg, acct.address, selected, refresh]);
  // Accounts 2 and 3 used to be made automatically after the first set-up. Each one has the device build a
  // whole leanSPHINCS key (about 45 s, during which it answers nothing else), so they are made only when
  // "Add account" asks for them; `seedMore` stays false.
  const [seedMore] = useState(false);
  const seeding = useRef(false);
  useEffect(() => {
    if (!seedMore || gate !== "ready" || !cfg || !store || seeding.current) return;
    seeding.current = true;
    (async () => {
      for (const index of [1, 2]) {
        try {
          const w = new QuazarWallet(cfg, index);
          const address = await w.accountAddress(); // the device builds this account's key (about 20 s on the chip)
          await w.deployAccount().catch(() => {}); // the devnet faucet pays; the key stays valid if this fails
          const list = (await store.get<AccountEntry[]>("accounts")) ?? [];
          if (!list.some((a) => a.index === index)) {
            const next = [...list, { index, address }].sort((a, b) => a.index - b.index);
            await store.set("accounts", next);
            setAccounts((old) => (old ? { ...old, list: next } : old));
          }
        } catch {
          break; // the device is busy or gone: "Add account" in the menu still makes them
        }
      }
    })();
  }, [seedMore, gate, cfg, store]);
  const deployTried = useRef(new Set<string>());
  const [setup, setSetup] = useState<Status>(null);
  useEffect(() => {
    if (!wallet || gate !== "ready" || !acct.address || acct.deployed !== false) return;
    const key = acct.address.toLowerCase();
    if (deployTried.current.has(key)) return;
    deployTried.current.add(key);
    setSetup({ kind: "info", text: "Setting up your account (the devnet faucet pays)..." });
    wallet
      .deployAccount()
      .then(() => {
        setSetup({ kind: "ok", text: "Your account is ready." });
        refresh();
        setTimeout(() => setSetup(null), 2500);
      })
      .catch((e: any) => {
        deployTried.current.delete(key); // Refresh tries again
        setSetup({ kind: "err", text: `Couldn't set up the account: ${e?.message ?? e}. Refresh to try again.` });
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wallet, gate, acct.address, acct.deployed, tick]);
  if (cfg && gate !== "ready")
    return (
      <Onboarding
        gate={gate}
        cfg={cfg}
        store={store}
        popup={mode === "popup"}
        onRetry={retry}
        onReady={() => {
          if (store) loadAccounts(store).then(setAccounts);
          setGate("ready");
          refresh();
        }}
      />
    );
  if (!cfg || !wallet || !accounts || !store) return null;

  const select = async (index: number) => {
    setFlow(null);
    setAsset("eth");
    await store.set("selectedAccount", index);
    setAccounts({ ...accounts, selected: index });
    const a = accounts.list.find((x) => x.index === index);
    if (a) onAccountChange?.(a.address);
  };
  const add = async () => {
    const used = new Set(accounts.list.map((a) => a.index));
    const index = Array.from({ length: MAX_ACCOUNTS }, (_, i) => i).find((i) => !used.has(i));
    if (index === undefined) throw new Error(`The device has ${MAX_ACCOUNTS} accounts; all are added.`);
    const address = await new QuazarWallet(cfg, index).accountAddress();
    const list = [...accounts.list, { index, address }].sort((a, b) => a.index - b.index);
    await store.set("accounts", list);
    await store.set("selectedAccount", index);
    setAccounts({ list, selected: index });
    onAccountChange?.(address);
  };
  const popup = mode === "popup";
  const tabs: [Tab, string][] = [
    ["tokens", "Tokens"],
    ["activity", "Activity"],
  ];
  const deviceUp = !!acct.device;
  return (
    <div className={`qz ${popup ? "qz-popup" : "qz-web"}`}>
      <style>{CSS}</style>
      <header className="qz-bar">
        <span className="qz-mark">QUAZAR</span>
        <div className="qz-bar-right">
          <span className={`qz-led ${acct.address ? "on" : acct.error ? "off" : ""}`}>{cfg.chainName}</span>
          <span className={`qz-led ${deviceUp ? "on" : acct.address || acct.error ? "off" : ""}`}>{deviceUp ? "Device" : "No device"}</span>
          <button className="qz-iconbtn" title="Settings" aria-label="Settings" aria-pressed={flow === "settings"} onClick={() => {
              setGroup(null);
              setFlow("settings");
            }}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z" />
            </svg>
          </button>
          {headerExtra}
        </div>
      </header>
      <div className="qz-layout">
        {flow ? (
          <>
            <div className="qz-flowbar">
              <button className="qz-btn ghost small" onClick={() => (flow === "settings" && group ? setGroup(null) : setFlow(null))}>
                ← Back
              </button>
              {flow === "settings" ? (
                <span className="qz-flowbar-title">
                  {group
                    ? `Settings · ${{ key: "Signing key", recovery: "Recovery", device: "Device check", network: "Network and device", sites: "Connected sites" }[group]}`
                    : "Settings"}
                </span>
              ) : (
                <span className="qz-flowbar-bal qz-mono qz-small qz-muted">
                  {accountName(selected)} · {acct.balance !== undefined ? eth(acct.balance) : "-"} ETH
                </span>
              )}
            </div>
            <main className="qz-main">
              {flow === "send" && (
                <Send
                  key={`${selected}-${sendAsset ?? "eth"}`}
                  wallet={wallet}
                  store={store}
                  refresh={refresh}
                  onSent={onSent}
                  accounts={accounts.list}
                  balance={acct.balance}
                  tokens={tokenList.all}
                  initialAsset={sendAsset}
                />
              )}
              {flow === "receive" && <Receive key={selected} wallet={wallet} address={acct.address} name={accountName(selected)} chainName={cfg.chainName} refresh={refresh} />}
              {flow === "sponsor" && <Sponsor key={selected} wallet={wallet} store={store} me={acct.address} refresh={refresh} onSent={onSent} incoming={incoming} />}
              {flow === "multisig" && <Multisig key={selected} wallet={wallet} store={store} me={acct.address} refresh={refresh} onSent={onSent} tokens={tokenList.all} />}
              {flow === "settings" && !group && (
                <section className="qz-section">
                  <Menu
                    items={[
                      { label: "Signing key", onClick: () => setGroup("key") },
                      { label: "Recovery", disabled: !deviceUp, onClick: () => setGroup("recovery") },
                      { label: "Device check", onClick: () => setGroup("device") },
                      { label: "Network and device", onClick: () => setGroup("network") },
                      ...(settingsExtra ? [{ label: "Connected sites", onClick: () => setGroup("sites") }] : []),
                    ]}
                  />
                </section>
              )}
              {flow === "settings" && group === "key" && <KeySection wallet={wallet} store={store} acct={acct} refresh={refresh} />}
              {flow === "settings" && group === "device" && <DeviceCheck sec={security.sec} error={security.error} deviceUp={deviceUp} />}
              {flow === "settings" && group === "sites" && settingsExtra && <section className="qz-section">{settingsExtra}</section>}
              {flow === "settings" && group === "recovery" && deviceUp && (
                <RecoverySection
                  wallet={wallet}
                  generation={acct.device?.generation ?? 0}
                  refresh={refresh}
                  onEraseAll={async () => {
                    await base.clear?.(["config"]);
                    setStore(null);
                    setAccounts(null);
                    setGate("checking");
                    retry();
                  }}
                  onWalletChanged={() => {
                    // another seed: the device store and accounts follow the new device key
                    setGate("checking");
                    retry();
                  }}
                />
              )}
              {flow === "settings" && group === "network" && (
                <Settings
                  cfg={cfg}
                  onSave={async (c) => {
                    await base.set("config", { ...c, build: buildStamp() });
                    setCfg(c);
                    refresh();
                  }}
                  />
              )}
            </main>
          </>
        ) : (
          <>
            <DevicePanel
              acct={acct}
              lcd={lcd}
              unit={selToken?.symbol ?? "ETH"}
              popup={popup}
              security={security.sec}
              notice={setup}
              onAction={(f) => {
                if (f === "send") setSendAsset(selToken ? asset : "eth");
                setSent(null);
                setFlow(f);
              }}
              switcher={<AccountSwitcher list={accounts.list} selected={selected} onSelect={select} onAdd={add} />}
            />
            {changed && (
              <div className="qz-notice warn" role="status">
                <b>A different wallet than last time.</b> Another Quazar, or this one restored, erased or on a passphrase. Its accounts
                and activity are kept apart from the other wallet's.{" "}
                <button
                  className="qz-btn small ghost"
                  onClick={() => {
                    base.set("deviceChanged", false);
                    setChanged(false);
                  }}
                >
                  OK
                </button>
              </div>
            )}
            {sent && <StatusLine s={sent} />}
            <nav className="qz-nav" aria-label="Sections">
              {tabs.map(([t, label]) => (
                <button key={t} aria-current={tab === t ? "page" : undefined} onClick={() => setTab(t)}>
                  {label}
                </button>
              ))}
            </nav>
            <main className="qz-main">
              {tab === "tokens" && (
                <Tokens
                  wallet={wallet}
                  address={acct.address}
                  ethBalance={acct.balance}
                  tokens={tokenList.all}
                  builtin={tokenList.builtin}
                  balances={balances}
                  selected={selToken ? asset : "eth"}
                  onSelect={setAsset}
                  onAdd={tokenList.add}
                  onRemove={tokenList.remove}
                  refresh={refresh}
                />
              )}
              {tab === "activity" && <Activity store={store} cfg={cfg} tick={tick} account={selected} wallet={wallet} accounts={accounts.list} />}
            </main>
          </>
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

/** A "Sign in with Ethereum" message (EIP-4361), parsed; null for any other text. */
export function parseSiwe(text: string): {
  domain: string;
  address: string;
  statement?: string;
  uri?: string;
  chainId?: string;
  nonce?: string;
  expires?: string;
} | null {
  const m = /^(\S+) wants you to sign in with your Ethereum account:\n(0x[0-9a-fA-F]{40})\n/.exec(text);
  if (!m) return null;
  const field = (name: string) => new RegExp(`^${name}: (.+)$`, "m").exec(text)?.[1];
  const body = text.slice(m[0].length).split("\n");
  // the statement sits between the blank line after the address and the next blank line
  const statement = body[0] === "" && body[1] && !/^[A-Z][A-Za-z ]*: /.test(body[1]) ? body[1] : undefined;
  return { domain: m[1], address: m[2], statement, uri: field("URI"), chainId: field("Chain ID"), nonce: field("Nonce"), expires: field("Expiration Time") };
}

/** The calls of an EIP-5792 `wallet_sendCalls` request. */
export function sendCallsOf(r: DappRequest): { to: Address; value: bigint; data: Hex }[] {
  const calls: any[] = r.params?.[0]?.calls ?? [];
  return calls.map((c) => ({ to: c.to as Address, value: BigInt(c.value ?? 0), data: (c.data ?? "0x") as Hex }));
}

export function describeRequest(r: DappRequest): { title: string; rows: [string, string][] } {
  switch (r.method) {
    case "wallet_sendCalls": {
      const calls = sendCallsOf(r);
      return {
        title: calls.length === 1 ? "Send transaction" : `Send ${calls.length} transactions`,
        rows: [
          ["Site", r.origin],
          ["In one go", calls.length === 1 ? "1 call" : `${calls.length} calls, one signature`],
          ...calls.map((c, i): [string, string] => [
            `Call ${i + 1}`,
            `${eth(c.value)} ETH to ${c.to}${c.data !== "0x" ? ` with ${c.data.slice(0, 10)}... (${(c.data.length - 2) / 2} bytes)` : ""}`,
          ]),
        ],
      };
    }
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
      const siwe = parseSiwe(text);
      if (siwe) {
        let host = "";
        try {
          host = new URL(r.origin).host;
        } catch {}
        const rows: [string, string][] = [
          ["Site", r.origin],
          ["Signing in to", siwe.domain],
          ["Account", siwe.address],
        ];
        if (siwe.statement) rows.push(["Statement", siwe.statement]);
        if (siwe.chainId) rows.push(["Chain", siwe.chainId]);
        if (siwe.nonce) rows.push(["Nonce", siwe.nonce]);
        if (siwe.expires) rows.push(["Expires", siwe.expires]);
        // a sign-in message made for another site is the classic phishing signature
        if (host && siwe.domain !== host) rows.push(["Warning", `This message is for ${siwe.domain}, but the request comes from ${host}. Don't sign it.`]);
        return { title: "Sign in with Ethereum", rows };
      }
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
  const tx = request.method === "eth_sendTransaction" ? request.params?.[0] ?? {} : null;
  return (
    <div className="qz qz-popup qz-window">
      <style>{CSS}</style>
      <header className="qz-bar">
        <span className="qz-mark">QUAZAR</span>
        <div className="qz-bar-right">{needsDevice ? "Signature request" : "Connection request"}</div>
      </header>
      <div className="qz-approve-body">
        <div>
          <h1 className="qz-h1">{d.title}</h1>
          <div className="qz-site">{request.origin}</div>
        </div>
        {tx && (
          <div className="qz-lcd">
            <div className="qz-lcd-label">
              <span>Amount</span>
            </div>
            <div className="qz-lcd-value">
              <SevenSeg value={lcdEth(BigInt(tx.value ?? 0))} height={34} />
              <span className="qz-lcd-unit">ETH</span>
            </div>
          </div>
        )}
        <dl className="qz-kv" style={{ margin: 0 }}>
          {d.rows
            .filter(([k]) => k !== "Site" && !(tx && k === "Value"))
            .map(([k, v]) => (
              <React.Fragment key={k}>
                <dt>{k}</dt>
                <dd>
                  {k === "To" && isAddress(v) ? (
                    <span className="qz-address qz-small">
                      <Address value={v} />
                    </span>
                  ) : k === "Warning" ? (
                    <span style={{ color: "var(--stop)", fontWeight: 600 }}>{v}</span>
                  ) : k === "Account" && isAddress(v) ? (
                    <span className="qz-address qz-small">
                      <Address value={v} />
                    </span>
                  ) : k === "Message" && request.method === "personal_sign" ? (
                    <div className="qz-quote">{v}</div>
                  ) : k === "Message" ? (
                    <pre className="qz-code">{v}</pre>
                  ) : (
                    v
                  )}
                </dd>
              </React.Fragment>
            ))}
        </dl>
        {needsDevice && (
          <div className="qz-small qz-muted">
            Continue, then check the same details on the Quazar screen and approve there. Nothing is signed without it.
          </div>
        )}
        <StatusLine s={status} />
        <div className="qz-approve-actions">
          <button className="qz-btn stop" disabled={busy} onClick={onReject}>
            Reject
          </button>
          <button className="qz-btn go" disabled={busy} onClick={() => run(onApprove)}>
            {request.method === "personal_sign" && d.title === "Sign in with Ethereum" ? "Sign in on device" : needsDevice ? "Continue on device" : "Connect"}
          </button>
        </div>
      </div>
    </div>
  );
}

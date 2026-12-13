// Clear signing (ERC-7730) for the device: pick, for a transaction, the signed descriptors and
// tokens it needs from the release made by tools/clear-release.mjs (clear.json). The device
// checks every entry's Merkle proof against the release root and the root's signature by the
// release key built into its firmware, so this only chooses what to send: leaving an entry out
// shows that call the old way, and an entry changed here makes the device refuse the bundle.
import release from "./clear.json";
import type { Hex } from "viem";

interface Entry {
  kind: "descriptor" | "token";
  chain: number;
  address: string;
  selector?: string;
  symbol?: string;
  leaf: string;
  proof: string[];
}

const ANY = "0x" + "77".repeat(20);
/** What the device takes in one SIGN_TX bundle (its message limit leaves room for the transaction). */
const MAX_BYTES = 8000;

export const clearRelease = release as { root: Hex; signature: Hex; entries: Entry[] };

const bytes = (h: string) => (h.slice(2).match(/../g) ?? []).map((b) => parseInt(b, 16));

/** The bundle (hex, for `device.signTx`'s `clear`) for calls to `chain`: `to` and calldata each; null if nothing applies. */
export function clearBundle(chain: number, calls: { to: string; data: string }[]): Hex | null {
  const pick: Entry[] = [];
  const seen = new Set<string>();
  const add = (e: Entry) => !seen.has(e.leaf) && (seen.add(e.leaf), pick.push(e));
  for (const c of calls) {
    if (c.data.length < 10) continue;
    const sel = c.data.slice(0, 10).toLowerCase();
    const to = c.to.toLowerCase();
    const mine = clearRelease.entries.filter((e) => e.kind === "descriptor" && e.chain === chain && e.selector === sel);
    for (const e of mine.filter((e) => e.address === to)) add(e);
    if (!mine.some((e) => e.address === to)) for (const e of mine.filter((e) => e.address === ANY)) add(e);
  }
  if (!pick.length) return null;
  const named = calls.map((c) => c.to + c.data).join("").toLowerCase();
  // calls inside the calls (a router's or a multicall's inner calls): a descriptor whose selector appears in
  // the data and whose contract is any contract or one the data names
  for (const e of clearRelease.entries) {
    if (e.kind === "descriptor" && e.chain === chain && e.selector && named.includes(e.selector.slice(2)) && (e.address === ANY || named.includes(e.address.slice(2)))) add(e);
  }
  // the tokens the calls name: their target or an address in their data
  for (const e of clearRelease.entries) if (e.kind === "token" && e.chain === chain && named.includes(e.address.slice(2))) add(e);
  const out: number[] = [];
  let n = 0;
  for (const e of pick) {
    const leaf = bytes(e.leaf);
    const size = 1 + e.proof.length * 32 + 2 + leaf.length;
    if (out.length + size + 1 > MAX_BYTES) continue;
    out.push(e.proof.length, ...e.proof.flatMap(bytes), leaf.length >> 8, leaf.length & 255, ...leaf);
    n++;
  }
  return n ? (("0x" + [n, ...out].map((b) => b.toString(16).padStart(2, "0")).join("")) as Hex) : null;
}

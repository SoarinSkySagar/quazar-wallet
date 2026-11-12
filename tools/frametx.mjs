// Minimal EIP-8141 frame-transaction encoding (type 0x06), as spoken by ethrex
// bogota-devnet-2:
//   0x06 || rlp([chain_id, nonce_keys, nonce_seq, sender, frames, signatures,
//                [max_fee, max_priority_fee_per_gas], blob_versioned_hashes])
//   frame     = [mode, flags, target|empty, [execution_gas, state_gas], value, data]
//   signature = [scheme, signer|empty, msg, signature]
// sig_hash = keccak(encoding with every empty-msg signature replaced by its byte length).
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

export const MODE = { DEFAULT: 0, VERIFY: 1, SENDER: 2 };
export const SCHEME = { ARBITRARY: 0, SECP256K1: 1, P256: 2 };

export const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};
export const intToBytes = (n) => {
  n = BigInt(n);
  if (n === 0n) return new Uint8Array();
  let h = n.toString(16);
  if (h.length % 2) h = "0" + h;
  return hexToBytes(h);
};
const lenPrefix = (len, short, long) => {
  if (len < 56) return Uint8Array.of(short + len);
  const l = intToBytes(len);
  return concat(Uint8Array.of(long + l.length), l);
};
export function rlp(x) {
  if (Array.isArray(x)) {
    const body = concat(...x.map(rlp));
    return concat(lenPrefix(body.length, 0xc0, 0xf7), body);
  }
  const b = x instanceof Uint8Array ? x : intToBytes(x);
  if (b.length === 1 && b[0] < 0x80) return b;
  return concat(lenPrefix(b.length, 0x80, 0xb7), b);
}
export const hex = (b) => "0x" + bytesToHex(b);
export const bytes = (h) => hexToBytes((h || "0x").replace(/^0x/, ""));
const addr = (a) => (a ? bytes(a) : new Uint8Array());

/** tx: {chainId, nonceKeys, nonceSeq, sender, frames:[{mode,flags,target,gas,stateGas,value,data}], maxFee, maxPriority} */
export function encode(tx, sigs) {
  return concat(
    Uint8Array.of(0x06),
    rlp([
      tx.chainId,
      tx.nonceKeys,
      tx.nonceSeq,
      addr(tx.sender),
      tx.frames.map((f) => [f.mode, f.flags, addr(f.target), [f.gas, f.stateGas ?? 0n], f.value ?? 0n, bytes(f.data)]),
      sigs.map((s) => [s.scheme, addr(s.signer), s.msg ?? new Uint8Array(), s.signature]),
      [tx.maxFee, tx.maxPriority],
      [],
    ]),
  );
}

/** Canonical sig hash: empty-msg signatures elided to their length. */
export function sigHash(tx, sigs) {
  const elided = sigs.map((s) => ((s.msg ?? new Uint8Array()).length === 0 ? { ...s, signature: intToBytes(s.signature.length) } : s));
  return keccak_256(encode(tx, elided));
}

let id = 0;
export async function rpc(url, method, params = []) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}${j.error.data ? " " + JSON.stringify(j.error.data) : ""}`);
  return j.result;
}

export async function waitReceipt(url, hash, tries = 60) {
  for (let i = 0; i < tries; i++) {
    const rc = await rpc(url, "eth_getTransactionReceipt", [hash]);
    if (rc) return rc;
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`tx ${hash} not mined`);
}

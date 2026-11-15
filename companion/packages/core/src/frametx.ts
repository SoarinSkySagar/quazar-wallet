// EIP-8141 frame transactions (type 0x06) as spoken by ethrex bogota-devnet-2:
//   0x06 || rlp([chain_id, nonce_keys, nonce_seq, sender, frames, signatures,
//                [max_fee, max_priority_fee_per_gas], blob_versioned_hashes])
//   frame     = [mode, flags, target|empty, [execution_gas, state_gas], value, data]
//   signature = [scheme, signer|empty, msg, signature]
// The sig hash is keccak(encoding with every empty-msg signature replaced by its length).
import { keccak256, toRlp, type Address, type Hex } from "viem";

export const MODE = { DEFAULT: 0, VERIFY: 1, SENDER: 2 } as const;
export const SCHEME = { ARBITRARY: 0, SECP256K1: 1, P256: 2 } as const;
/** A leanSPHINCS signature. */
export const SIG_LEN = 7740;

export interface Frame {
  mode: number;
  flags: number;
  target: Address | null;
  gas: bigint;
  stateGas: bigint;
  value: bigint;
  data: Hex;
}

export interface FrameTx {
  chainId: bigint;
  nonceSeq: bigint;
  sender: Address;
  frames: Frame[];
  maxFee: bigint;
  maxPriority: bigint;
  /** leanSPHINCS (ARBITRARY) signature entries: 1, or 2 with a gas sponsor (sender = 0, sponsor = 1). */
  sigCount?: number;
}

/** RLP integer: minimal big-endian bytes, empty for zero. */
export function intHex(n: bigint | number): Hex {
  const v = BigInt(n);
  if (v === 0n) return "0x";
  let h = v.toString(16);
  if (h.length % 2) h = "0" + h;
  return `0x${h}`;
}

function encode(tx: FrameTx, signatures: (Hex | number)[]): Hex {
  const body = toRlp([
    intHex(tx.chainId),
    [], // nonce_keys: empty = account nonce
    intHex(tx.nonceSeq),
    tx.sender,
    tx.frames.map((f) => [
      intHex(f.mode),
      intHex(f.flags),
      f.target ?? "0x",
      [intHex(f.gas), intHex(f.stateGas)],
      intHex(f.value),
      f.data,
    ]),
    signatures.map((sig): Hex[] => [intHex(SCHEME.ARBITRARY), "0x", "0x", typeof sig === "number" ? intHex(sig) : sig]),
    [intHex(tx.maxFee), intHex(tx.maxPriority)],
    [],
  ]);
  return `0x06${body.slice(2)}`;
}

/** The bytes the sig hash covers (leanSPHINCS signature elided to its length): what the device
 *  hashes and decodes itself. */
export function sigHashPreimage(tx: FrameTx): Hex {
  return encode(tx, Array(tx.sigCount ?? 1).fill(SIG_LEN));
}

export function sigHash(tx: FrameTx): Hex {
  return keccak256(sigHashPreimage(tx));
}

/** Signed transaction, ready for eth_sendRawTransaction: one leanSPHINCS signature, or the sender's
 *  and the sponsor's for a sponsored tx. */
export function encodeSigned(tx: FrameTx, signature: Hex | Hex[]): Hex {
  const sigs = Array.isArray(signature) ? signature : [signature];
  if (sigs.length !== (tx.sigCount ?? 1)) throw new Error(`expected ${tx.sigCount ?? 1} signatures`);
  for (const s of sigs) if ((s.length - 2) / 2 !== SIG_LEN) throw new Error("leanSPHINCS signature must be 7,740 bytes");
  return encode(tx, sigs);
}

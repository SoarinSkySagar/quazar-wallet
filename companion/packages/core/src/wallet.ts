import { clearBundle, clearRelease } from "./clear";
import {
  createWalletClient,
  decodeEventLog,
  decodeFunctionResult,
  defineChain,
  encodeEventTopics,
  encodeFunctionData,
  hashDomain,
  hashStruct,
  http,
  keccak256,
  parseEther,
  stringToHex,
  toHex,
  type Abi,
  type Address,
  type Hex,
  type TypedDataDefinition,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { accountAbi, accountFactoryAbi, multisigAbi, multisigFactoryAbi } from "./abis";
import type { QuazarConfig, TokenInfo } from "./config";
import { encodeSigned, MODE, sigHash, sigHashPreimage, type Frame, type FrameTx } from "./frametx";

export interface Call {
  to: Address;
  value?: bigint;
  data?: Hex;
}

export interface FrameReceipt {
  status: "ok" | "failed" | "skipped";
  gasUsed: bigint;
}

export interface SentTx {
  hash: Hex;
  blockNumber: bigint;
  success: boolean;
  frames: FrameReceipt[];
  gasUsed: bigint;
  signMs: number;
  /** Which account of the device signed it. */
  account: number;
  /** Who paid the gas (the receipt's payer): the sender, or its sponsor. */
  payer?: Address;
}

/** A sponsored transaction the sender signed, waiting for the sponsor to approve paying its
 *  gas. Passed to the sponsor as a code or link (encodeSponsorRequest). */
export interface SponsorRequest {
  v: 1;
  chainId: number;
  sender: Address;
  sponsor: Address;
  /** The frame tx with bigints as decimal strings. */
  tx: Record<string, unknown>;
  senderSig: Hex;
  /** Human summary, e.g. "Send 0.01 ETH to 0x1234...abcd". Shown, never trusted: the device
   *  decodes the tx itself. */
  summary: string;
  created: number;
}

const txToJson = (tx: FrameTx) =>
  JSON.parse(JSON.stringify(tx, (_k, v) => (typeof v === "bigint" ? `${v}n` : v)));
const txFromJson = (j: Record<string, unknown>): FrameTx =>
  JSON.parse(JSON.stringify(j), (_k, v) => (typeof v === "string" && /^\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v));

/** The hash the sponsored tx of `r` will have on chain (its bytes carry only the sender's signature). */
export function sponsoredTxHash(r: SponsorRequest): Hex {
  return keccak256(encodeSigned(txFromJson(r.tx), [r.senderSig]));
}

/** "quazar-sponsor:<base64url JSON>" */
export function encodeSponsorRequest(r: SponsorRequest): string {
  const b64 = btoa(unescape(encodeURIComponent(JSON.stringify(r)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `quazar-sponsor:${b64}`;
}

/** Accepts the code, or a link containing `#sponsor=<code>`. */
export function decodeSponsorRequest(text: string): SponsorRequest {
  let t = text.trim();
  const hash = t.indexOf("#sponsor=");
  if (hash >= 0) t = decodeURIComponent(t.slice(hash + 9));
  if (!t.startsWith("quazar-sponsor:")) throw new QuazarError("That is not a Quazar sponsorship request.");
  const b64 = t.slice(15).replace(/-/g, "+").replace(/_/g, "/");
  const r = JSON.parse(decodeURIComponent(escape(atob(b64)))) as SponsorRequest;
  if (r.v !== 1 || !r.tx || !r.senderSig || !r.sponsor) throw new QuazarError("The sponsorship request is incomplete.");
  return r;
}

export interface DeviceKey {
  pkSeed: Hex;
  pkRoot: Hex;
}

export interface Proposal {
  id: number;
  to: Address;
  value: bigint;
  data: Hex;
  proposer: Address;
  approvals: number;
  executed: boolean;
  approvedByMe: boolean;
}

export interface MultisigInfo {
  address: Address;
  owners: Address[];
  threshold: number;
  balance: bigint;
  proposals: Proposal[];
}

export class QuazarError extends Error {
  constructor(message: string, readonly code?: number) {
    super(message);
  }
}

const VERIFY_GAS = 280_000n;
/** A sponsored tx's prefix: the sender's leanSPHINCS VERIFY plus the sponsor's pay frame, which only
 *  checks the sponsor's approval recorded at the sender (~10k). Together under the 300k budget
 *  (--mempool.max-verify-gas sums every VERIFY frame of the prefix). */
const SPONSORED_VERIFY_GAS = 250_000n;
const PAY_VERIFY_GAS = 40_000n;
const STATE_GAS = 600_000n;
/** Accounts the device can sign for from its one seed (firmware storage.rs). */
export const MAX_ACCOUNTS = 8;
/** Keys per account (generations); the account contract switches between them (rotateKey). */
export const MAX_GENERATIONS = 4;

/** What a token is, for the device screen (sent with SIGN_TX, shown as "from the app"). */
export interface TokenHint {
  address: Address;
  decimals: number;
  symbol: string;
}

const ERC20_META_ABI = [
  { type: "function", name: "decimals", stateMutability: "view", inputs: [], outputs: [{ type: "uint8" }] },
  { type: "function", name: "symbol", stateMutability: "view", inputs: [], outputs: [{ type: "string" }] },
] as const;

const ERC20_ABI = [
  ...ERC20_META_ABI,
  { type: "function", name: "name", stateMutability: "view", inputs: [], outputs: [{ type: "string" }] },
  { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ type: "address" }], outputs: [{ type: "uint256" }] },
  { type: "function", name: "transfer", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }], outputs: [{ type: "bool" }] },
  { type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }], outputs: [] },
] as const;

/** The chip's security state as the firmware read it at boot (CMD_GET_SECURITY). */
export interface DeviceSecurity {
  /** A Baochip (false: the emulator). */
  chip: boolean;
  /** The chip has run developer-signed firmware: its storage (the seed) is not protected. */
  developerMode: boolean;
  paranoid: boolean;
  requirePq: boolean;
  /** Glitch / tamper alarms the chip recorded. */
  possibleAttacks: number;
  seedStorage: "plain" | "wrapped" | "hostfile" | "unknown";
  /** A PIN is set (asked on every start). Missing on older firmware. */
  pinSet?: boolean;
  /** Wrong PINs left before the device erases the wallet. */
  pinTriesLeft?: number;
  /** The device holds a wallet. False on a brand new or erased device; missing on older firmware. */
  walletSet?: boolean;
  /** The wallet in use is the 24 words plus a passphrase. */
  passphrase?: boolean;
  /** `git describe` of the source the firmware was built from. */
  firmware: string;
}

/** Account init code per factory (public, read once from the chain). */
const initCodes = new Map<string, Hex>();

export interface KeyStatus {
  /** Which of the account's keys signs now (0..MAX_GENERATIONS). leanSPHINCS keys are
   *  stateless: there is no signature count. */
  generation: number;
}
/** Sleep; with a signal, wake early when it is aborted (the caller then checks it). */
const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((r) => {
    const t = setTimeout(r, ms);
    signal?.addEventListener("abort", () => (clearTimeout(t), r()), { once: true });
  });

function checkStopped(signal?: AbortSignal) {
  if (signal?.aborted)
    throw new QuazarError("Stopped waiting for a block. The transaction may still be mined: it then shows up in Activity.", WAIT_STOPPED);
}

const RPC_TIMEOUT_MS = 15_000;
/** QuazarError code: the devnet's RPC did not answer (network error or timeout). */
export const RPC_UNREACHABLE = -32098;
/** QuazarError code: the user stopped waiting for a block (the tx may still be mined). */
export const WAIT_STOPPED = -32099;
/** How long a sent transaction is waited for before giving up (it may still be mined later). */
const RECEIPT_TIMEOUT_MS = 180_000;

/** A progress callback. When it carries an AbortSignal (`signal`), aborting it stops the wait for
 *  a block (the UI's "Stop waiting"); signing on the device is not affected. */
export type Progress = ((s: string) => void) & { signal?: AbortSignal };

/** A frame transaction found on chain that involves one of the given accounts. */
export interface ChainTx {
  hash: Hex;
  blockNumber: bigint;
  time: number;
  from: Address;
  /** Who paid the gas: `from`, or a sponsor's account (EIP-8141 pay frame). */
  payer: Address;
  success: boolean;
  calls: { to: Address | null; value: bigint; data: Hex }[];
}

/** The Quazar hardware wallet as seen from a browser: the devnet over JSON-RPC, the Dabao
 *  through the local bridge. Every signature is approved on the device screen. */
export class QuazarWallet {
  private keys = new Map<number, DeviceKey>();
  private gen?: number;
  private address?: Address;
  private rpcId = 0;

  /** `account`: which account of the device's seed this wallet signs for (0..MAX_ACCOUNTS). */
  constructor(
    readonly cfg: QuazarConfig,
    readonly account = 0,
  ) {}

  // ------------------------------------------------------------ transports

  async rpc<T = any>(method: string, params: unknown[] = []): Promise<T> {
    let j: any;
    try {
      // a devnet that stops answering must not hang the app forever (e.g. on the "waiting for a block" screen)
      const r = await fetch(this.cfg.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++this.rpcId, method, params }),
        signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
      });
      j = await r.json();
    } catch (e: any) {
      throw new QuazarError(
        e?.name === "TimeoutError" ? `The devnet did not answer ${method} within ${RPC_TIMEOUT_MS / 1000} s.` : `Can't reach the devnet (${method}).`,
        RPC_UNREACHABLE,
      );
    }
    if (j.error) throw new QuazarError(`${method}: ${j.error.message}`, j.error.code);
    return j.result as T;
  }

  /** Several calls in one JSON-RPC batch (results in order; a failed call gives undefined). */
  private async rpcBatch<T = any>(calls: [string, unknown[]][]): Promise<(T | undefined)[]> {
    if (!calls.length) return [];
    const base = this.rpcId;
    this.rpcId += calls.length;
    let j: any;
    try {
      const r = await fetch(this.cfg.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(calls.map(([method, params], i) => ({ jsonrpc: "2.0", id: base + i + 1, method, params }))),
        signal: AbortSignal.timeout(RPC_TIMEOUT_MS * 2),
      });
      j = await r.json();
    } catch {
      throw new QuazarError("Can't reach the devnet.", RPC_UNREACHABLE);
    }
    if (!Array.isArray(j)) throw new QuazarError(`The devnet refused a batch: ${j?.error?.message ?? "unknown error"}`);
    const byId = new Map<number, any>(j.map((x: any) => [Number(x.id), x]));
    return calls.map((_, i) => byId.get(base + i + 1)?.result as T | undefined);
  }

  async bridge<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    let r: Response;
    try {
      r = await fetch(`${this.cfg.bridgeUrl}/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ method, params }),
      });
    } catch {
      throw new QuazarError("can't reach the Quazar bridge: start tools/quazar_display.py next to the Dabao");
    }
    const j = await r.json();
    if (j.error) {
      // device status codes (firmware protocol.rs): say what happened in the user's terms
      const friendly: Record<number, string> = {
        9: /no decision/.test(j.error.message)
          ? "No decision on the device within 60 s, so nothing was signed."
          : /wrong PIN \((\d+)/.test(j.error.message)
            ? `Wrong PIN on the device (${/wrong PIN \((\d+)/.exec(j.error.message)![1]} tries left). Nothing was signed.`
            : /no PIN entered/.test(j.error.message)
              ? "No PIN entered on the device in time. Nothing was signed."
              : /wrong PIN/.test(j.error.message)
                ? "Wrong PIN on the device. Nothing was changed."
                : /another wallet/.test(j.error.message)
                  ? "Those words belong to another wallet. The PIN is unchanged."
                  : /cancelled/.test(j.error.message)
                    ? "Cancelled on the device."
                    : "You rejected this on the device. Nothing was signed.",
        10: "The device firmware has no approval screen, so it refuses to sign.",
        13: "Set a signing PIN on the device first (Settings, Recovery, or the first-time setup).",
        14: "Signing is locked after 5 wrong PINs. Reset the PIN with your 24 recovery words (Settings, Recovery).",
      };
      // otherwise drop the bridge's status prefix ("bad request: ...") and say who refused
      const text = String(j.error.message).replace(/^[a-z ]+: /, "");
      const plain = j.error.code > 0 ? `The device refused: ${text}.` : text;
      throw new QuazarError(friendly[j.error.code] ?? plain, j.error.code);
    }
    return j.result as T;
  }

  async call<T>(to: Address, abi: Abi, functionName: string, args: unknown[] = []): Promise<T> {
    const data = encodeFunctionData({ abi, functionName, args } as any);
    const out = await this.rpc<Hex>("eth_call", [{ to, data }, "latest"]);
    return decodeFunctionResult({ abi, functionName, data: out } as any) as T;
  }

  // ------------------------------------------------------------ device + account

  /** Choose the signing PIN on the device (twice), or change it (the current PIN first). */
  async deviceSetPin(): Promise<void> {
    await this.bridge("device.setPin");
  }

  /** The tripwire (a wire from pin 4 to pin 5 that the device tests with random patterns; always on, no setting):
   *  `wireOk`: the wire reads right now; `tripped`: the device is locked until the PIN is reset with the 24 words. */
  async deviceTripwire(): Promise<{ armed: boolean; tripped: boolean; wireOk: boolean }> {
    return this.bridge("device.tripwire", { action: "status" });
  }

  /** Forgot the PIN: this wallet's 24 words on the device, then a new PIN. */
  async deviceResetPin(): Promise<void> {
    await this.bridge("device.resetPin");
  }

  // ------------------------------------------------------------ recovery flows (on the device's screen)

  /** The 24 recovery words on the device's screen, after its PIN. Nothing comes back here. */
  async deviceShowPhrase(): Promise<void> {
    await this.bridge("device.showPhrase");
  }

  /** This account's private key (one generation) on the device's screen, after its PIN. Nothing comes back here. */
  async deviceShowKey(generation: number): Promise<void> {
    await this.bridge("device.showKey", { account: this.account, generation });
  }

  /** Restore a wallet: the 24 words are entered on the device, word by word. */
  async deviceRestore(): Promise<void> {
    await this.bridge("device.restore");
  }

  /** A brand new device makes its wallet; its 24 words appear on the device's screen only. */
  async deviceNewWallet(): Promise<void> {
    await this.bridge("device.newWallet");
  }

  /** Erase the device's wallet and PIN: it goes back to waiting for a new wallet or a restore. */
  async deviceWipe(): Promise<void> {
    await this.bridge("device.wipe");
  }

  /** Enter a passphrase on the device: true if a passphrase wallet is now in use. */
  async devicePassphrase(): Promise<boolean> {
    return (await this.bridge<{ passphrase: boolean }>("device.passphrase")).passphrase;
  }

  async deviceInfo(): Promise<string> {
    return (await this.bridge<{ text: string }>("device.info")).text;
  }

  /** The chip's security state; undefined for firmware that predates the report. */
  async deviceSecurity(): Promise<DeviceSecurity | undefined> {
    try {
      return await this.bridge<DeviceSecurity>("device.security");
    } catch (e) {
      // older firmware (unknown command) or an older bridge (unknown method)
      if (e instanceof QuazarError && (e.code === 2 || /unknown (command|method)/i.test(e.message))) return undefined;
      throw e;
    }
  }

  /** The key the account uses now; fails when the device can't be reached. With `home`
   *  (the account's address and balance, read on chain), the device's home screen shows them;
   *  the device checks the address against its own key. */
  async deviceStatus(home?: { address: Address; balance: bigint }): Promise<KeyStatus> {
    const generation = await this.generation();
    if (home) {
      const factory = this.cfg.contracts.accountFactory;
      await this.bridge("device.home", {
        account: this.account,
        balance: home.balance.toString(),
        address: home.address,
        factory,
        verifier: this.cfg.contracts.verifier,
        initCode: await this.accountInitCode(),
      });
    } else {
      await this.bridge("device.status", { account: this.account, generation });
    }
    return { generation };
  }

  /** Tell the device's home screen which token balance to show in place of ETH (`null`: ETH).
   *  Firmware that predates the command just ignores it. */
  async deviceAsset(asset: { symbol: string; decimals: number; amount: bigint } | null): Promise<void> {
    try {
      await this.bridge("device.asset", {
        account: this.account,
        symbol: asset?.symbol ?? "",
        decimals: asset?.decimals ?? 18,
        amount: (asset?.amount ?? 0n).toString(),
      });
    } catch (e) {
      if (e instanceof QuazarError && (e.code === 2 || /unknown (command|method)/i.test(e.message))) return;
      throw e;
    }
  }

  /** The QuazarAccount init code the factory deploys (from its code store, read once). */
  async accountInitCode(): Promise<Hex> {
    const factory = this.cfg.contracts.accountFactory;
    let code = initCodes.get(factory);
    if (!code) {
      const store = await this.call<Address>(factory, accountFactoryAbi as Abi, "codeStore");
      const runtime = await this.rpc<Hex>("eth_getCode", [store, "latest"]);
      code = `0x${runtime.slice(4)}` as Hex; // the store's code is 0x00 | init code
      initCodes.set(factory, code);
    }
    return code;
  }

  /** The device's public key for generation `generation` of this account. */
  async deviceKeyAt(generation: number): Promise<DeviceKey> {
    let k = this.keys.get(generation);
    if (!k) {
      k = await this.bridge<DeviceKey>("device.pubkey", { account: this.account, generation });
      this.keys.set(generation, k);
    }
    return k;
  }

  /** The first key: the account address is derived from it and never changes. */
  async deviceKey(): Promise<DeviceKey> {
    return this.deviceKeyAt(0);
  }

  /** Which of this device's keys the account contract holds now (0 until deployed). */
  async generation(): Promise<number> {
    if (this.gen !== undefined) return this.gen;
    const address = await this.accountAddress();
    if ((await this.rpc<Hex>("eth_getCode", [address, "latest"])) === "0x") return 0;
    const [seed, root] = await this.call<[Hex, Hex]>(address, accountAbi as Abi, "publicKey");
    for (let g = 0; g < MAX_GENERATIONS; g++) {
      const k = await this.deviceKeyAt(g);
      if (k.pkSeed.toLowerCase() === seed.toLowerCase() && k.pkRoot.toLowerCase() === root.toLowerCase()) {
        this.gen = g;
        return g;
      }
    }
    throw new QuazarError("The account's key on chain is not one of this device's keys for this account.");
  }

  /** Switch the account to its next key (same address and funds), signed by the current key.
   *  The device checks that the new key is its own next key for this account. */
  async rotateKey(onStatus?: (s: string) => void): Promise<SentTx> {
    const g = await this.generation();
    if (g + 1 >= MAX_GENERATIONS) throw new QuazarError("This is the account's last key; move its funds to another account.");
    onStatus?.(`Reading key ${g + 2} from the device...`);
    const next = await this.deviceKeyAt(g + 1);
    const address = await this.accountAddress();
    const tx = await this.send(
      [{ to: address, data: encodeFunctionData({ abi: accountAbi, functionName: "rotateKey", args: [next.pkSeed, next.pkRoot] }) }],
      onStatus,
    );
    if (tx.success) this.gen = g + 1;
    return tx;
  }

  /** The device's QuazarAccount (CREATE2 address: known before deployment). */
  async accountAddress(): Promise<Address> {
    if (!this.address) {
      const k = await this.deviceKey();
      this.address = await this.call<Address>(this.cfg.contracts.accountFactory, accountFactoryAbi as Abi, "getAddress", [
        k.pkSeed,
        k.pkRoot,
        0n,
      ]);
    }
    return this.address;
  }

  async accountState(): Promise<{ address: Address; deployed: boolean; balance: bigint; nonce: number }> {
    const address = await this.accountAddress();
    const [code, bal, nonce] = await Promise.all([
      this.rpc<Hex>("eth_getCode", [address, "latest"]),
      this.rpc<Hex>("eth_getBalance", [address, "latest"]),
      this.rpc<Hex>("eth_getTransactionCount", [address, "latest"]),
    ]);
    return { address, deployed: code !== "0x", balance: BigInt(bal), nonce: Number(BigInt(nonce)) };
  }

  async balance(address: Address): Promise<bigint> {
    return BigInt(await this.rpc<Hex>("eth_getBalance", [address, "latest"]));
  }

  // ------------------------------------------------------------ devnet faucet (devnet only)

  private faucet() {
    if (!this.cfg.devnetFaucetKey) throw new QuazarError("no devnet faucet key configured");
    const chain = defineChain({
      id: this.cfg.chainId,
      name: this.cfg.chainName,
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [this.cfg.rpcUrl] } },
    });
    return createWalletClient({ account: privateKeyToAccount(this.cfg.devnetFaucetKey), chain, transport: http(this.cfg.rpcUrl) });
  }

  async faucetFund(to: Address, eth = "1"): Promise<Hex> {
    const hash = await this.faucet().sendTransaction({ to, value: parseEther(eth) });
    await this.waitPlainReceipt(hash);
    return hash;
  }

  // ------------------------------------------------------------ tokens (ERC-20)

  /** Read a token's symbol, name and decimals from its contract, or throw a message saying why it
   *  can't be listed (no contract there, or not an ERC-20 that answers `symbol` and `decimals`). */
  async tokenInfo(address: Address): Promise<TokenInfo> {
    const code = await this.rpc<Hex>("eth_getCode", [address, "latest"]);
    if (!code || code === "0x") throw new QuazarError("There is no contract at that address on this network.");
    try {
      const [decimals, symbol] = await Promise.all([
        this.call<number>(address, ERC20_ABI, "decimals"),
        this.call<string>(address, ERC20_ABI, "symbol"),
      ]);
      const name = await this.call<string>(address, ERC20_ABI, "name").catch(() => symbol);
      if (!/^[A-Za-z0-9._-]{1,11}$/.test(symbol)) throw new Error("symbol");
      if (!Number.isInteger(Number(decimals)) || Number(decimals) > 36) throw new Error("decimals");
      return { address, symbol, name: String(name).slice(0, 40), decimals: Number(decimals) };
    } catch {
      throw new QuazarError("That contract doesn't look like an ERC-20 token (it has no readable symbol and decimals).");
    }
  }

  /** `owner`'s balance of `token` (this account by default), in the token's smallest unit. */
  async tokenBalance(token: Address, owner?: Address): Promise<bigint> {
    return this.call<bigint>(token, ERC20_ABI, "balanceOf", [owner ?? (await this.accountAddress())]);
  }

  /** The call that sends `amount` (smallest unit) of `token` to `to`. */
  tokenTransferCall(token: Address, to: Address, amount: bigint): Call {
    return { to: token, value: 0n, data: encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [to, amount] }) };
  }

  /** Devnet only: mint test tokens to `to` (the deployed TestToken has an open `mint`). */
  async mintTestTokens(token: Address, to: Address, amount: bigint): Promise<Hex> {
    const hash = await this.faucet().writeContract({ address: token, abi: ERC20_ABI, functionName: "mint", args: [to, amount] });
    await this.waitPlainReceipt(hash);
    return hash;
  }

  /** Deploy the device's account (paid by the devnet faucet). */
  async deployAccount(): Promise<Hex> {
    const k = await this.deviceKey();
    const hash = await this.faucet().writeContract({
      address: this.cfg.contracts.accountFactory,
      abi: accountFactoryAbi,
      functionName: "createAccount",
      args: [k.pkSeed, k.pkRoot, 0n],
    });
    await this.waitPlainReceipt(hash);
    return hash;
  }

  private async waitPlainReceipt(hash: Hex) {
    for (let i = 0; i < 60; i++) {
      const rc = await this.rpc("eth_getTransactionReceipt", [hash]);
      if (rc) return rc;
      await sleep(1000);
    }
    throw new QuazarError(`tx ${hash} not mined`);
  }

  // ------------------------------------------------------------ transactions

  /** Execution and EIP-8037 state gas for one SENDER frame. eth_estimateGas reports both
   *  together; a call that creates a contract or much storage (multisig create: ~11M, almost
   *  all state gas for the code) needs the bulk as state gas, which a frame keeps separate. */
  private async gasFor(from: Address, c: Call): Promise<{ gas: bigint; stateGas: bigint }> {
    let est: bigint;
    try {
      est = BigInt(
        await this.rpc<Hex>("eth_estimateGas", [{ from, to: c.to, value: toHex(c.value ?? 0n), data: c.data ?? "0x" }]),
      );
    } catch {
      return { gas: c.data && c.data !== "0x" ? 300_000n : 50_000n, stateGas: STATE_GAS };
    }
    const padded = (est * 13n) / 10n + 10_000n;
    // state gas is part of the estimate: a call that stores a lot (a multisig proposal with call
    // data) needs more than the default budget
    const stateGas = (est * 12n) / 10n > STATE_GAS ? (est * 12n) / 10n : STATE_GAS;
    if (est <= 1_000_000n) return { gas: padded, stateGas };
    return { gas: padded < 3_000_000n ? padded : 3_000_000n, stateGas };
  }

  /** Build the frame tx for `calls` from the device account (not yet signed). */
  async buildTx(calls: Call[], opts: { sponsor?: Address } = {}): Promise<FrameTx> {
    const { address, deployed } = await this.accountState();
    if (!deployed) throw new QuazarError("the Quazar account is not deployed yet");
    const sponsor = opts.sponsor;
    if (sponsor) {
      if (sponsor.toLowerCase() === address.toLowerCase()) throw new QuazarError("The sponsor must be another account.");
      if ((await this.rpc<Hex>("eth_getCode", [sponsor, "latest"])) === "0x")
        throw new QuazarError("The sponsor has no deployed Quazar account at that address.");
    }
    const [chainId, nonce, block] = await Promise.all([
      this.rpc<Hex>("eth_chainId"),
      this.rpc<Hex>("eth_getTransactionCount", [address, "latest"]),
      this.rpc<{ baseFeePerGas?: Hex }>("eth_getBlockByNumber", ["latest", false]),
    ]);
    // EIP-8141 prefixes: [self_verify (flags 3)], or with a sponsor the canonical paymaster shape
    // [only_verify (flags 2, sender approves execution), pay (flags 1, the sponsor's account
    // approves payment if it recorded this sig hash at the sender beforehand: recordSponsor)].
    const frames: Frame[] = sponsor
      ? [
          { mode: MODE.VERIFY, flags: 2, target: null, gas: SPONSORED_VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" },
          { mode: MODE.VERIFY, flags: 1, target: sponsor, gas: PAY_VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" },
        ]
      : [{ mode: MODE.VERIFY, flags: 3, target: null, gas: VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" }];
    for (const c of calls) {
      frames.push({
        mode: MODE.SENDER,
        flags: 0,
        target: c.to,
        ...(await this.gasFor(address, c)),
        value: c.value ?? 0n,
        data: c.data ?? "0x",
      });
    }
    const baseFee = BigInt(block.baseFeePerGas ?? "0x1");
    const maxPriority = 1_000_000_000n;
    const total = frames.reduce((n, f) => n + f.gas + f.stateGas, 0n) + 600_000n; // + intrinsic / calldata floor
    return {
      chainId: BigInt(chainId),
      nonceSeq: BigInt(nonce),
      sender: address,
      frames,
      maxFee: total * (baseFee * 2n + maxPriority),
      maxPriority,
    };
  }

  /** Sign `calls` on the Dabao (the device decodes the tx and asks for approval) and send it. */
  async send(calls: Call[], onStatus?: (s: string) => void): Promise<SentTx> {
    const tx = await this.buildTx(calls);
    const signed = await this.signAsSender(tx, onStatus);
    return this.submit(tx, [signed.signature], signed, onStatus);
  }

  /** Token symbol and decimals for the calls in `tx` that move a token, read from the token
   *  contracts. The device shows them marked "from the app"; a token that doesn't answer
   *  gets no hint (the device then shows base units). */
  async tokenHints(tx: FrameTx): Promise<TokenHint[]> {
    const tokenCall = /^0x(a9059cbb|095ea7b3|23b872dd|2e1a7d4d)/i; // transfer, approve, transferFrom, withdraw
    const targets = [...new Set(tx.frames.filter((f) => f.target && tokenCall.test(f.data)).map((f) => f.target!.toLowerCase()))];
    const out: TokenHint[] = [];
    for (const address of targets) {
      try {
        const [decimals, symbol] = await Promise.all([
          this.call<number>(address as Address, ERC20_META_ABI, "decimals"),
          this.call<string>(address as Address, ERC20_META_ABI, "symbol"),
        ]);
        if (/^[A-Za-z0-9._-]{1,11}$/.test(symbol) && Number(decimals) <= 36) out.push({ address: address as Address, decimals: Number(decimals), symbol });
      } catch {
        // not an ERC-20 with metadata (e.g. an NFT): no hint
      }
    }
    return out;
  }

  /** The signed descriptors for `tx`'s calls, with the release root checked into the device first (null: none apply). */
  private async clearFor(tx: FrameTx): Promise<Hex | null> {
    const calls = tx.frames.filter((f) => f.target && f.data.length >= 10).map((f) => ({ to: f.target as string, data: f.data }));
    const bundle = clearBundle(this.cfg.chainId, calls);
    if (!bundle) return null;
    try {
      const { root } = await this.bridge<{ root: Hex }>("device.setClearRoot", {});
      if (root.toLowerCase() !== clearRelease.root.toLowerCase()) {
        await this.bridge("device.setClearRoot", { root: clearRelease.root, signature: clearRelease.signature });
      }
      return bundle;
    } catch {
      // an older firmware, or one built with another release key: the calls are shown the old way
      return null;
    }
  }

  private async signAsSender(tx: FrameTx, onStatus?: (s: string) => void) {
    const tokens = await this.tokenHints(tx);
    const clear = await this.clearFor(tx);
    onStatus?.("Approve on the Quazar device screen...");
    const signed = await this.bridge<{ signature: Hex; sigHash: Hex; ms: number }>("device.signTx", {
      account: this.account,
      generation: await this.generation(),
      engine: this.cfg.engine,
      preimage: sigHashPreimage(tx),
      ...(tokens.length ? { tokens } : {}),
      ...(clear ? { clear } : {}),
    });
    onStatus?.(`Signed on the device in ${(signed.ms / 1000).toFixed(1)} s`);
    return signed;
  }

  private async submit(tx: FrameTx, sigs: Hex[], signed: { ms: number }, onStatus?: Progress): Promise<SentTx> {
    onStatus?.("Broadcasting...");
    const raw = encodeSigned(tx, sigs);
    const hash = await this.broadcast(raw);
    onStatus?.(`Sent ${hash.slice(0, 10)}..., waiting for a block...`);
    const rc = await this.waitFrameReceipt(raw, hash, tx, onStatus);
    return this.sentTx(hash, rc, signed.ms);
  }

  private sentTx(hash: Hex, rc: any, signMs: number): SentTx {
    const frames: FrameReceipt[] = (rc.frameReceipts ?? []).map((f: any) => ({
      status: ["failed", "ok", "skipped"][Number(f.status)] as FrameReceipt["status"],
      gasUsed: BigInt(f.gasUsed),
    }));
    return {
      hash,
      blockNumber: BigInt(rc.blockNumber),
      success: frames.length > 0 && frames.every((f) => f.status === "ok"),
      frames,
      gasUsed: BigInt(rc.gasUsed),
      signMs,
      account: this.account,
      payer: rc.payer as Address | undefined,
    };
  }

  // ------------------------------------------------------------ gas sponsorship (EIP-8141)

  /** Sign `calls` as the sender of a sponsored tx: `sponsor`'s account will pay the gas once it
   *  signs too. Returns the request to hand to the sponsor. */
  async requestSponsorship(calls: Call[], sponsor: Address, summary: string, onStatus?: (s: string) => void): Promise<SponsorRequest> {
    const tx = await this.buildTx(calls, { sponsor });
    const signed = await this.signAsSender(tx, onStatus);
    return {
      v: 1,
      chainId: Number(tx.chainId),
      sender: tx.sender,
      sponsor,
      tx: txToJson(tx),
      senderSig: signed.signature,
      summary,
      created: Date.now(),
    };
  }

  /** Where a request stands: still waiting for the sponsor, paid (the sponsored tx is on chain),
   *  or stale (the sender's nonce moved on with another tx: it can never be sent). */
  async sponsorRequestState(r: SponsorRequest): Promise<"pending" | "paid" | "stale"> {
    if (await this.rpc("eth_getTransactionReceipt", [sponsoredTxHash(r)])) return "paid";
    const nonce = BigInt(await this.rpc<Hex>("eth_getTransactionCount", [r.sender, "latest"]));
    return nonce === BigInt(String(r.tx.nonceSeq).replace(/n$/, "")) ? "pending" : "stale";
  }

  /** The sponsored tx of `r` once it is on chain (for the sender's activity), else null. */
  async sponsoredReceipt(r: SponsorRequest): Promise<SentTx | null> {
    const hash = sponsoredTxHash(r);
    const rc = await this.rpc("eth_getTransactionReceipt", [hash]);
    return rc ? this.sentTx(hash, rc, 0) : null;
  }

  /** As the sponsor (this wallet's account): pay the gas of `r`. The device is shown the
   *  sponsored tx and signs this account's approval: a tx calling recordSponsor(its sig hash)
   *  on the sender's account (the validation prefix may only read the sender's storage). Once
   *  that is mined, the sponsored tx goes out and this account pays its gas. */
  async sponsor(r: SponsorRequest, onStatus?: Progress): Promise<SentTx> {
    const me = await this.accountAddress();
    if (r.sponsor.toLowerCase() !== me.toLowerCase())
      throw new QuazarError(`This request is for sponsor ${r.sponsor}, not this account.`);
    if (r.chainId !== this.cfg.chainId) throw new QuazarError(`This request is for chain ${r.chainId}.`);
    const tx = txFromJson(r.tx);
    const state = await this.sponsorRequestState(r);
    // already on chain: an earlier try stopped waiting for its block
    if (state === "paid") return { ...(await this.sponsoredReceipt(r))! };
    if (state !== "pending")
      throw new QuazarError("This request is no longer valid: the sender has sent another transaction since.");
    const hash = sigHash(tx);
    const approved = await this.call<boolean>(r.sender, accountAbi as Abi, "sponsoredBy", [hash, me]);
    if (!approved) {
      const approval = await this.buildTx([
        { to: r.sender, data: encodeFunctionData({ abi: accountAbi, functionName: "recordSponsor", args: [hash] }) },
      ]);
      onStatus?.("Approve paying their gas on the Quazar device screen...");
      const signed = await this.bridge<{ signature: Hex; ms: number }>("device.signSponsor", {
        account: this.account,
        generation: await this.generation(),
        engine: this.cfg.engine,
        sponsored: sigHashPreimage(tx),
        preimage: sigHashPreimage(approval),
      });
      onStatus?.(`Signed on the device in ${(signed.ms / 1000).toFixed(1)} s, recording the approval...`);
      const a = await this.submit(approval, [signed.signature], signed, onStatus);
      if (!a.success) throw new QuazarError(`The approval failed in block ${a.blockNumber}.`);
      // the approval changed the sender's storage: send their tx in the next block (see waitFrameReceipt)
      onStatus?.("Sending their transaction (you pay the gas): waiting for the next block...");
      await this.nextBlock(onStatus?.signal);
    }
    onStatus?.("Sending their transaction (you pay the gas)...");
    return this.submit(tx, [r.senderSig], { ms: 0 }, onStatus);
  }

  private async broadcast(raw: Hex): Promise<Hex> {
    try {
      return await this.rpc<Hex>("eth_sendRawTransaction", [raw]);
    } catch (e: any) {
      if (/already|known/i.test(e.message)) return keccak256(raw); // tx hash = keccak(raw)
      throw e;
    }
  }

  /** ethrex can drop a frame tx from the pool (e.g. sent in the slot its sender was created):
   *  re-send the same signed bytes until it is mined. */
  private async waitFrameReceipt(raw: Hex, hash: Hex, tx: FrameTx, onStatus?: Progress): Promise<any> {
    const signal = onStatus?.signal;
    const deadline = Date.now() + RECEIPT_TIMEOUT_MS;
    const started = Date.now();
    let resent = 0;
    let rpcErrors = 0;
    const say = () => {
      const s = Math.round((Date.now() - started) / 1000);
      onStatus?.(`Sent ${hash.slice(0, 10)}..., waiting for a block (${s} s${resent ? `, re-sent ${resent}x` : ""})...`);
    };
    while (Date.now() < deadline) {
      checkStopped(signal);
      try {
        const rc = await this.rpc("eth_getTransactionReceipt", [hash]);
        if (rc) return rc;
        const inPool = await this.rpc("eth_getTransactionByHash", [hash]);
        rpcErrors = 0;
        if (!inPool) {
          // dropped: ethrex evicts a frame tx sent in the slot its sender was created or funded, or whose sender's
          // state changed in the block being built (e.g. a sponsor's approval just written to it). If the nonce
          // moved on, another tx took its place and it can never be mined; else re-send it in the next block.
          const nonce = BigInt(await this.rpc<Hex>("eth_getTransactionCount", [tx.sender, "latest"]));
          if (nonce > tx.nonceSeq) {
            const late = await this.rpc("eth_getTransactionReceipt", [hash]);
            if (late) return late;
            throw new QuazarError(`Transaction ${hash.slice(0, 10)}... was replaced: the account sent another transaction with its nonce.`);
          }
          await this.nextBlock(signal);
          const rc2 = await this.rpc("eth_getTransactionReceipt", [hash]);
          if (rc2) return rc2;
          try {
            await this.rpc("eth_sendRawTransaction", [raw]);
          } catch (e: any) {
            // "already known" is fine; anything else (the tx no longer validates) won't get better by waiting
            if (e?.code !== RPC_UNREACHABLE && !/already|known/i.test(e?.message ?? "")) throw new QuazarError(`The devnet refused the transaction again: ${e.message}`);
          }
          resent++;
        }
      } catch (e: any) {
        // a devnet that hiccups (timeouts) is retried; it gives up after a few in a row
        if (!(e instanceof QuazarError) || e.code !== RPC_UNREACHABLE || ++rpcErrors >= 5) throw e;
      }
      say();
      await sleep(1000, signal);
    }
    throw new QuazarError(
      `Transaction ${hash.slice(0, 10)}... was not mined within ${RECEIPT_TIMEOUT_MS / 1000} s. If it is mined later, it shows up in Activity.`,
    );
  }

  /** Wait (at most ~20 s) until the chain is past the current block. */
  private async nextBlock(signal?: AbortSignal) {
    const start = BigInt(await this.rpc<Hex>("eth_blockNumber"));
    for (let i = 0; i < 40; i++) {
      checkStopped(signal);
      if (BigInt(await this.rpc<Hex>("eth_blockNumber")) > start) return;
      await sleep(500, signal);
    }
  }

  // ------------------------------------------------------------ activity from the chain

  /** The frame txs in blocks `from..to` sent or paid for by any of `accounts` (EIP-8141 receipts name the payer). */
  async scanFrameTxs(from: bigint, to: bigint, accounts: Address[]): Promise<ChainTx[]> {
    const mine = new Set(accounts.map((a) => a.toLowerCase()));
    const out: ChainTx[] = [];
    for (let b = from; b <= to; b += 50n) {
      const end = b + 49n < to ? b + 49n : to;
      const nums: bigint[] = [];
      for (let n = b; n <= end; n++) nums.push(n);
      const blocks = await this.rpcBatch<any>(nums.map((n) => ["eth_getBlockByNumber", [toHex(n), true]]));
      const frameTxs = blocks.flatMap((blk) =>
        (blk?.transactions ?? []).filter((t: any) => t && typeof t === "object" && Array.isArray(t.frames)).map((t: any) => ({ t, blk })),
      );
      if (!frameTxs.length) continue;
      const rcs = await this.rpcBatch<any>(frameTxs.map(({ t }) => ["eth_getTransactionReceipt", [t.hash]]));
      frameTxs.forEach(({ t, blk }, i) => {
        const rc = rcs[i];
        if (!rc) return;
        const fromA = String(t.from ?? t.sender ?? "").toLowerCase();
        const payer = String(rc.payer ?? fromA).toLowerCase();
        if (!mine.has(fromA) && !mine.has(payer)) return;
        const frames: any[] = rc.frameReceipts ?? [];
        out.push({
          hash: t.hash,
          blockNumber: BigInt(t.blockNumber ?? blk.number),
          time: Number(BigInt(blk.timestamp ?? "0x0")) * 1000,
          from: fromA as Address,
          payer: payer as Address,
          success: frames.length > 0 && frames.every((f) => Number(f.status) === 1),
          calls: t.frames
            .filter((f: any) => Number(f.mode) !== MODE.VERIFY)
            .map((f: any) => ({ to: f.target ?? null, value: BigInt(f.value ?? "0x0"), data: (f.data ?? "0x") as Hex })),
        });
      });
    }
    return out;
  }

  /** The latest block number and the genesis hash (to notice a restarted devnet). */
  async chainHead(): Promise<{ number: bigint; genesis: Hex }> {
    const [n, g] = await this.rpcBatch<any>([
      ["eth_blockNumber", []],
      ["eth_getBlockByNumber", ["0x0", false]],
    ]);
    if (n === undefined || !g) throw new QuazarError("Can't read the devnet's head.", RPC_UNREACHABLE);
    return { number: BigInt(n), genesis: g.hash };
  }

  // ------------------------------------------------------------ messages (ERC-1271 on the account)

  async signPersonal(message: Hex | string): Promise<Hex> {
    const data = typeof message === "string" && !message.startsWith("0x") ? stringToHex(message) : (message as Hex);
    const r = await this.bridge<{ signature: Hex }>("device.signMessage", {
      account: this.account,
      generation: await this.generation(),
      engine: this.cfg.engine,
      chainId: this.cfg.chainId,
      address: await this.accountAddress(),
      kind: "personal",
      data,
    });
    return r.signature;
  }

  async signTypedData(td: TypedDataDefinition): Promise<Hex> {
    const domain = hashDomain({ domain: td.domain ?? {}, types: td.types as any });
    const struct = hashStruct({ data: td.message as any, primaryType: td.primaryType as string, types: td.types as any });
    const r = await this.bridge<{ signature: Hex }>("device.signMessage", {
      account: this.account,
      generation: await this.generation(),
      engine: this.cfg.engine,
      chainId: this.cfg.chainId,
      address: await this.accountAddress(),
      kind: "typed",
      data: `0x${domain.slice(2)}${struct.slice(2)}`,
    });
    return r.signature;
  }

  // ------------------------------------------------------------ multisig

  async createMultisig(owners: Address[], threshold: number): Promise<{ address: Address; tx: SentTx }> {
    const salt = toHex(BigInt(Date.now()), { size: 32 });
    const f = this.cfg.contracts.multisigFactory;
    const address = await this.call<Address>(f, multisigFactoryAbi as Abi, "getAddress", [owners, BigInt(threshold), salt]);
    const tx = await this.send([
      { to: f, data: encodeFunctionData({ abi: multisigFactoryAbi, functionName: "create", args: [owners, BigInt(threshold), salt] }) },
    ]);
    return { address, tx };
  }

  /** Multisigs (from the configured factory) that list this account as an owner: every
   *  owner account finds them, not only the one that created them. */
  async discoverMultisigs(): Promise<Address[]> {
    const me = (await this.accountAddress()).toLowerCase();
    const topics = encodeEventTopics({ abi: multisigAbi, eventName: "MultisigCreated" } as any);
    const logs = await this.rpc<{ data: Hex; topics: Hex[] }[]>("eth_getLogs", [
      { address: this.cfg.contracts.multisigFactory, topics: [topics[0]], fromBlock: "0x0", toBlock: "latest" },
    ]);
    const found: Address[] = [];
    for (const l of logs) {
      try {
        const ev = decodeEventLog({ abi: multisigAbi, data: l.data, topics: l.topics as [Hex, ...Hex[]] }) as any;
        if ((ev.args.owners as Address[]).some((o) => o.toLowerCase() === me)) found.push(ev.args.multisig as Address);
      } catch {
        // not a MultisigCreated log
      }
    }
    return found;
  }

  async multisigInfo(address: Address): Promise<MultisigInfo> {
    const me = await this.accountAddress();
    const abi = multisigAbi as Abi;
    const [owners, threshold, count, balance] = await Promise.all([
      this.call<Address[]>(address, abi, "owners"),
      this.call<bigint>(address, abi, "threshold"),
      this.call<bigint>(address, abi, "proposalCount"),
      this.balance(address),
    ]);
    const proposals: Proposal[] = [];
    for (let id = Number(count) - 1; id >= 0 && proposals.length < 25; id--) {
      const [to, value, data, proposer, approvals, executed] = await this.call<[Address, bigint, Hex, Address, bigint, boolean]>(
        address,
        abi,
        "getProposal",
        [BigInt(id)],
      );
      const approvedByMe = await this.call<boolean>(address, abi, "approved", [BigInt(id), me]);
      proposals.push({ id, to, value, data, proposer, approvals: Number(approvals), executed, approvedByMe });
    }
    return { address, owners, threshold: Number(threshold), balance, proposals };
  }

  multisigCall(ms: Address, functionName: "propose" | "approve" | "revoke" | "execute", args: unknown[]): Call {
    return { to: ms, data: encodeFunctionData({ abi: multisigAbi, functionName, args } as any) };
  }
}

import {
  createWalletClient,
  decodeFunctionResult,
  defineChain,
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
import type { QuazarConfig } from "./config";
import { encodeSigned, MODE, sigHashPreimage, type Frame, type FrameTx } from "./frametx";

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
  deviceCounter: number;
  /** Which account of the device signed it. */
  account: number;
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
const STATE_GAS = 600_000n;
/** Accounts the device can sign for from its one seed (one-way counter slots: 8 accounts x 4
 *  key generations, firmware storage.rs). */
export const MAX_ACCOUNTS = 8;
/** Keys per account (generations); the account contract switches between them (rotateKey). */
export const MAX_GENERATIONS = 4;
/** The device keeps each key's last signatures for switching keys (firmware keypolicy.rs). */
export const KEY_RESERVE = 16;

export interface KeyStatus {
  /** Which of the account's keys signs now (0..MAX_GENERATIONS). */
  generation: number;
  used: number;
  remaining: number;
  rotateRecommended: boolean;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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
    const r = await fetch(this.cfg.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.rpcId, method, params }),
    });
    const j = await r.json();
    if (j.error) throw new QuazarError(`${method}: ${j.error.message}`, j.error.code);
    return j.result as T;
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
          : "You rejected this on the device. Nothing was signed.",
        3: /kept for switching/.test(j.error.message)
          ? `${j.error.message.replace(/^.*?only/, "Only").replace(/:.*$/, "")}. They're kept for switching to the next key, so switch keys first.`
          : "This key has no signatures left. Switch to the next key.",
        10: "The device firmware has no approval screen, so it refuses to sign.",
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

  async deviceInfo(): Promise<string> {
    return (await this.bridge<{ text: string }>("device.info")).text;
  }

  /** Budget of the key the account uses now. */
  async deviceStatus(): Promise<KeyStatus> {
    const generation = await this.generation();
    const st = await this.bridge<Omit<KeyStatus, "generation">>("device.status", { account: this.account, generation });
    return { generation, ...st };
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
    if (est <= 1_000_000n) return { gas: padded, stateGas: STATE_GAS };
    return { gas: padded < 3_000_000n ? padded : 3_000_000n, stateGas: (est * 12n) / 10n };
  }

  /** Build the frame tx for `calls` from the device account (not yet signed). */
  async buildTx(calls: Call[]): Promise<FrameTx> {
    const { address, deployed } = await this.accountState();
    if (!deployed) throw new QuazarError("the Quazar account is not deployed yet");
    const [chainId, nonce, block] = await Promise.all([
      this.rpc<Hex>("eth_chainId"),
      this.rpc<Hex>("eth_getTransactionCount", [address, "latest"]),
      this.rpc<{ baseFeePerGas?: Hex }>("eth_getBlockByNumber", ["latest", false]),
    ]);
    const frames: Frame[] = [{ mode: MODE.VERIFY, flags: 3, target: null, gas: VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" }];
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
    return { chainId: BigInt(chainId), nonceSeq: BigInt(nonce), sender: address, frames, maxFee: total * (baseFee * 2n + maxPriority), maxPriority };
  }

  /** Sign `calls` on the Dabao (the device decodes the tx and asks for approval) and send it. */
  async send(calls: Call[], onStatus?: (s: string) => void): Promise<SentTx> {
    const tx = await this.buildTx(calls);
    onStatus?.("Approve on the Quazar device screen...");
    const signed = await this.bridge<{ signature: Hex; sigHash: Hex; ms: number; counter: number }>("device.signTx", {
      account: this.account,
      generation: await this.generation(),
      engine: this.cfg.engine,
      preimage: sigHashPreimage(tx),
    });
    onStatus?.(`Signed on the device in ${(signed.ms / 1000).toFixed(1)} s, broadcasting...`);
    const raw = encodeSigned(tx, signed.signature);
    const hash = await this.broadcast(raw);
    onStatus?.(`Sent ${hash.slice(0, 10)}..., waiting for a block...`);
    const rc = await this.waitFrameReceipt(raw, hash);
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
      signMs: signed.ms,
      deviceCounter: signed.counter,
      account: this.account,
    };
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
  private async waitFrameReceipt(raw: Hex, hash: Hex): Promise<any> {
    for (let attempt = 0; attempt < 3; attempt++) {
      for (let i = 0; i < 40; i++) {
        const rc = await this.rpc("eth_getTransactionReceipt", [hash]);
        if (rc) return rc;
        if (!(await this.rpc("eth_getTransactionByHash", [hash]))) break;
        await sleep(1000);
      }
      await this.rpc("eth_sendRawTransaction", [raw]).catch(() => undefined);
    }
    throw new QuazarError(`transaction ${hash} was not mined`);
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

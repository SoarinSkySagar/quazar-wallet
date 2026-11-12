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
import { accountFactoryAbi, multisigAbi, multisigFactoryAbi } from "./abis";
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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The Quazar hardware wallet as seen from a browser: the devnet over JSON-RPC, the Dabao
 *  through the local bridge. Every signature is approved on the device screen. */
export class QuazarWallet {
  private key?: DeviceKey;
  private address?: Address;
  private rpcId = 0;

  constructor(readonly cfg: QuazarConfig) {}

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
    if (j.error) throw new QuazarError(j.error.message, j.error.code);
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

  async deviceStatus(): Promise<{ used: number; remaining: number; rotateRecommended: boolean }> {
    return this.bridge("device.status", { account: 0, generation: 0 });
  }

  async deviceKey(): Promise<DeviceKey> {
    if (!this.key) this.key = await this.bridge<DeviceKey>("device.pubkey", { account: 0, generation: 0 });
    return this.key;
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
      account: 0,
      generation: 0,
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
      account: 0,
      generation: 0,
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
      account: 0,
      generation: 0,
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

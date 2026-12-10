import type { Address, Hex } from "viem";
// Written by `make deploy` (tools/deploy.mjs) for the devnet that is running.
import devnet from "./devnet.json";

/** An ERC-20 the wallet lists: read from the contract (symbol, name, decimals). */
export interface TokenInfo {
  address: Address;
  symbol: string;
  name: string;
  decimals: number;
}

/** Everything the wallet needs to know about the chain and the local device bridge. */
export interface QuazarConfig {
  chainId: number;
  chainName: string;
  rpcUrl: string;
  explorerUrl: string;
  /** quazar_display.py HTTP API */
  bridgeUrl: string;
  contracts: {
    /** the shared LeanSphincsVerifier */
    verifier: Address;
    accountFactory: Address;
    multisigFactory: Address;
  };
  /** The tokens listed for every account (the devnet's test tokens, from `make deploy`). Tokens the
   *  user adds by contract address are kept per device, not here. */
  tokens: TokenInfo[];
  /** Devnet only: a pre-funded key used as a faucet and to deploy accounts. Never on a real chain. */
  devnetFaucetKey?: Hex;
  /** Keccak engine on the device: 0 CPU, 1 combohash, 2 combohash + CPU (default) */
  engine: number;
}

export const DEFAULT_CONFIG: QuazarConfig = {
  chainId: devnet.chainId,
  chainName: "Hegota devnet",
  rpcUrl: devnet.rpcUrl,
  explorerUrl: devnet.explorerUrl,
  bridgeUrl: "http://127.0.0.1:7630",
  contracts: {
    verifier: (devnet.contracts as { verifier?: string }).verifier as Address,
    accountFactory: devnet.contracts.accountFactory as Address,
    multisigFactory: devnet.contracts.multisigFactory as Address,
  },
  tokens: ((devnet as { tokens?: TokenInfo[] }).tokens ?? []).map((t) => ({ ...t, address: t.address as Address })),
  // public ethereum-package devnet key (funded account #0)
  devnetFaucetKey: devnet.devnetFaucetKey as Hex,
  engine: 2,
};

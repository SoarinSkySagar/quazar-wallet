import type { Address, Hex } from "viem";

/** Everything the wallet needs to know about the chain and the local device bridge. */
export interface QuazarConfig {
  chainId: number;
  chainName: string;
  rpcUrl: string;
  explorerUrl: string;
  /** quazar_display.py HTTP API */
  bridgeUrl: string;
  contracts: {
    c12Verifier: Address;
    accountFactory: Address;
    multisigFactory: Address;
  };
  /** Devnet only: a pre-funded key used as a faucet and to deploy accounts. Never on a real chain. */
  devnetFaucetKey?: Hex;
  /** Keccak engine on the device: 0 CPU, 1 combohash, 2 combohash + CPU (default) */
  engine: number;
}

export const DEFAULT_CONFIG: QuazarConfig = {
  chainId: 3151908,
  chainName: "Hegota devnet",
  rpcUrl: "http://127.0.0.1:32771",
  explorerUrl: "http://127.0.0.1:32779",
  bridgeUrl: "http://127.0.0.1:7630",
  contracts: {
    c12Verifier: "0xb4b46bdaa835f8e4b4d8e208b6559cd267851051",
    accountFactory: "0x17435cce3d1b4fa2e5f8a08ed921d57c6762a180",
    multisigFactory: "0x0643d39d47cf0ea95dbea69bf11a7f8c4bc34968",
  },
  // public ethereum-package devnet key (funded account #0)
  devnetFaucetKey: "0xbcdf20249abf0ed6d944c0288fad489e33f66b3960d9e6229c1cd214ed3bbe31",
  engine: 2,
};

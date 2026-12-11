#!/usr/bin/env node
// Deploy the Quazar contracts to the running devnet and point the companion at it.
//
//   node tools/deploy.mjs [--funded devnet/funded.json] [--force]
//
// Reads the devnet's endpoints and funded deployer key from funded.json (written by
// `devnet/devnet.sh up`), keeps every contract already deployed at the address in
// companion/packages/core/src/devnet.json (so accounts keep their addresses), deploys the rest
// (LeanSphincsVerifier, QuazarFactory with the account init code, QuazarMultisigFactory, and a few
// TestTokens: ERC-20s with an open mint, shown in the wallet as the available tokens), and writes
// the endpoints and addresses back to devnet.json. --force deploys everything again.
// Needs `forge build` (contracts/out) and Foundry's `cast`.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : dflt;
};
const FORCE = argv.includes("--force");
const FUNDED = opt("funded", join(ROOT, "devnet/funded.json"));
const CONFIG = join(ROOT, "companion/packages/core/src/devnet.json");

if (!existsSync(FUNDED)) throw new Error(`${FUNDED} not found: start the devnet first (make devnet)`);
const funded = JSON.parse(readFileSync(FUNDED, "utf8"));
const RPC = funded.rpcUrl;
const KEY = funded.accounts[0].privateKey;
const config = JSON.parse(readFileSync(CONFIG, "utf8"));

const cast = (...a) => execFileSync("cast", a, { encoding: "utf8" }).trim();
const artifact = (p) => {
  const f = join(ROOT, "contracts/out", p);
  if (!existsSync(f)) throw new Error(`${f} missing: run forge build (make contracts)`);
  return JSON.parse(readFileSync(f, "utf8")).bytecode.object;
};
const live = (addr) => !FORCE && /^0x[0-9a-fA-F]{40}$/.test(addr ?? "") && cast("code", "--rpc-url", RPC, addr) !== "0x";
function deploy(label, initcode) {
  const out = JSON.parse(cast("send", "--rpc-url", RPC, "--private-key", KEY, "--json", "--create", initcode));
  if (out.status !== "0x1") throw new Error(`deploying ${label} failed`);
  console.log(`  deployed ${label.padEnd(22)} ${out.contractAddress}`);
  return out.contractAddress;
}
const keep = (label, addr) => (console.log(`  kept     ${label.padEnd(22)} ${addr}`), addr);

console.log(`devnet ${RPC} (chain ${cast("chain-id", "--rpc-url", RPC)})`);
const c = { ...config.contracts };
delete c.c12Verifier; // the SPHINCS- C12 verifier of earlier builds
c.verifier = live(c.verifier) ? keep("LeanSphincsVerifier", c.verifier) : deploy("LeanSphincsVerifier", artifact("LeanSphincs.sol/LeanSphincsVerifier.json"));
// a factory is only reused if it was built for this verifier and the current account code
const accountInit = artifact("QuazarAccount.yul/QuazarAccount.json");
const factoryOk =
  live(c.accountFactory) &&
  cast("call", "--rpc-url", RPC, c.accountFactory, "verifier()(address)").toLowerCase() === c.verifier.toLowerCase() &&
  cast("call", "--rpc-url", RPC, c.accountFactory, "initCodeHash()(bytes32)") === cast("keccak", accountInit);
c.accountFactory = factoryOk
  ? keep("QuazarFactory", c.accountFactory)
  : deploy(
      "QuazarFactory",
      artifact("QuazarFactory.sol/QuazarFactory.json") + cast("abi-encode", "constructor(address,bytes)", c.verifier, accountInit).slice(2),
    );
c.multisigFactory = live(c.multisigFactory)
  ? keep("QuazarMultisigFactory", c.multisigFactory)
  : deploy("QuazarMultisigFactory", artifact("QuazarMultisig.sol/QuazarMultisigFactory.json"));

// the demo dApp's guestbook (companion/apps/dapp)
c.demoBoard = live(c.demoBoard) ? keep("DemoBoard", c.demoBoard) : deploy("DemoBoard", artifact("DemoBoard.sol/DemoBoard.json"));

// test tokens, different decimals: the wallet lists these as the available tokens
const TOKENS = [
  ["Test USD", "tUSD", 6],
  ["Test Bitcoin", "tBTC", 8],
  ["Test Dai", "tDAI", 18],
];
const tokenInit = artifact("TestToken.sol/TestToken.json");
const tokens = TOKENS.map(([name, symbol, decimals]) => {
  const old = (config.tokens ?? []).find((t) => t.symbol === symbol);
  const address =
    old && live(old.address)
      ? keep(`TestToken ${symbol}`, old.address)
      : deploy(`TestToken ${symbol}`, tokenInit + cast("abi-encode", "constructor(string,string,uint8)", name, symbol, String(decimals)).slice(2));
  return { address, symbol, name, decimals };
});

const next = {
  chainId: Number(cast("chain-id", "--rpc-url", RPC)),
  rpcUrl: RPC,
  explorerUrl: funded.explorerUrl ?? config.explorerUrl,
  contracts: c,
  tokens,
  devnetFaucetKey: KEY,
};
writeFileSync(CONFIG, JSON.stringify(next, null, 2) + "\n");
console.log(`wrote ${CONFIG.replace(ROOT + "/", "")}: rebuild the companion (make web / make extension)`);

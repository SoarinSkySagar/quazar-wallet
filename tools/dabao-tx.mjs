#!/usr/bin/env node
// Send an EIP-8141 frame transaction signed by the Quazar app on a Dabao (SPHINCS- C12,
// combohash engine + CPU) from the Dabao's own QuazarAccount.
//
//   tools/.venv/bin/python tools/quazar_display.py &      # the device screen + bridge (first)
//   node tools/dabao-tx.mjs --rpc http://127.0.0.1:<EL port> [--to 0x..] [--value-eth 0.01]
//                           [--verifier 0x.. --factory 0x..]   (reuse existing deployments)
//
// Steps: read the device public key over HID -> deploy C12Verifier + QuazarFactory (unless
// given) -> create and fund the device's account -> build the frame tx -> the Dabao signs its
// sig hash -> broadcast -> wait for the receipt.
//
// The device shows an approval screen (virtual display window) and signs only after Approve.
// Note: the laptop still computes the sig hash, so the screen shows a confirmation code, not
// the tx contents, until on-device frame-tx decoding lands (PLAN.md M2).
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MODE, SCHEME, encode, hex, intToBytes, rpc, sigHash } from "./frametx.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => {
    if (a.startsWith("--")) acc.push([a.slice(2), all[i + 1]?.startsWith("--") || all[i + 1] === undefined ? true : all[i + 1]]);
    return acc;
  }, []),
);
const RPC = args.rpc || process.env.RPC_URL;
if (!RPC) throw new Error("--rpc URL required (./devnet.sh info in pq-wallet)");
// Public ethereum-package devnet key (funded account #0); never use elsewhere.
const DEPLOYER_KEY = process.env.DEPLOYER_KEY || "0xbcdf20249abf0ed6d944c0288fad489e33f66b3960d9e6229c1cd214ed3bbe31";
const TO = args.to || "0x000000000000000000000000000000000000a11c";
const VALUE = BigInt(Math.round(Number(args["value-eth"] || "0.01") * 1e6)) * 10n ** 12n;
const VERIFY_GAS = 280_000n;
const PY = process.env.QUAZAR_PY || join(ROOT, "tools/.venv/bin/python");
const BRIDGE = process.env.QUAZAR_BRIDGE || "http://127.0.0.1:7630";
const CLIENT = join(ROOT, "tools/quazar_client.py");

const sh = (cmd, a, opts = {}) => execFileSync(cmd, a, { encoding: "utf8", ...opts }).trim();
const cast = (...a) => sh("cast", a);
const artifact = (p) => JSON.parse(readFileSync(join(ROOT, "contracts/out", p), "utf8")).bytecode.object;
const step = (s) => console.log(`\n== ${s}`);

function deploy(initcode) {
  const out = JSON.parse(cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--json", "--create", initcode));
  if (out.status !== "0x1") throw new Error("deploy failed");
  return out.contractAddress;
}
async function nextBlock() {
  const start = BigInt(await rpc(RPC, "eth_blockNumber"));
  while (BigInt(await rpc(RPC, "eth_blockNumber")) <= start) await new Promise((r) => setTimeout(r, 500));
}

step("Dabao public key (via the virtual display bridge)");
const pkOut = sh(PY, [CLIENT, "pubkey"]); // through the quazar_display.py bridge
const pkSeed = pkOut.match(/pkSeed (0x[0-9a-f]{64})/)[1];
const pkRoot = pkOut.match(/pkRoot (0x[0-9a-f]{64})/)[1];
console.log(`pkSeed ${pkSeed}\npkRoot ${pkRoot}`);

step("contracts");
const verifier = args.verifier || deploy(artifact("C12.sol/C12Verifier.json"));
const factory = args.factory || deploy(
  artifact("QuazarFactory.sol/QuazarFactory.json") +
    cast("abi-encode", "constructor(address,bytes)", verifier, artifact("QuazarAccount.yul/QuazarAccount.json")).slice(2),
);
console.log(`C12Verifier   ${verifier}\nQuazarFactory ${factory}`);
const account = cast("call", "--rpc-url", RPC, factory, "getAddress(bytes32,bytes32,uint256)(address)", pkSeed, pkRoot, "0");
if (cast("code", "--rpc-url", RPC, account) === "0x") {
  const out = JSON.parse(cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--json", factory,
    "createAccount(bytes32,bytes32,uint256)", pkSeed, pkRoot, "0"));
  if (out.status !== "0x1") throw new Error("createAccount failed");
}
if (BigInt(cast("balance", "--rpc-url", RPC, account)) < 10n ** 17n) {
  cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--value", "1ether", account);
}
console.log(`account       ${account}  (balance ${cast("balance", "--rpc-url", RPC, "--ether", account)} ETH)`);
await nextBlock(); // ethrex evicts a frame tx sent in the slot its sender was created/funded

step("frame transaction");
const chainId = BigInt(await rpc(RPC, "eth_chainId"));
const nonce = BigInt(await rpc(RPC, "eth_getTransactionCount", [account, "latest"]));
const baseFee = BigInt((await rpc(RPC, "eth_getBlockByNumber", ["latest", false])).baseFeePerGas || "0x1");
const maxPriority = 10n ** 9n;
const frames = [
  { mode: MODE.VERIFY, flags: 3, target: null, gas: VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" },
  { mode: MODE.SENDER, flags: 0, target: TO, gas: 50_000n, stateGas: 600_000n, value: VALUE, data: "0x" },
];
const totalGas = frames.reduce((n, f) => n + f.gas + f.stateGas, 0n) + 600_000n;
const tx = { chainId, nonceKeys: [], nonceSeq: nonce, sender: account, frames, maxFee: totalGas * (baseFee * 2n + maxPriority), maxPriority };
const h = hex(sigHash(tx, [{ scheme: SCHEME.ARBITRARY, signer: null, signature: new Uint8Array(6512) }]));
console.log(`sender  ${account}  nonce ${nonce}\nframes  VERIFY(account, approve execution+payment), SENDER(transfer ${Number(VALUE) / 1e18} ETH -> ${TO})`);
console.log(`sig hash ${h}`);

step("APPROVE on the device screen, then signing on the Dabao (SPHINCS- C12, combohash engine + CPU)");
// SIGN_TX: the device gets the sig-hash preimage, decodes and shows the transaction, hashes it
// itself and signs that (never a hash chosen by this script)
const preimage = hex(encode(tx, [{ scheme: SCHEME.ARBITRARY, signer: null, signature: intToBytes(6512) }]));
const resp = await (await fetch(`${BRIDGE}/rpc`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ method: "device.signTx", params: { account: 0, generation: 0, engine: 2, preimage } }),
})).json();
if (resp.error) {
  console.log(`\nnot signed (${resp.error.message}): nothing broadcast`);
  process.exit(1);
}
if (resp.result.sigHash !== h) throw new Error(`device hashed ${resp.result.sigHash}, expected ${h}`);
console.log(`signed in ${resp.result.ms} ms on the device (counter ${resp.result.counter})`);
const sig = Uint8Array.from(Buffer.from(resp.result.signature.slice(2), "hex"));

step("broadcast");
const raw = hex(encode(tx, [{ scheme: SCHEME.ARBITRARY, signer: null, signature: sig }]));
console.log(`raw tx ${(raw.length - 2) / 2} bytes`);
let hash, rc;
for (let attempt = 0; attempt < 3 && !rc; attempt++) {
  hash = await rpc(RPC, "eth_sendRawTransaction", [raw]).catch((e) => {
    if (/already|known/i.test(e.message)) return hash;
    throw e;
  });
  console.log(`tx hash ${hash}`);
  for (let i = 0; i < 40 && !rc; i++) {
    rc = await rpc(RPC, "eth_getTransactionReceipt", [hash]);
    if (rc) break;
    if (!(await rpc(RPC, "eth_getTransactionByHash", [hash]))) { console.log("(dropped from pool, re-sending)"); break; }
    await new Promise((r) => setTimeout(r, 1000));
  }
}
if (!rc) throw new Error("not mined");
step("mined");
console.log(`block ${BigInt(rc.blockNumber)}  payer ${rc.payer}  gasUsed ${BigInt(rc.gasUsed)}`);
(rc.frameReceipts || []).forEach((f, i) =>
  console.log(`  frame ${i}: ${["failed", "ok", "skipped"][Number(f.status)] ?? f.status}  gas ${BigInt(f.gasUsed)}`));
console.log(`recipient ${TO} balance ${cast("balance", "--rpc-url", RPC, "--ether", TO)} ETH`);
if (args.dora) console.log(`Dora: ${args.dora}/tx/${hash}`);

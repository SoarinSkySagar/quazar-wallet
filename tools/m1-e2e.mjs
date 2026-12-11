#!/usr/bin/env node
// M1 end-to-end on the Hegota devnet: deploy LeanSphincsVerifier + QuazarFactory, create a
// QuazarAccount for a leanSPHINCS key, and send leanSPHINCS-signed EIP-8141 frame transactions.
//
//   (cd ../pq-wallet && EL_EXTRA_PARAMS="--mempool.max-verify-gas=300000" ./devnet.sh up)
//   (cd contracts && forge build) && cargo build --release -p quazar-lean-cli
//   node tools/m1-e2e.mjs --rpc http://127.0.0.1:<el-rpc-port> [--txs 6]
//
// Checks: transfer from the account; VERIFY frame gas; tampered / wrong-key signatures
// rejected; key rotation through a SENDER frame (old key then rejected, new key works);
// ERC-1271. Uses devnet-only keys.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MODE, SCHEME, encode, hex, rpc, sigHash, bytes } from "./frametx.mjs";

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
const VERIFY_GAS = BigInt(args["verify-gas"] || 280_000);
const TXS = Number(args.txs || 6);
const ALICE = "0x000000000000000000000000000000000000a11c";
const CLI = join(ROOT, "target/release/quazar-lean");

const sh = (cmd, a) => execFileSync(cmd, a, { encoding: "utf8" }).trim();
const cast = (...a) => sh("cast", a);
const c12 = (...a) => JSON.parse(sh(CLI, a));
const masterOf = (label) => cast("keccak", label);
const artifact = (p) => JSON.parse(readFileSync(join(ROOT, "contracts/out", p), "utf8")).bytecode.object;

function deploy(initcode) {
  const out = JSON.parse(cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--json", "--create", initcode));
  if (out.status !== "0x1") throw new Error("deploy failed");
  return out.contractAddress;
}
const send = (to, sig, ...a) => {
  const out = JSON.parse(cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--json", to, sig, ...a));
  if (out.status !== "0x1") throw new Error(`${sig} failed`);
  return out;
};

// ---------------- deploy ----------------
const verifier = deploy(artifact("LeanSphincs.sol/LeanSphincsVerifier.json"));
const accountInit = artifact("QuazarAccount.yul/QuazarAccount.json");
const factoryArgs = cast("abi-encode", "constructor(address,bytes)", verifier, accountInit).slice(2);
const factory = deploy(artifact("QuazarFactory.sol/QuazarFactory.json") + factoryArgs);
console.log(`verifier ${verifier}\nfactory  ${factory}`);

const master0 = masterOf("quazar/devnet/account/0");
const master1 = masterOf("quazar/devnet/account/0/rotated");
const pk0 = c12("pubkey", master0);
const pk1 = c12("pubkey", master1);
const account = cast("call", "--rpc-url", RPC, factory, "getAddress(bytes32,bytes32,uint256)(address)", pk0.pkSeed, pk0.pkRoot, "0");
send(factory, "createAccount(bytes32,bytes32,uint256)", pk0.pkSeed, pk0.pkRoot, "0");
cast("send", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--value", "2ether", account);
console.log(`account  ${account} (balance ${cast("balance", "--rpc-url", RPC, "--ether", account)} ETH)`);

// ethrex bogota-devnet-2 evicts a frame tx sent in the same slot as its sender's
// creation/funding (payload built on the older parent); wait for a fresh block first.
async function nextBlock() {
  const start = BigInt(await rpc(RPC, "eth_blockNumber"));
  while (BigInt(await rpc(RPC, "eth_blockNumber")) <= start) await new Promise((r) => setTimeout(r, 500));
}
await nextBlock();

// ---------------- frame txs ----------------
const chainId = BigInt(await rpc(RPC, "eth_chainId"));

async function buildTx(master, body, { tamper = false } = {}) {
  const nonce = BigInt(await rpc(RPC, "eth_getTransactionCount", [account, "latest"]));
  const baseFee = BigInt((await rpc(RPC, "eth_getBlockByNumber", ["latest", false])).baseFeePerGas || "0x1");
  const maxPriority = 10n ** 9n;
  const frames = [{ mode: MODE.VERIFY, flags: 3, target: null, gas: VERIFY_GAS, stateGas: 0n, value: 0n, data: "0x" }, ...body];
  const totalGas = frames.reduce((n, f) => n + f.gas + (f.stateGas ?? 0n), 0n) + 600_000n; // intrinsic + calldata floor
  const tx = { chainId, nonceKeys: [], nonceSeq: nonce, sender: account, frames, maxFee: totalGas * (baseFee * 2n + maxPriority), maxPriority };
  const placeholder = [{ scheme: SCHEME.ARBITRARY, signer: null, signature: new Uint8Array(5646) }];
  const h = hex(sigHash(tx, placeholder));
  const s = c12("sign", master, h);
  const sig = bytes(s.sig);
  if (tamper) sig[1000] ^= 1;
  return { raw: hex(encode(tx, [{ scheme: SCHEME.ARBITRARY, signer: null, signature: sig }])), sigHash: h, verifyHashes: s.verifyHashes };
}

async function submit(t) {
  // Re-send the same signed tx if the node drops it from the pool unmined (see nextBlock).
  let hash, rc;
  for (let attempt = 0; attempt < 3 && !rc; attempt++) {
    hash = await rpc(RPC, "eth_sendRawTransaction", [t.raw]).catch((e) => {
      if (String(e.message).match(/already|known/i)) return hash;
      throw e;
    });
    for (let i = 0; i < 36 && !rc; i++) {
      rc = await rpc(RPC, "eth_getTransactionReceipt", [hash]);
      if (rc) break;
      const inPool = await rpc(RPC, "eth_getTransactionByHash", [hash]);
      if (!inPool) { console.log(`  (tx ${hash.slice(0, 12)}… dropped from pool, re-sending)`); break; }
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  if (!rc) throw new Error(`tx ${hash} not mined`);
  const frames = (rc.frameReceipts || []).map((f) => ({ status: Number(f.status), gas: f.gasUsed }));
  return { hash, rc, frames };
}

async function expectRejected(label, t) {
  try {
    const hash = await rpc(RPC, "eth_sendRawTransaction", [t.raw]);
    // If a node accepted it into the pool, it must still never be included.
    await new Promise((r) => setTimeout(r, 15000));
    const rc = await rpc(RPC, "eth_getTransactionReceipt", [hash]);
    if (rc) throw new Error(`${label}: INCLUDED (${hash})`);
    console.log(`  ok  ${label}: accepted by pool but never included`);
  } catch (e) {
    if (String(e.message).includes("INCLUDED")) throw e;
    console.log(`  ok  ${label}: rejected (${String(e.message).slice(0, 90)})`);
  }
}

const transfer = [{ mode: MODE.SENDER, flags: 0, target: ALICE, gas: 50_000n, stateGas: 600_000n, value: 10n ** 15n, data: "0x" }];
const verifyGas = [];

console.log(`\n1. ${TXS} leanSPHINCS-signed transfers (VERIFY limit ${VERIFY_GAS})`);
for (let i = 0; i < TXS; i++) {
  const t = await buildTx(master0, transfer);
  const r = await submit(t);
  const vg = r.frames[0]?.gas;
  verifyGas.push({ vg, hashes: t.verifyHashes });
  console.log(`  tx ${r.hash.slice(0, 18)}… block ${BigInt(r.rc.blockNumber)} payer ${r.rc.payer} frames ${JSON.stringify(r.frames)} gasUsed ${BigInt(r.rc.gasUsed)} verifyHashes ${t.verifyHashes}`);
  if (r.frames[1]?.status !== 1) throw new Error("transfer frame failed");
}
console.log(`  alice balance ${cast("balance", "--rpc-url", RPC, "--ether", ALICE)} ETH`);

console.log("\n2. invalid signatures");
await expectRejected("tampered signature", await buildTx(master0, transfer, { tamper: true }));
await expectRejected("signature from another key", await buildTx(master1, transfer));

console.log("\n3. key rotation through a SENDER frame");
const rotateData = cast("calldata", "rotateKey(bytes32,bytes32)", pk1.pkSeed, pk1.pkRoot);
const rot = await submit(await buildTx(master0, [{ mode: MODE.SENDER, flags: 0, target: account, gas: 60_000n, stateGas: 100_000n, value: 0n, data: rotateData }]));
console.log(`  rotate ${rot.hash.slice(0, 18)}… frames ${JSON.stringify(rot.frames)}`);
const pkNow = cast("call", "--rpc-url", RPC, account, "publicKey()(bytes32,bytes32)").split("\n");
if (pkNow[0] !== pk1.pkSeed || pkNow[1] !== pk1.pkRoot) throw new Error(`rotation not applied: ${pkNow}`);
console.log("  ok  publicKey() is the new key");
await expectRejected("old key after rotation", await buildTx(master0, transfer));
const after = await submit(await buildTx(master1, transfer));
console.log(`  ok  new key works: frames ${JSON.stringify(after.frames)}`);

console.log("\n4. ERC-1271");
const digest = cast("keccak", "quazar erc1271 test");
// The account checks a domain-separated digest: keccak(0x19 0x51 | chainId | account | hash).
const md = c12("message-digest", String(chainId), account, digest).digest;
const s1271 = c12("sign", master1, md, "999").sig;
const raw1271 = cast("call", "--rpc-url", RPC, account, "isValidSignature(bytes32,bytes)(bytes4)", md, c12("sign", master1, digest, "998").sig);
if (raw1271 !== "0xffffffff") throw new Error("a signature over the bare hash must not pass ERC-1271");
const ok1271 = cast("call", "--rpc-url", RPC, account, "isValidSignature(bytes32,bytes)(bytes4)", digest, s1271);
const bad1271 = cast("call", "--rpc-url", RPC, account, "isValidSignature(bytes32,bytes)(bytes4)", cast("keccak", "other"), s1271);
console.log(`  isValidSignature good ${ok1271}, wrong digest ${bad1271}, bare-hash signature ${raw1271}`);
if (ok1271 !== "0x1626ba7e" || bad1271 !== "0xffffffff") throw new Error("ERC-1271 mismatch");

console.log("\nVERIFY frame execution gas (receipt) vs verify hash count:");
for (const v of verifyGas) console.log(`  ${v.vg}  hashes ${v.hashes}`);
console.log("\nall M1 devnet checks passed");

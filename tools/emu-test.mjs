#!/usr/bin/env node
// End-to-end wallet test on the EMULATOR: every companion flow through the device bridge,
// with this script pressing Approve / Reject on the device screen (DISPLAY_INPUT).
//
//   make test-emu        (starts a fresh emulator + headless bridge, runs this, stops them)
//   node tools/emu-test.mjs [--bridge 7620]   (against an emulator bridge you started)
//
// Refuses to run against a real board: it would approve signatures on it. Needs the devnet
// (make devnet) and companion/packages/core/src/devnet.json pointing at it.
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import net from "node:net";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BRIDGE = Number(process.argv[process.argv.indexOf("--bridge") + 1] || 7620) || 7620;
const require = createRequire(join(ROOT, "companion/package.json"));
const { build } = require("esbuild");

// the companion's own wallet code (and viem helpers), bundled for node
const out = join(ROOT, "tools/.cache/emu-test-core.mjs");
await build({
  stdin: {
    contents: `export * from "./packages/core/src/index.ts";
               export { hashMessage, hashTypedData, encodeFunctionData, parseEther, formatEther } from "viem";`,
    resolveDir: join(ROOT, "companion"),
    loader: "ts",
  },
  bundle: true,
  format: "esm",
  platform: "node",
  outfile: out,
  logLevel: "silent",
});
const core = await import(out);
const { QuazarWallet, DEFAULT_CONFIG, hashMessage, hashTypedData, encodeFunctionData, parseEther, formatEther } = core;

// ---------------------------------------------------------------- device screen driver

function frame(cmd, payload = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    const s = net.createConnection(BRIDGE, "127.0.0.1");
    const body = Buffer.concat([Buffer.from([0x51, cmd]), payload]);
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length);
    let buf = Buffer.alloc(0);
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        s.end();
        resolve(buf.subarray(4, 4 + buf.readUInt32BE(0)));
      }
    });
    s.on("error", reject);
    s.write(Buffer.concat([head, body]));
  });
}

/** What the "finger" does when an approval screen appears. */
let decision = "approve";
let screens = 0;
let stop = false;
(async function presser() {
  while (!stop) {
    try {
      const r = await frame(0x30); // DISPLAY_POLL
      const id = r.readUInt32BE(6);
      const kind = r[10];
      if (kind === 1) {
        const p = Buffer.alloc(5);
        p.writeUInt32BE(id);
        p[4] = decision === "approve" ? 1 : 0;
        await frame(0x31, p); // DISPLAY_INPUT
        screens++;
      }
    } catch {
      // bridge busy or restarting: try again
    }
    await new Promise((r) => setTimeout(r, 300));
  }
})();

// ---------------------------------------------------------------- checks

let failed = 0;
const t0 = Date.now();
async function step(name, fn) {
  const t = Date.now();
  try {
    const note = await fn();
    console.log(`  ok    ${name}${note ? `: ${note}` : ""}  (${((Date.now() - t) / 1000).toFixed(1)} s)`);
  } catch (e) {
    failed++;
    console.log(`  FAIL  ${name}: ${e?.message ?? e}`);
  }
}
const expect = (cond, msg) => {
  if (!cond) throw new Error(msg);
};

const cfg = { ...DEFAULT_CONFIG };
const w0 = new QuazarWallet(cfg, 0);
const w1 = new QuazarWallet(cfg, 1);
const RECIPIENT = "0x000000000000000000000000000000000000e2e7";
const OUTSIDER = "0xE25583099BA105D9ec0A67f5Ae86D90e50036425";
const receipt = (h) => w0.rpc("eth_getTransactionReceipt", [h]);
const nonceOf = async (a) => BigInt(await w0.rpc("eth_getTransactionCount", [a, "latest"]));

const info = await w0.deviceInfo();
if (!/host file \(emulator/.test(info)) {
  console.error("The bridge is talking to a real Quazar, not the emulator. This test approves");
  console.error("signatures by itself, so it only runs on the emulator (make test-emu).");
  process.exit(2);
}
console.log(`emulator via bridge :${BRIDGE}, devnet ${cfg.rpcUrl}`);

const a0 = await w0.accountAddress();
const a1 = await w1.accountAddress();

async function ready(w, label) {
  const st = await w.accountState();
  if (!st.deployed) await w.deployAccount();
  if (st.balance < parseEther("0.5")) await w.faucetFund(st.address, "1");
  return `${label} ${st.address}`;
}

await step("account 1 deployed and funded", () => ready(w0, "Account 1"));
await step("account 2 deployed and funded", () => ready(w1, "Account 2"));

await step("send 0.01 ETH (device approves)", async () => {
  const tx = await w0.send([{ to: RECIPIENT, value: parseEther("0.01") }]);
  expect(tx.success, `frames ${tx.frames.map((f) => f.status).join(", ")}`);
  return `block ${tx.blockNumber}, VERIFY ${tx.frames[0].gasUsed} gas`;
});

await step("send rejected on the device: nothing sent", async () => {
  const before = await nonceOf(a0);
  decision = "reject";
  try {
    await w0.send([{ to: RECIPIENT, value: parseEther("0.01") }]);
    throw new Error("the send went through");
  } catch (e) {
    expect(e?.code === 9, `expected device status 9 (rejected), got ${e?.code}: ${e?.message}`);
  } finally {
    decision = "approve";
  }
  expect((await nonceOf(a0)) === before, "nonce moved");
  return "device status 9, nonce unchanged";
});

const erc1271 = [{ type: "function", name: "isValidSignature", stateMutability: "view", inputs: [{ type: "bytes32" }, { type: "bytes" }], outputs: [{ type: "bytes4" }] }];
const valid = async (account, hash, sig) =>
  (await w0.rpc("eth_call", [{ to: account, data: encodeFunctionData({ abi: erc1271, functionName: "isValidSignature", args: [hash, sig] }) }, "latest"])).slice(0, 10) === "0x1626ba7e";

await step("personal_sign, valid through ERC-1271", async () => {
  const msg = "Quazar emulator test";
  const sig = await w0.signPersonal(msg);
  expect(await valid(a0, hashMessage(msg), sig), "isValidSignature rejected it");
  expect(!(await valid(a0, hashMessage(msg + "!"), sig)), "accepted for another message");
  return `${(sig.length - 2) / 2} bytes`;
});

await step("EIP-712 typed data, valid through ERC-1271", async () => {
  const td = {
    domain: { name: "Quazar Test", version: "1", chainId: cfg.chainId },
    primaryType: "Mail",
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }],
      Mail: [{ name: "from", type: "address" }, { name: "contents", type: "string" }],
    },
    message: { from: a0, contents: "hello" },
  };
  const sig = await w0.signTypedData(td);
  expect(await valid(a0, hashTypedData(td), sig), "isValidSignature rejected it");
});

await step("gas sponsorship: account 1 pays account 2's tx", async () => {
  const bal = BigInt(await w0.rpc("eth_getBalance", [a1, "latest"]));
  const req = await w1.requestSponsorship([{ to: RECIPIENT, value: parseEther("0.01") }], a0, "e2e sponsored send");
  const tx = await w0.sponsor(req);
  expect(tx.success, "a frame failed");
  const rc = await receipt(tx.hash);
  expect(rc.payer.toLowerCase() === a0.toLowerCase(), `payer ${rc.payer}`);
  const after = BigInt(await w0.rpc("eth_getBalance", [a1, "latest"]));
  expect(bal - after === parseEther("0.01"), `sender paid ${formatEther(bal - after)} ETH (expected exactly 0.01)`);
  return `block ${tx.blockNumber}, payer = account 1, sender paid no gas`;
});

await step("key rotation on account 2, then a send with the new key", async () => {
  const g = await w1.generation();
  if (g + 1 >= 4) return "skipped: account 2 is on its last key";
  const rot = await w1.rotateKey();
  expect(rot.success, "rotation failed");
  const fresh = new QuazarWallet(cfg, 1);
  expect((await fresh.generation()) === g + 1, "the account does not hold the next key");
  const tx = await fresh.send([{ to: RECIPIENT, value: parseEther("0.001") }]);
  expect(tx.success, "send with the new key failed");
  return `key ${g + 1} -> ${g + 2}`;
});

await step("multisig 2-of-3: create, fund, propose, approve, execute", async () => {
  const w1now = new QuazarWallet(cfg, 1);
  const { address: ms, tx } = await w1now.createMultisig([a1, a0, OUTSIDER], 2);
  expect(tx.success, "create failed");
  await w0.faucetFund(ms, "1");
  const p = await w1now.send([w1now.multisigCall(ms, "propose", [RECIPIENT, parseEther("0.1"), "0x"])]);
  expect(p.success, "propose failed");
  const info = await w0.multisigInfo(ms);
  const id = info.proposals[0].id;
  expect((await w0.send([w0.multisigCall(ms, "approve", [BigInt(id)])])).success, "approve failed");
  expect((await w0.send([w0.multisigCall(ms, "execute", [BigInt(id)])])).success, "execute failed");
  const bal = BigInt(await w0.rpc("eth_getBalance", [ms, "latest"]));
  expect(bal === parseEther("0.9"), `multisig holds ${formatEther(bal)} ETH`);
  return `${ms}, 0.1 ETH paid out`;
});

stop = true;
console.log(
  `\n${failed ? `${failed} FAILED` : "all passed"}: ${screens} device screens answered, ${((Date.now() - t0) / 1000).toFixed(0)} s`,
);
process.exit(failed ? 1 : 0);

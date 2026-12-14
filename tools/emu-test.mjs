#!/usr/bin/env node
// End-to-end wallet test on the EMULATOR: every companion flow through the device bridge,
// with this script pressing Approve / Reject on the device screen (DISPLAY_INPUT).
//
//   make test-emu        (starts a fresh emulator + headless bridge, runs this, stops them)
//   node tools/emu-test.mjs [--bridge 7620] [--http 7630]   (against an emulator bridge you started)
//
// Refuses to run against a real board: it would approve signatures on it. Needs the devnet
// (make devnet) and companion/packages/core/src/devnet.json pointing at it.
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import net from "node:net";
import { readFileSync } from "node:fs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BRIDGE = Number(process.argv[process.argv.indexOf("--bridge") + 1] || 7620) || 7620;
const require = createRequire(join(ROOT, "companion/package.json"));
const { build } = require("esbuild");

// the companion's own wallet code (and viem helpers), bundled for node
const out = join(ROOT, "tools/.cache/emu-test-core.mjs");
await build({
  stdin: {
    contents: `export * from "./packages/core/src/index.ts";
               export { hashMessage, hashTypedData, encodeFunctionData, parseEther, parseUnits, formatEther } from "viem";`,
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
const { QuazarWallet, DEFAULT_CONFIG, hashMessage, hashTypedData, encodeFunctionData, parseEther, parseUnits, formatEther } = core;

// ---------------------------------------------------------------- device screen driver

/** The signing PIN this test sets on the fresh emulator and enters whenever the device asks.
 *  `pinQueue` overrides it for the next 8-digit entries (a wrong PIN, a PIN change). */
let TEST_PIN = 0b1011_0010;
const pinQueue = [];
let currentPin = TEST_PIN;

const framed = (body) => {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
};

function frame(cmd, payload = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    const s = net.createConnection(BRIDGE, "127.0.0.1");
    let buf = Buffer.alloc(0);
    // the screen and the buttons need no app key (the device window uses them)
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        s.end();
        resolve(buf.subarray(4, 4 + buf.readUInt32BE(0)));
      }
    });
    s.on("error", reject);
    s.write(framed(Buffer.concat([Buffer.from([0x51, cmd]), payload])));
  });
}

/** What the "finger" does: on approval screens (kind 1) `decision`; on PIN screens (kind 3)
 *  the next digit of TEST_PIN; on other input screens (kind 4) `inputs` (right = 1). */
let decision = "approve";
let inputs = "right";
let screens = 0;
let pinDigits = 0;
let stop = false;
let lastId = -1;
(async function presser() {
  while (!stop) {
    try {
      const r = await frame(0x30); // DISPLAY_POLL
      const id = r.readUInt32BE(6);
      const kind = r[10];
      if (id !== lastId && (kind === 1 || kind === 3 || kind === 4)) {
        const p = Buffer.alloc(5);
        p.writeUInt32BE(id);
        if (kind === 3 && pinDigits % 8 === 0) currentPin = pinQueue.length ? pinQueue.shift() : TEST_PIN;
        p[4] =
          kind === 1 ? (decision === "approve" ? 1 : 0) : kind === 3 ? (currentPin >> (7 - (pinDigits++ % 8))) & 1 : inputs === "right" ? 1 : 0;
        lastId = id;
        await frame(0x31, p); // DISPLAY_INPUT
        screens++;
      }
    } catch {
      // bridge busy or restarting: try again
    }
    await new Promise((r) => setTimeout(r, 150));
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

const HTTP = Number(process.argv[process.argv.indexOf("--http") + 1] || 7630) || 7630;
const cfg = { ...DEFAULT_CONFIG, bridgeUrl: `http://127.0.0.1:${HTTP}` };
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

await step("a fresh device has no wallet: what needs the seed is refused", async () => {
  const sec = await w0.deviceSecurity();
  expect(sec.walletSet === false, `expected no wallet, got ${JSON.stringify(sec)}`);
  const e = await w0.deviceKey().catch((e) => e);
  expect(e?.code === 15, `expected no wallet (15), got ${e?.code} ${e?.message}`);
  return "status 15";
});

await step("create the wallet: the 24 words appear on the device only", async () => {
  const before = screens;
  await w0.deviceNewWallet();
  const sec = await w0.deviceSecurity();
  expect(sec.walletSet === true && sec.pinSet === false, JSON.stringify(sec));
  expect(screens - before >= 5, `only ${screens - before} screens answered`);
  const again = await w0.deviceNewWallet().catch((e) => e);
  expect(again?.code === 1, `a second new wallet should be refused, got ${again?.code}`);
  return `${screens - before} screens, a second one refused`;
});

const a0 = await w0.accountAddress();
const a1 = await w1.accountAddress();

async function ready(w, label) {
  const st = await w.accountState();
  if (!st.deployed) await w.deployAccount();
  if (st.balance < parseEther("0.5")) await w.faucetFund(st.address, "1");
  return `${label} ${st.address}`;
}

// a personal_sign through the bridge (needs no deployed account)
const signHello = (w) =>
  w.bridge("device.signMessage", { account: 0, generation: 0, engine: 0, chainId: 1, address: "0x" + "11".repeat(20), kind: "personal", data: "0x68656c6c6f" });

await step("no signing without a PIN: refused before anything is shown", async () => {
  const e = await signHello(w0).catch((e) => e);
  expect(e?.code === 13, `expected no PIN (13), got ${e?.code} ${e?.message}`);
  return "status 13";
});

await step("set the signing PIN on the device (the companion's first-time setup)", async () => {
  await w0.deviceSetPin();
  const sec = await w0.deviceSecurity();
  expect(sec.pinSet === true && sec.pinTriesLeft === 5, JSON.stringify(sec));
  return "8 digits, twice";
});

await step("wrong PIN after Approve: nothing signed, one try used; the right PIN resets", async () => {
  pinQueue.push(0b0000_0001);
  const e = await signHello(w0).catch((e) => e);
  expect(e?.code === 9 && /wrong PIN/i.test(e.message), `expected wrong PIN, got ${e?.code} ${e?.message}`);
  expect((await w0.deviceSecurity()).pinTriesLeft === 4, "one try used");
  await signHello(w0);
  expect((await w0.deviceSecurity()).pinTriesLeft === 5, "tries back to 5");
  return "4 tries left, then 5";
});

await step("change PIN: the current one, then the new one twice", async () => {
  const NEW = 0b0110_1001;
  pinQueue.push(TEST_PIN, NEW, NEW);
  await w0.deviceSetPin();
  TEST_PIN = NEW;
  await signHello(w0);
  return "signed with the new PIN";
});

await step("device security report: emulator, host-file seed, PIN set", async () => {
  const sec = await w0.deviceSecurity();
  if (!sec) throw new Error("the firmware has no security report");
  if (sec.chip || sec.developerMode || sec.seedStorage !== "hostfile" || !sec.firmware) throw new Error(JSON.stringify(sec));
  expect(sec.pinSet === true && sec.pinTriesLeft === 5 && sec.passphrase === false, JSON.stringify(sec));
  if (!/fault checks: .*CPU/.test(info)) throw new Error("info doesn't list the CPU fault check");
  return `PIN set, ${sec.pinTriesLeft} tries; firmware ${sec.firmware}`;
});

await step("recovery words: PIN again, then 4 pages on the device", async () => {
  const before = screens;
  await w0.deviceShowPhrase();
  // 8 PIN digits + the warning + 4 pages
  expect(screens - before >= 13, `only ${screens - before} screens answered`);
  const sec = await w0.deviceSecurity();
  expect(sec.pinTriesLeft === 5, "a right PIN keeps all tries");
  return `${screens - before} screens`;
});

await step("private key: PIN, a warning, then 2 pages of the account key on the device", async () => {
  const before = screens;
  await w0.deviceShowKey(0);
  // 8 PIN digits + the warning + 2 pages
  expect(screens - before >= 11, `only ${screens - before} screens answered`);
  const bad = await w0.deviceShowKey(9).catch((e) => e);
  expect(bad?.code === 1, `expected a refusal of key 9, got ${bad?.code}`);
  return `${screens - before} screens`;
});

await step("erase cancelled on the device: same wallet", async () => {
  const k = await w0.deviceKey();
  inputs = "left"; // KEEP
  const e = await w0.deviceWipe().catch((e) => e);
  inputs = "right";
  expect(e?.code === 9, `expected cancelled (9), got ${e?.code} ${e?.message}`);
  expect((await w0.deviceKey()).pkSeed === k.pkSeed, "the device key changed");
  return "KEEP: nothing erased";
});
await step("account 1 deployed and funded", () => ready(w0, "Account 1"));
await step("account 2 deployed and funded", () => ready(w1, "Account 2"));

await step("home screen: balance and address, the address checked by the device", async () => {
  const st = await w0.accountState();
  const initCode = await w0.accountInitCode();
  const home = (address) =>
    w0.bridge("device.home", {
      account: 0,
      balance: st.balance.toString(),
      address,
      factory: cfg.contracts.accountFactory,
      verifier: cfg.contracts.verifier,
      initCode,
    });
  const bad = await home(OUTSIDER);
  expect(bad.addressChecked === false, `a wrong address was accepted: ${JSON.stringify(bad)}`);
  const ok = await home(st.address);
  expect(ok.addressChecked === true, `the device did not confirm its own address: ${JSON.stringify(ok)}`);
  return `address ${st.address.slice(0, 10)}... confirmed, a wrong one refused`;
});

await step("send 0.01 ETH (device approves)", async () => {
  const tx = await w0.send([{ to: RECIPIENT, value: parseEther("0.01") }]);
  expect(tx.success, `frames ${tx.frames.map((f) => f.status).join(", ")}`);
  return `block ${tx.blockNumber}, VERIFY ${tx.frames[0].gasUsed} gas`;
});

await step("send rejected on the device: nothing sent", async () => {
  const before = await nonceOf(a0);
  decision = "reject";
  const t = Date.now();
  try {
    await w0.send([{ to: RECIPIENT, value: parseEther("0.01") }]);
    throw new Error("the send went through");
  } catch (e) {
    expect(e?.code === 9, `expected device status 9 (rejected), got ${e?.code}: ${e?.message}`);
  } finally {
    decision = "approve";
  }
  expect((await nonceOf(a0)) === before, "nonce moved");
  expect(Date.now() - t < 8000, `the reject took ${Date.now() - t} ms (background signing not cancelled?)`);
  return "device status 9, nonce unchanged";
});

const erc1271 = [{ type: "function", name: "isValidSignature", stateMutability: "view", inputs: [{ type: "bytes32" }, { type: "bytes" }], outputs: [{ type: "bytes4" }] }];
const valid = async (account, hash, sig) =>
  (await w0.rpc("eth_call", [{ to: account, data: encodeFunctionData({ abi: erc1271, functionName: "isValidSignature", args: [hash, sig] }) }, "latest"])).slice(0, 10) === "0x1626ba7e";

const TOKEN = cfg.tokens[0];
const tokenBal = (owner) => w0.tokenBalance(TOKEN.address, owner);

await step("batch: 3 transfers (ETH, token, ETH) in one transaction, one VERIFY frame", async () => {
  expect(!!TOKEN, "no test token in devnet.json: run `make deploy`");
  await w0.mintTestTokens(TOKEN.address, a0, parseUnits("100", TOKEN.decimals));
  const before = { eth: BigInt(await w0.rpc("eth_getBalance", [RECIPIENT, "latest"])), tok: await tokenBal(RECIPIENT) };
  const t = await w0.buildTx([
    { to: RECIPIENT, value: parseEther("0.01") },
    w0.tokenTransferCall(TOKEN.address, RECIPIENT, parseUnits("5", TOKEN.decimals)),
    { to: RECIPIENT, value: parseEther("0.02") },
  ]);
  expect(t.frames.filter((f) => f.mode === 1).length === 1, "more than one VERIFY frame");
  const screensBefore = screens;
  const tx = await w0.send([
    { to: RECIPIENT, value: parseEther("0.01") },
    w0.tokenTransferCall(TOKEN.address, RECIPIENT, parseUnits("5", TOKEN.decimals)),
    { to: RECIPIENT, value: parseEther("0.02") },
  ]);
  expect(tx.success, `frames ${tx.frames.map((f) => f.status).join(", ")}`);
  expect(tx.frames.length === 4, `expected 1 VERIFY + 3 calls, got ${tx.frames.length} frames`);
  const after = { eth: BigInt(await w0.rpc("eth_getBalance", [RECIPIENT, "latest"])), tok: await tokenBal(RECIPIENT) };
  expect(after.eth - before.eth === parseEther("0.03"), "the ETH did not arrive");
  expect(after.tok - before.tok === parseUnits("5", TOKEN.decimals), "the token did not arrive");
  // 3 review pages + the approval + 8 PIN digits
  expect(screens - screensBefore >= 12, `only ${screens - screensBefore} screens answered`);
  return `block ${tx.blockNumber}, 3 review pages, VERIFY ${tx.frames[0].gasUsed} gas`;
});

await step("clear signing: a signed descriptor puts the call in words (DemoBoard.post)", async () => {
  const board = JSON.parse(readFileSync(join(ROOT, "companion/packages/core/src/devnet.json"), "utf8")).contracts.demoBoard;
  expect(!!board, "no demoBoard in devnet.json: run `make deploy`");
  const boardAbi = [
    { type: "function", name: "post", stateMutability: "nonpayable", inputs: [{ type: "string" }], outputs: [{ type: "uint256" }] },
    { type: "function", name: "noteCount", stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] },
  ];
  const count = async () => BigInt(await w0.rpc("eth_call", [{ to: board, data: encodeFunctionData({ abi: boardAbi, functionName: "noteCount" }) }, "latest"]));
  const before = await count();
  const screensBefore = screens;
  const tx = await w0.send([{ to: board, data: encodeFunctionData({ abi: boardAbi, functionName: "post", args: ["hello from the emulator"] }) }]);
  expect(tx.success, `frames ${tx.frames.map((f) => f.status).join(", ")}`);
  expect((await count()) === before + 1n, "the note was not posted");
  // the review page of the descriptor's words, then the approval, then 8 PIN digits
  expect(screens - screensBefore >= 10, `only ${screens - screensBefore} screens answered (no review page?)`);
  return `block ${tx.blockNumber}, ${screens - screensBefore} screens (a review page of the descriptor's words)`;
});

await step("clear signing: arrays and tuples (DemoBoard.postMany, postWithTips) read on the device", async () => {
  const board = JSON.parse(readFileSync(join(ROOT, "companion/packages/core/src/devnet.json"), "utf8")).contracts.demoBoard;
  const abi = [
    { type: "function", name: "postMany", stateMutability: "nonpayable", inputs: [{ type: "string[]" }], outputs: [] },
    { type: "function", name: "postWithTips", stateMutability: "nonpayable", inputs: [{ type: "tuple[]", components: [{ name: "who", type: "address" }, { name: "cents", type: "uint256" }] }, { type: "string" }], outputs: [] },
    { type: "function", name: "noteCount", stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] },
  ];
  const count = async () => BigInt(await w0.rpc("eth_call", [{ to: board, data: encodeFunctionData({ abi, functionName: "noteCount" }) }, "latest"]));
  const before = await count();
  let screensBefore = screens;
  let tx = await w0.send([{ to: board, data: encodeFunctionData({ abi, functionName: "postMany", args: [["first note", "second note", "third note"]] }) }]);
  expect(tx.success, `postMany: frames ${tx.frames.map((f) => f.status).join(", ")}`);
  const pagesMany = screens - screensBefore;
  screensBefore = screens;
  tx = await w0.send([
    { to: board, data: encodeFunctionData({ abi, functionName: "postWithTips", args: [[{ who: RECIPIENT, cents: 250n }, { who: a1, cents: 1000n }], "thanks both"] }) },
  ]);
  expect(tx.success, `postWithTips: frames ${tx.frames.map((f) => f.status).join(", ")}`);
  const pagesTips = screens - screensBefore;
  expect((await count()) === before + 4n, "the notes were not posted");
  // each call: review pages of its words (a note per line, a tip block per person), the approval, 8 PIN digits
  expect(pagesMany >= 10 && pagesTips >= 10, `screens answered ${pagesMany} / ${pagesTips}`);
  return `postMany ${pagesMany} screens, postWithTips ${pagesTips} screens`;
});

await step("clear signing: a release root the firmware's key didn't sign is refused", async () => {
  const { clearRelease } = core;
  const flipped = clearRelease.signature.slice(0, 200) + (clearRelease.signature[200] === "0" ? "1" : "0") + clearRelease.signature.slice(201);
  const e = await w0.bridge("device.setClearRoot", { root: clearRelease.root, signature: flipped }).catch((e) => e);
  expect(e instanceof Error, "a tampered signature was accepted");
  const ok = await w0.bridge("device.setClearRoot", { root: clearRelease.root, signature: clearRelease.signature });
  expect(ok.root.toLowerCase() === clearRelease.root.toLowerCase(), "the real release was refused");
  return "tampered signature refused, the release's accepted";
});

await step("batch rejected on a review page: nothing sent", async () => {
  const before = await nonceOf(a0);
  inputs = "left"; // REJECT on the first page
  const e = await w0.send([{ to: RECIPIENT, value: parseEther("0.01") }, { to: RECIPIENT, value: parseEther("0.01") }]).catch((e) => e);
  inputs = "right";
  expect(e?.code === 9, `expected rejected (9), got ${e?.code} ${e?.message}`);
  expect((await nonceOf(a0)) === before, "nonce moved");
  return "device status 9, nonce unchanged";
});

await step("a batch can be sponsored too (one VERIFY frame for the sender, one for the payer)", async () => {
  const bal = BigInt(await w0.rpc("eth_getBalance", [a1, "latest"]));
  const calls = [{ to: RECIPIENT, value: parseEther("0.01") }, { to: RECIPIENT, value: parseEther("0.02") }];
  const req = await w1.requestSponsorship(calls, a0, "e2e sponsored batch");
  const tx = await w0.sponsor(req);
  expect(tx.success, "a frame failed");
  expect((await receipt(tx.hash)).payer.toLowerCase() === a0.toLowerCase(), "wrong payer");
  const after = BigInt(await w0.rpc("eth_getBalance", [a1, "latest"]));
  expect(bal - after === parseEther("0.03"), `sender paid ${formatEther(bal - after)} ETH (expected exactly 0.03)`);
  return `block ${tx.blockNumber}`;
});

await step("more than 8 calls are refused by the device", async () => {
  const calls = Array.from({ length: 9 }, () => ({ to: RECIPIENT, value: 1n }));
  const e = await w0.send(calls).catch((e) => e);
  expect(e?.code === 1 && /at most 8/.test(e.message), `expected a refusal, got ${e?.code} ${e?.message}`);
  return "status 1";
});

await step("personal_sign, valid through ERC-1271", async () => {
  const msg = "Quazar emulator test";
  const sig = await w0.signPersonal(msg);
  expect(await valid(a0, hashMessage(msg), sig), "isValidSignature rejected it");
  expect(!(await valid(a0, hashMessage(msg + "!"), sig)), "accepted for another message");
  return `${(sig.length - 2) / 2} bytes`;
});

await step("sign in with Ethereum: a long message is read page by page on the device, then signed", async () => {
  const msg = [
    "app.example wants you to sign in with your Ethereum account:",
    a0,
    "",
    "Sign in to Example. This only proves you own this account and costs no gas.",
    "",
    "URI: https://app.example",
    "Version: 1",
    `Chain ID: ${cfg.chainId}`,
    "Nonce: 32891756",
    "Issued At: 2026-12-11T10:00:00.000Z",
  ].join("\n");
  const before = screens;
  const sig = await w0.signPersonal(msg);
  // review pages + the approval + 8 PIN digits
  expect(screens - before >= 11, `only ${screens - before} screens answered (no review pages?)`);
  expect(await valid(a0, hashMessage(msg), sig), "isValidSignature rejected it");
  return `${screens - before} screens, valid through ERC-1271`;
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
  // the other owner account finds it by itself (it didn't create it)
  expect((await w0.discoverMultisigs()).some((m) => m.toLowerCase() === ms.toLowerCase()), "account 1 doesn't see the multisig");
  const info = await w0.multisigInfo(ms);
  expect(info.proposals.length > 0, "account 1 doesn't see the proposal");
  const id = info.proposals[0].id;
  expect((await w0.send([w0.multisigCall(ms, "approve", [BigInt(id)])])).success, "approve failed");
  expect((await w0.send([w0.multisigCall(ms, "execute", [BigInt(id)])])).success, "execute failed");
  const bal = BigInt(await w0.rpc("eth_getBalance", [ms, "latest"]));
  expect(bal === parseEther("0.9"), `multisig holds ${formatEther(bal)} ETH`);
  return `${ms}, 0.1 ETH paid out`;
});

await step("multisig pays out an ERC-20 token: propose transfer, approve, execute", async () => {
  const w1now = new QuazarWallet(cfg, 1);
  const { address: ms, tx } = await w1now.createMultisig([a1, a0, OUTSIDER], 2);
  expect(tx.success, "create failed");
  await w0.mintTestTokens(TOKEN.address, ms, parseUnits("50", TOKEN.decimals));
  const t = w1now.tokenTransferCall(TOKEN.address, RECIPIENT, parseUnits("20", TOKEN.decimals));
  const before = await tokenBal(RECIPIENT);
  expect((await w1now.send([w1now.multisigCall(ms, "propose", [TOKEN.address, 0n, t.data])])).success, "propose failed");
  const id = (await w0.multisigInfo(ms)).proposals[0].id;
  expect((await w0.send([w0.multisigCall(ms, "approve", [BigInt(id)])])).success, "approve failed");
  expect((await w0.send([w0.multisigCall(ms, "execute", [BigInt(id)])])).success, "execute failed");
  expect((await tokenBal(RECIPIENT)) - before === parseUnits("20", TOKEN.decimals), "the token payout did not arrive");
  expect((await tokenBal(ms)) === parseUnits("30", TOKEN.decimals), "the multisig balance is wrong");
  return `${ms}, 20 ${TOKEN.symbol} paid out`;
});

// ---- the tripwire (last: a tripped device is locked) ----
const cutFile = `${process.env.QUAZAR_STATE ?? ""}.tripwire-cut`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

await step("tripwire: always on, and the wire reads right", async () => {
  expect(!!process.env.QUAZAR_STATE, "QUAZAR_STATE is not set (run through tools/emu-test.sh)");
  const t = await w0.deviceTripwire();
  expect(t.armed && !t.tripped, `expected armed and not tripped, got ${JSON.stringify(t)}`);
  expect(t.wireOk, "the wire does not read right");
  const e = await w0.bridge("device.tripwire", { action: "disarm" }).catch((e) => e);
  expect(e instanceof Error || e?.code, "the tripwire must not accept a disarm");
  return "armed, wire ok, no way to disarm";
});

await step("tripwire: signing works with the wire intact", async () => {
  const tx = await w0.send([{ to: RECIPIENT, value: parseEther("0.001") }]);
  expect(tx.success, "the send failed with an intact wire");
  return "sent 0.001 ETH";
});

await step("tripwire: cut the wire, and an idle device notices on its own", async () => {
  const { writeFileSync } = await import("node:fs");
  writeFileSync(cutFile, "cut");
  await sleep(6000); // the idle device tests its wire every few seconds
  const t = await w0.deviceTripwire();
  expect(t.tripped && !t.wireOk, `expected tripped, got ${JSON.stringify(t)}`);
  const sec = await w0.deviceSecurity();
  expect(sec?.pinTriesLeft === 0, `the PIN should be locked like five wrong tries, got ${sec?.pinTriesLeft} tries left`);
  return "tripped, PIN tries 0";
});

await step("tripwire: a tripped device refuses everything but the reset", async () => {
  const e = await w0.bridge("device.pubkey", { account: 0, generation: 0 }).catch((e) => e);
  expect(e?.code === 16, `expected status 16 (tripped), got ${e?.code} ${e?.message}`);
  const e2 = await w0.send([{ to: RECIPIENT, value: parseEther("0.001") }]).catch((e) => e);
  expect(e2?.code === 16, `a send should be refused with 16, got ${e2?.code} ${e2?.message}`);
  return "public key and send refused (16)";
});

await step("tripwire: putting the wire back does not unlock it", async () => {
  const { rmSync } = await import("node:fs");
  rmSync(cutFile);
  await sleep(4000);
  const t = await w0.deviceTripwire();
  expect(t.tripped && t.wireOk, `expected still tripped with the wire back, got ${JSON.stringify(t)}`);
  const e = await w0.bridge("device.pubkey", { account: 0, generation: 0 }).catch((e) => e);
  expect(e?.code === 16, `still locked expected, got ${e?.code}`);
  return "wire ok again, still locked: only the PIN reset unlocks";
});

stop = true;
console.log(
  `\n${failed ? `${failed} FAILED` : "all passed"}: ${screens} device screens answered, ${((Date.now() - t0) / 1000).toFixed(0)} s`,
);
process.exit(failed ? 1 : 0);

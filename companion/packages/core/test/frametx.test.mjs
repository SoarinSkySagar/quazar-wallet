// The TypeScript encoder must produce byte-identical sig hashes to tools/frametx.mjs, the
// encoder already used for transactions mined on the devnet.
import { test } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, ".core.bundle.mjs");
await build({ entryPoints: [join(here, "../src/index.ts")], bundle: true, format: "esm", platform: "node", outfile: out, logLevel: "silent" });
const core = await import(out);
const legacy = await import(join(here, "../../../../tools/frametx.mjs"));

const sender = "0x421c48fc2a31675ffedcfdfcdeb67315b9b32c23";
const tx = {
  chainId: 3151908n, nonceSeq: 7n, sender,
  frames: [
    { mode: 1, flags: 3, target: null, gas: 280000n, stateGas: 0n, value: 0n, data: "0x" },
    { mode: 2, flags: 0, target: "0x000000000000000000000000000000000000a11c", gas: 50000n, stateGas: 600000n, value: 10n ** 16n, data: "0x" },
    { mode: 2, flags: 0, target: "0x1111111111111111111111111111111111111111", gas: 90000n, stateGas: 600000n, value: 0n, data: "0xa9059cbb" + "00".repeat(64) },
  ],
  maxFee: 3_117_332_000_000_000n, maxPriority: 1_000_000_000n,
};

test("sig hash matches the on-chain-proven JS encoder", () => {
  const placeholder = [{ scheme: 0, signer: null, signature: new Uint8Array(5646) }];
  const want = legacy.hex(legacy.sigHash({ ...tx, nonceKeys: [] }, placeholder));
  assert.equal(core.sigHash(tx), want);
});

test("signed encoding matches", () => {
  const sig = new Uint8Array(5646).fill(7);
  const want = legacy.hex(legacy.encode({ ...tx, nonceKeys: [] }, [{ scheme: 0, signer: null, signature: sig }]));
  assert.equal(core.encodeSigned(tx, legacy.hex(sig)), want);
  assert.throws(() => core.encodeSigned(tx, "0x1234"));
});

test("intHex is minimal", () => {
  assert.equal(core.intHex(0), "0x");
  assert.equal(core.intHex(1), "0x01");
  assert.equal(core.intHex(256), "0x0100");
});

test("sponsored tx (one leanSPHINCS signature, pay frame without one): same sig hash as the legacy encoder", () => {
  const sponsored = {
    ...tx,
    frames: [
      { mode: 1, flags: 2, target: null, gas: 250000n, stateGas: 0n, value: 0n, data: "0x" },
      { mode: 1, flags: 1, target: "0x70bc14039d2ada8d2dcd4b806b9b79e78529680d", gas: 40000n, stateGas: 0n, value: 0n, data: "0x" },
      tx.frames[1],
    ],
  };
  const placeholder = [{ scheme: 0, signer: null, signature: new Uint8Array(5646) }];
  const want = legacy.hex(legacy.sigHash({ ...sponsored, nonceKeys: [] }, placeholder));
  assert.equal(core.sigHash(sponsored), want);
  const s = "0x" + "ab".repeat(5646);
  assert.throws(() => core.encodeSigned(sponsored, [s, s]), /expected 1 signatures/);
  assert.ok(core.encodeSigned(sponsored, s).startsWith("0x06"));
});

test("sponsorship request code round-trips (bigints included)", () => {
  const r = {
    v: 1, chainId: 3151908, sender, sponsor: "0x70bc14039d2ada8d2dcd4b806b9b79e78529680d",
    tx: JSON.parse(JSON.stringify(tx, (_k, v) => (typeof v === "bigint" ? `${v}n` : v))),
    senderSig: "0x" + "cd".repeat(5646), summary: "Send 0.01 ETH to 0x0000...a11c", created: 1,
  };
  const code = core.encodeSponsorRequest(r);
  assert.ok(code.startsWith("quazar-sponsor:"));
  assert.deepEqual(core.decodeSponsorRequest(code), r);
  assert.deepEqual(core.decodeSponsorRequest(`http://localhost:5173/#sponsor=${encodeURIComponent(code)}`), r);
  assert.throws(() => core.decodeSponsorRequest("hello"), /not a Quazar sponsorship request/);
});

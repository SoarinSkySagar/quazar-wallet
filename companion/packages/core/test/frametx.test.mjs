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
  const placeholder = [{ scheme: 0, signer: null, signature: new Uint8Array(6512) }];
  const want = legacy.hex(legacy.sigHash({ ...tx, nonceKeys: [] }, placeholder));
  assert.equal(core.sigHash(tx), want);
});

test("signed encoding matches", () => {
  const sig = new Uint8Array(6512).fill(7);
  const want = legacy.hex(legacy.encode({ ...tx, nonceKeys: [] }, [{ scheme: 0, signer: null, signature: sig }]));
  assert.equal(core.encodeSigned(tx, legacy.hex(sig)), want);
  assert.throws(() => core.encodeSigned(tx, "0x1234"));
});

test("intHex is minimal", () => {
  assert.equal(core.intHex(0), "0x");
  assert.equal(core.intHex(1), "0x01");
  assert.equal(core.intHex(256), "0x0100");
});

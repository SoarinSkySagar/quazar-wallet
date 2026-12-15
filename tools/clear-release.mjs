#!/usr/bin/env node
// Make the clear-signing release: compile ERC-7730 descriptors (clear/*.json) and the devnet's
// tokens into signed leaves the device reads (firmware/dabao-app-quazar/src/clear.rs has the
// format), build their Merkle tree, sign the root with the release key, and write
// companion/packages/core/src/clear.json (root, signature, every leaf with its proof).
//
//   node tools/clear-release.mjs [--registry <dir of ERC-7730 files>]
//
// The release key is a leanSPHINCS key from tools/.release-seed (made on first run, never
// committed); its public key is built into the firmware (clear_pk.bin, committed): after a new
// key, rebuild and reflash. Run by `make deploy`, since the leaves name the devnet's contracts.
// Supported ERC-7730 (calldata descriptors): `includes`, `$ref` and constants (resolved here), the
// function's ABI with tuples and arrays, paths with fields, [], [n] and [a:b], @.value / @.to /
// @.from, groups of fields over arrays, `visible`, and the formats raw, addressName, amount,
// tokenAmount, date, unit, duration, enum, nftName, tokenTicker, chainId and calldata (an inner
// call). Anything else makes that function skipped and counted (shown the old way on the device).
// EIP-712 descriptors are not read yet.
//   --dump F    write every compiled leaf to F as JSON and stop
//   --stats     only compile and print what was and wasn't supported (no signing, no output file)
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const registry = argv.includes("--registry") ? argv[argv.indexOf("--registry") + 1] : null;
const devnet = JSON.parse(readFileSync(join(ROOT, "companion/packages/core/src/devnet.json"), "utf8"));
const OUT = join(ROOT, "companion/packages/core/src/clear.json");
const ANY = "0x" + "77".repeat(20);

// ---- the leaf formats (clear.rs has them) ----
const u8 = (n) => Uint8Array.of(n);
const u16 = (n) => Uint8Array.of((n >> 8) & 255, n & 255);
const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const cat = (...a) => Uint8Array.from(a.flatMap((x) => [...x]));
const ascii = (s, max) => {
  const t = String(s).replace(/[^\x20-\x7e]/g, "?");
  return t.length > max ? t.slice(0, max - 1) + "." : t;
};
const text = (s, max) => {
  const t = ascii(s, max);
  return cat(u8(t.length), utf8ToBytes(t));
};
const addr = (a) => {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Unsupported(`bad address ${a}`);
  return hexToBytes(a.slice(2));
};
const word = (v) => {
  try {
    const n = BigInt(v);
    if (n < 0n || n >= 1n << 256n) throw new Error("range");
    return hexToBytes(n.toString(16).padStart(64, "0"));
  } catch {
    throw new Unsupported(`value ${String(v).slice(0, 20)}`);
  }
};

class Unsupported extends Error {}
const stats = { files: 0, functions: 0, compiled: 0, skipped: new Map(), eip712: 0 };
const skip = (why) => stats.skipped.set(why, (stats.skipped.get(why) ?? 0) + 1);

// ---- reading a descriptor file: includes, $ref, constants ----
const isObj = (x) => x && typeof x === "object" && !Array.isArray(x);
const merge = (base, over) => {
  if (!isObj(base) || !isObj(over)) return over ?? base;
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) out[k] = k in base ? merge(base[k], v) : v;
  return out;
};
function readDescriptor(file, seen = new Set()) {
  if (seen.has(file)) throw new Unsupported("include cycle");
  seen.add(file);
  const j = JSON.parse(readFileSync(file, "utf8"));
  if (!j.includes) return j;
  const inc = readDescriptor(join(dirname(file), j.includes), seen);
  const { includes, ...rest } = j;
  return merge(inc, rest);
}
const lookup = (root, ref) => {
  // "$.display.definitions.x" -> the object at that path
  let cur = root;
  for (const k of ref.replace(/^\$\./, "").split(".")) cur = cur?.[k];
  if (cur === undefined) throw new Unsupported(`unresolved ${ref}`);
  return cur;
};
/** Replace {"$ref": ...} (merged with its own keys) and "$." strings by what they point at. */
function resolve(x, root, depth = 0) {
  if (depth > 12) throw new Unsupported("reference loop");
  if (Array.isArray(x)) return x.map((y) => resolve(y, root, depth + 1));
  if (typeof x === "string") return x.startsWith("$.") && !/\s/.test(x) && /^\$\.(metadata|display|context)\./.test(x) ? resolve(lookup(root, x), root, depth + 1) : x;
  if (!isObj(x)) return x;
  const { $ref, ...rest } = x;
  const base = $ref ? resolve(lookup(root, $ref), root, depth + 1) : {};
  const out = isObj(base) ? { ...base } : {};
  for (const [k, v] of Object.entries(rest)) out[k] = resolve(v, root, depth + 1);
  return out;
}

// ---- ABI types ----
function parseType(t, components) {
  const arr = t.match(/^(.*)\[(\d*)\]$/);
  if (arr) {
    const el = parseType(arr[1], components);
    return arr[2] === "" ? { k: "array", el } : { k: "farray", n: Number(arr[2]), el };
  }
  if (t === "tuple") return { k: "tuple", items: components.map((c) => ({ name: c.name, ty: parseType(c.type, c.components ?? []) })) };
  if (t === "address") return { k: "address" };
  if (t === "bool") return { k: "bool" };
  if (t === "bytes") return { k: "bytes" };
  if (t === "string") return { k: "string" };
  let m = t.match(/^uint(\d*)$/);
  if (m) return { k: "uint", n: (Number(m[1] || 256) / 8) | 0 };
  m = t.match(/^int(\d*)$/);
  if (m) return { k: "int", n: (Number(m[1] || 256) / 8) | 0 };
  m = t.match(/^bytes(\d+)$/);
  if (m) return { k: "bytesN", n: Number(m[1]) };
  throw new Unsupported(`type ${t}`);
}
const canonical = (ty) =>
  ({ address: () => "address", bool: () => "bool", bytes: () => "bytes", string: () => "string", uint: () => `uint${ty.n * 8}`, int: () => `int${ty.n * 8}`, bytesN: () => `bytes${ty.n}`, array: () => `${canonical(ty.el)}[]`, farray: () => `${canonical(ty.el)}[${ty.n}]`, tuple: () => `(${ty.items.map((i) => canonical(i.ty)).join(",")})` })[ty.k]();
function encodeType(ty, budget = { n: 0 }, depth = 0) {
  if (++budget.n > 96 || depth > 6) throw new Unsupported("type too large for the device");
  switch (ty.k) {
    case "uint": return cat(u8(0), u8(ty.n));
    case "int": return cat(u8(1), u8(ty.n));
    case "address": return u8(2);
    case "bool": return u8(3);
    case "bytesN": return cat(u8(4), u8(ty.n));
    case "bytes": return u8(5);
    case "string": return u8(6);
    case "array": return cat(u8(7), encodeType(ty.el, budget, depth + 1));
    case "farray": return cat(u8(8), u16(ty.n), encodeType(ty.el, budget, depth + 1));
    case "tuple": return cat(u8(9), u8(ty.items.length), ...ty.items.map((i) => encodeType(i.ty, budget, depth + 1)));
  }
}

// ---- paths ----
const B = { args: 0, element: 1, value: 2, to: 3, from: 4 };
/** Compile `path` against the function's argument tuple (and the group's element type for "#."). Returns {bytes, ty}. */
function compilePath(path, argsTy, elementTy) {
  if (typeof path !== "string") throw new Unsupported("path is not a string");
  let segs = path.replace(/\[/g, ".[").split(".").filter((x) => x !== "");
  let base = B.args;
  let ty = argsTy;
  if (segs[0] === "@") {
    const what = segs[1];
    if (!["value", "to", "from"].includes(what) || segs.length > 2) throw new Unsupported(`path ${path}`);
    return { bytes: cat(u8(B[what]), u8(0)), ty: what === "value" ? { k: "uint", n: 32 } : { k: "address" } };
  }
  if (segs[0] === "#") {
    // inside a group: the element; at the top: the call's own arguments
    if (elementTy) {
      base = B.element;
      ty = elementTy;
    }
    segs = segs.slice(1);
  } else if (segs[0]?.startsWith("$")) throw new Unsupported(`path ${path}`);
  else if (elementTy) {
    // inside a group a plain path is relative to the element
    base = B.element;
    ty = elementTy;
  }
  const steps = [];
  let first = base === B.args;
  for (const seg of segs) {
    if (seg === "[]") {
      if (!["array", "farray"].includes(ty.k)) throw new Unsupported(`[] on ${ty.k} in ${path}`);
      steps.push(u8(1)); ty = ty.el;
    } else if (/^\[-?\d+\]$/.test(seg)) {
      if (!["array", "farray"].includes(ty.k)) throw new Unsupported(`index on ${ty.k}`);
      steps.push(cat(u8(2), u16(Number(seg.slice(1, -1)) & 0xffff))); ty = ty.el;
    } else if (/^\[-?\d*:-?\d*\]$/.test(seg)) {
      const [a, b] = seg.slice(1, -1).split(":");
      steps.push(cat(u8(3), u16((a === "" ? 0 : Number(a)) & 0xffff), u16(b === "" ? 0x7fff : Number(b) & 0xffff)));
      // a slice of an array keeps its type; a slice of bytes or a number is bytes
      if (!["array", "farray"].includes(ty.k)) {
        if (!["bytes", "bytesN", "uint", "int", "address"].includes(ty.k)) throw new Unsupported(`slice on ${ty.k}`);
        ty = { k: "bytes" };
      }
    } else {
      if (ty.k !== "tuple") throw new Unsupported(`field ${seg} on ${ty.k} in ${path}`);
      const k = ty.items.findIndex((i) => i.name === seg);
      if (k < 0) throw new Unsupported(`no field ${seg} in ${path}`);
      steps.push(cat(u8(0), u8(k))); ty = ty.items[k].ty;
    }
    first = false;
  }
  if (steps.length > 12) throw new Unsupported("path too long");
  return { bytes: cat(u8(base), u8(steps.length), ...steps), ty };
}

/** A constant (a registry `value`): an address or a number, as a path the device reads as itself. */
function constantPath(v) {
  if (typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v)) return { bytes: cat(u8(5), u8(2), hexToBytes("0".repeat(24) + v.slice(2))), ty: { k: "address" } };
  if (typeof v === "number" || (typeof v === "string" && /^(0x[0-9a-fA-F]+|\d+)$/.test(v))) return { bytes: cat(u8(5), u8(0), word(v)), ty: { k: "uint", n: 32 } };
  if (typeof v === "string" && v.length <= 200) return { bytes: cat(u8(5), u8(6), text(v, 200)), ty: { k: "string" } };
  throw new Unsupported("value constant");
}

// ---- formats ----
const FORMATS = { raw: 0, addressName: 1, interoperableAddressName: 1, amount: 2, tokenAmount: 3, date: 4, unit: 5, duration: 6, enum: 7, nftName: 8, tokenTicker: 9, chainId: 10, calldata: 11 };
function compileFormat(fmt, params, argsTy, elementTy, valueTy) {
  const p = params ?? {};
  const tag = FORMATS[fmt ?? "raw"];
  if (tag === undefined) throw new Unsupported(`format ${fmt}`);
  switch (tag) {
    case 3: {
      const token = p.tokenPath ? compilePath(p.tokenPath, argsTy, elementTy).bytes : p.token ? constantPath(p.token).bytes : null;
      if (!token) throw new Unsupported("tokenAmount without a token");
      const native = [].concat(p.nativeCurrencyAddress ?? []).map(addr);
      const thr = p.threshold !== undefined ? cat(u8(1), word(p.threshold), text(p.message ?? "Unlimited", 24)) : u8(0);
      return cat(u8(3), token, u8(native.length), ...native, thr);
    }
    case 4: return cat(u8(4), u8(p.encoding === "blockheight" ? 1 : 0));
    case 5: return cat(u8(5), u8(Number(p.decimals ?? 0)), text(p.base ?? "", 8), u8(p.prefix ? 1 : 0));
    case 7: {
      const entries = Object.entries(p).filter(([k]) => /^\d+$/.test(k)).slice(0, 32);
      if (!entries.length) throw new Unsupported("enum without values");
      return cat(u8(7), u8(entries.length), ...entries.flatMap(([k, v]) => [word(k), text(v, 24)]));
    }
    case 8: {
      return cat(u8(8), compilePath(p.collectionPath ?? "@.to", argsTy, elementTy).bytes);
    }
    case 11: return cat(u8(11), ...(p.calleePath ? [u8(1), compilePath(p.calleePath, argsTy, elementTy).bytes] : [u8(0)]));
    default: return u8(tag);
  }
}

function compileVisible(v) {
  if (v === undefined || v === true || v === "always" || v === "optional") return cat(u8(0), u8(0));
  if (v === false || v === "never") return cat(u8(1), u8(0));
  if (isObj(v) && (v.ifNotIn || v.mustMatch)) {
    const list = v.ifNotIn ?? v.mustMatch;
    if (!Array.isArray(list) || list.length > 8) throw new Unsupported("visible list");
    if (list.some((x) => typeof x === "object")) throw new Unsupported("visible list of non-values");
    return cat(u8(v.ifNotIn ? 2 : 3), u8(list.length), ...list.map((x) => word(x)));
  }
  throw new Unsupported("visible rule");
}

function compileFields(fields, argsTy, elementTy, depth, budget) {
  if (depth > 2) throw new Unsupported("groups nested too deep");
  const out = [];
  for (const f of fields) {
    if (--budget.n < 0) throw new Unsupported("too many fields");
    if (f.fields && !f.path) {
      // a plain grouping of fields: shown in place
      out.push(...compileFields(f.fields, argsTy, elementTy, depth, budget));
      continue;
    }
    const label = f.label ?? f.path ?? "";
    const visible = compileVisible(f.visible);
    if (f.fields) {
      const p = compilePath(f.path, argsTy, elementTy);
      const el = ["array", "farray"].includes(p.ty.k) ? p.ty.el : p.ty;
      const inner = compileFields(f.fields, argsTy, el, depth + 1, budget);
      out.push(cat(text(label, 32), visible, u8(1), p.bytes, u8(inner.length), ...inner));
      continue;
    }
    const p = f.path === undefined && f.value !== undefined ? constantPath(f.value) : compilePath(f.path, argsTy, elementTy);
    out.push(cat(text(label, 32), visible, u8(0), p.bytes, compileFormat(f.format, f.params, argsTy, elementTy, p.ty)));
  }
  if (out.length > 40) throw new Unsupported("more than 40 fields");
  return out;
}

/** The contract's name for the device's page: the descriptor's metadata.contractName, else its owner or $id. */
const contractName = (j) => String(j.metadata?.contractName ?? j.metadata?.owner ?? j.context?.$id ?? "").trim();

function compileFunction(j, abi, dep, address, key, fmt) {
  stats.functions++;
  try {
    let item;
    if (/^0x[0-9a-fA-F]{8}$/.test(key)) {
      item = (abi ?? []).find((i) => i.type === "function" && bytesToHex(selectorOf(i)) === key.slice(2).toLowerCase());
      if (!item) throw new Unsupported("selector key without an ABI");
    } else if (abi) {
      item = abi.find((i) => i.type === "function" && i.name === key.split("(")[0] && keyMatches(key, i)) ?? parseSignature(key);
    } else {
      item = parseSignature(key); // the registry's keys carry the types and the names
    }
    const intent = typeof fmt.intent === "string" ? fmt.intent : isObj(fmt.intent) ? Object.values(fmt.intent).join(", ") : null;
    if (!intent) throw new Unsupported("no intent");
    const argsTy = { k: "tuple", items: item.inputs.map((i) => ({ name: i.name, ty: parseType(i.type, i.components ?? []) })) };
    const fields = compileFields(fmt.fields ?? [], argsTy, null, 0, { n: 96 });
    const selector = selectorOf(item);
    stats.compiled++;
    return {
      kind: "descriptor",
      chain: dep.chainId,
      address,
      selector: bytesToHex(selector),
      // kind 4: kind 3 plus the contract's name and the function's signature, shown on the device's page
      leaf: cat(u8(4), u32(dep.chainId), addr(address), selector, text(intent, 40), u8(argsTy.items.length), ...argsTy.items.map((i) => encodeType(i.ty)), u8(fields.length), ...fields,
        text(contractName(j), 32), text(`${item.name}(${argsTy.items.map((i) => canonical(i.ty)).join(",")})`, 64)),
    };
  } catch (e) {
    if (!(e instanceof Unsupported)) throw e;
    skip(e.message.replace(/[0-9a-fx]{8,}/gi, "…").slice(0, 60));
    return null;
  }
}
/** "name(type name, (type a, type b)[] orders)" -> {name, inputs: [{name, type, components}]} (the registry's function keys). */
function parseSignature(key) {
  const open = key.indexOf("(");
  if (open < 0 || !key.endsWith(")")) throw new Unsupported("function key");
  const name = key.slice(0, open).trim();
  const parseParam = (str) => {
    str = str.trim();
    if (str.startsWith("(")) {
      let depth = 0, end = 0;
      for (let i = 0; i < str.length; i++) {
        if (str[i] === "(") depth++;
        if (str[i] === ")" && --depth === 0) { end = i; break; }
      }
      const components = splitTop(str.slice(1, end)).map(parseParam);
      const rest = str.slice(end + 1).trim().match(/^((?:\[\d*\])*)\s*(\w*)$/);
      if (!rest) throw new Unsupported("tuple parameter");
      return { name: rest[2], type: "tuple" + rest[1], components };
    }
    const m = str.match(/^([\w]+(?:\[\d*\])*)\s*(\w*)$/);
    if (!m) throw new Unsupported(`parameter ${str.slice(0, 20)}`);
    return { name: m[2], type: m[1] };
  };
  const inner = key.slice(open + 1, -1);
  return { type: "function", name, inputs: inner.trim() === "" ? [] : splitTop(inner).map(parseParam) };
}
const splitTop = (s) => {
  const out = [];
  let depth = 0, cur = "";
  for (const c of s) {
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "," && depth === 0) { out.push(cur); cur = ""; } else cur += c;
  }
  if (cur) out.push(cur);
  return out;
};
const keyMatches = (key, item) => {
  const types = splitTop(key.slice(key.indexOf("(") + 1, key.lastIndexOf(")"))).map((p) => p.trim().split(/\s+/)[0].replace(/^tuple/, "").replace(/\s+/g, ""));
  const mine = item.inputs.map((i) => canonical(parseType(i.type, i.components ?? [])));
  return types.length === mine.length && types.every((t, i) => t === mine[i] || t.startsWith("(") || t === "tuple" || /^tuple/.test(t));
};
const selectorOf = (item) => keccak_256(utf8ToBytes(`${item.name}(${item.inputs.map((i) => canonical(parseType(i.type, i.components ?? []))).join(",")})`)).slice(0, 4);

function compileFile(file) {
  const out = [];
  let j;
  try {
    j = readDescriptor(file);
  } catch (e) {
    if (e instanceof Unsupported) { skip(e.message); return out; }
    return out; // not a descriptor
  }
  if (j.context?.eip712 || j.context?.$id === undefined && j.context?.eip712) { stats.eip712++; return out; }
  const c = j.context?.contract;
  if (!c?.deployments) return out;
  stats.files++;
  let abi = Array.isArray(c.abi) ? c.abi : null; // the registry's files have none: the function keys carry the types
  let formats;
  try {
    formats = resolve(j.display?.formats ?? {}, j);
  } catch (e) {
    if (e instanceof Unsupported) { skip(e.message.slice(0, 60)); return out; }
    throw e;
  }
  for (const dep of c.deployments) {
    let address = dep.address;
    if (address === "any") address = ANY;
    else if (address.startsWith("$")) {
      address = devnet.contracts[address.slice(1)];
      if (!address) { console.log(`  skipped ${file}: ${dep.address} is not deployed`); continue; }
    }
    for (const [key, fmt] of Object.entries(formats)) {
      const leaf = compileFunction(j, abi, dep, address, key, fmt);
      if (leaf) out.push(leaf);
    }
  }
  return out;
}

const filesIn = (dir) => readdirSync(dir, { recursive: true }).map(String).filter((f) => f.endsWith(".json")).map((f) => join(dir, f));
const files = filesIn(join(ROOT, "clear"));
if (registry) files.push(...filesIn(registry));
const entries = files.flatMap((f) => { try { return compileFile(f); } catch (e) { console.log(`  ${f}: ${e.message}`); return []; } });
if (argv.includes("--stats")) {
  console.log(`files ${stats.files}, functions ${stats.functions}, compiled ${stats.compiled} (${stats.functions ? ((100 * stats.compiled) / stats.functions).toFixed(1) : 0}%), EIP-712 files not read ${stats.eip712}`);
  for (const [why, n] of [...stats.skipped].sort((a, b) => b[1] - a[1]).slice(0, 25)) console.log(`  ${String(n).padStart(5)}  ${why}`);
  process.exit(0);
}
if (argv.includes("--dump")) {
  // every compiled leaf as JSON (for tests that read real registry descriptors on the device side)
  const out = argv[argv.indexOf("--dump") + 1];
  writeFileSync(out, JSON.stringify(entries.map((e) => ({ kind: e.kind, chain: e.chain, address: e.address, selector: e.selector, leaf: bytesToHex(e.leaf) }))));
  process.exit(0);
}
for (const t of devnet.tokens ?? []) {
  entries.push({ kind: "token", chain: devnet.chainId, address: t.address, symbol: t.symbol, leaf: cat(u8(2), u32(devnet.chainId), addr(t.address), u8(t.decimals), text(t.symbol, 11)) });
}

// ---- the tree: leaf = keccak(0x00 | leaf), node = keccak(0x01 | smaller | bigger), an odd one out goes up ----
const leafHash = (l) => keccak_256(cat(u8(0), l));
const less = (a, b) => { for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };
const node = (a, b) => keccak_256(cat(u8(1), ...(less(a, b) ? [a, b] : [b, a])));
let level = entries.map((e) => leafHash(e.leaf));
const pos = entries.map((_, i) => i);
const proofs = entries.map(() => []);
if (!level.length) throw new Error("nothing to release");
while (level.length > 1) {
  pos.forEach((p, leaf) => { if ((p ^ 1) < level.length) proofs[leaf].push(level[p ^ 1]); pos[leaf] = p >> 1; });
  const next = [];
  for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]);
  level = next;
}
const root = level[0];

// ---- sign the root with the release key ----
const seedFile = join(ROOT, "tools/.release-seed");
if (!existsSync(seedFile)) {
  writeFileSync(seedFile, bytesToHex(crypto.getRandomValues(new Uint8Array(32))) + "\n", { mode: 0o600 });
  console.log("made a new release key (tools/.release-seed): put its public key in the firmware, see below");
}
const seed = readFileSync(seedFile, "utf8").trim();
const bin = join(ROOT, "target/release/quazar-lean");
if (!existsSync(bin)) execFileSync("cargo", ["build", "--release", "-q", "-p", "quazar-lean-cli"], { cwd: ROOT, stdio: "inherit" });
const lean = (...a) => JSON.parse(execFileSync(bin, a, { encoding: "utf8" }));
const pk = lean("pubkey", seed);
const pkBytes = cat(hexToBytes(pk.pkSeed.slice(2)).slice(0, 18), hexToBytes(pk.pkRoot.slice(2)).slice(0, 18));
const pkFile = join(ROOT, "firmware/dabao-app-quazar/src/clear_pk.bin");
const inFirmware = existsSync(pkFile) && bytesToHex(readFileSync(pkFile)) === bytesToHex(pkBytes);
if (!inFirmware) {
  writeFileSync(pkFile, pkBytes);
  console.log("the release key changed: clear_pk.bin updated, REBUILD AND REFLASH the firmware");
}
const digest = keccak_256(cat(utf8ToBytes("quazar/clear/v1"), root));
const signature = lean("sign", seed, bytesToHex(digest)).sig;

writeFileSync(
  OUT,
  JSON.stringify(
    {
      root: "0x" + bytesToHex(root),
      signature,
      entries: entries.map((e, i) => ({
        kind: e.kind,
        chain: e.chain,
        address: e.address.toLowerCase(),
        ...(e.selector ? { selector: "0x" + e.selector } : { symbol: e.symbol }),
        leaf: "0x" + bytesToHex(e.leaf),
        proof: proofs[i].map((p) => "0x" + bytesToHex(p)),
      })),
    },
    null,
    1,
  ) + "\n",
);
console.log(`clear signing release: ${entries.filter((e) => e.kind === "descriptor").length} descriptors, ${entries.filter((e) => e.kind === "token").length} tokens, root 0x${bytesToHex(root).slice(0, 16)}..., ${[...stats.skipped.values()].reduce((a, b) => a + b, 0)} skipped`);

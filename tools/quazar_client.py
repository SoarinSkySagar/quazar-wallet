#!/usr/bin/env python3
"""Host client for the Quazar dabao app (firmware/dabao-app-quazar).

Transports:
  default   TCP to the virtual-display bridge on 127.0.0.1:7620 (tools/quazar_display.py, which
            talks to the Dabao or the emulator); --port 7610 = the emulator directly

  --hid     the dabao over USB HID (VID 0x1d50 / PID 0x6197)      -- `pip install hidapi`

Commands:
  version
  info       seed origin, scheme, Keccak engines, chip security state
  pubkey     [--account N] [--generation N]
  sign-test  [--account N] [--generation N] [--hash 0x..32B] [--out FILE]
             signs a test hash (random if not given) and checks the signature with the
             Rust verifier (target/release/quazar-lean); add --rpc URL --verifier ADDR to
             also check it with the on-chain LeanSphincsVerifier (needs `cast`).
  bench      [-n N]   sign N random hashes, report timings
  keccak-probe        run the combohash engine on a test state in every lane layout /
                      byte-swap setting and report which one is Keccak-f[1600]
  keccak-bench [-n N] time N permutations on the CPU, the engine and the pool, check them against software
  sign-test and bench use the combohash engine and the CPU together by default;
  --cpu: CPU only, --hw: engine alone, --bio / --parallel: BIO core variants
  --bio (sign-test, bench): a BIO core instead of the combohash engine
  compare             sign once per backend (CPU, engine, engine+CPU, BIO, BIO+CPU) and tabulate

Development app: test seed, no approval, devnet only.
"""
import argparse, json, os, secrets, socket, struct, subprocess, sys, time

MSG = 0x51
CMD_VERSION, CMD_PUBKEY, CMD_SIGN_TEST, CMD_INFO = 1, 2, 3, 5
CMD_SECURITY = 9
CMD_KECCAK_PROBE, CMD_KECCAK_BENCH, CMD_RESULT = 0x10, 0x11, 0x20
PENDING, BUSY = 7, 8
JOBS = {0: "idle", 1: "public key", 2: "sign", 3: "status", 4: "keccak probe", 5: "keccak bench", 6: "boot key derivation",
        8: "WAITING FOR APPROVAL on the device screen"}
# Rough Keccak-f permutation counts per job, for the ETA (software and hardware alike).
# leanSPHINCS: a key build (top tree) ~565,000; a signature ~77,000 + the engine's check
EXPECTED_PERMS = {1: 565_258, 2: 78_000, 6: 565_258}
STATUS = {0: "ok", 1: "bad request", 2: "unknown command", 3: "budget exhausted", 4: "signing failed",
          5: "store failed", 6: "no hardware engine", 7: "pending", 8: "busy", 9: "rejected",
          10: "no approval UI"}

# ---- reference Keccak-f[1600] (for keccak-probe) ----
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def keccak_f(a):
    """a: 25 lanes, index x + 5*y."""
    a = list(a)
    rol = lambda v, n: ((v << n) | (v >> (64 - n))) & _M if n else v
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], _ROT[x][y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) & _M for i in range(25)]
        a[0] ^= rc
    return a


def lanes_to_words(lanes, high_first, bswap):
    w = []
    for l in lanes:
        lo, hi = l & 0xFFFFFFFF, l >> 32
        pair = [hi, lo] if high_first else [lo, hi]
        w += [int.from_bytes(x.to_bytes(4, "little"), "big") if bswap else x for x in pair]
    return w


def words_to_lanes(w, high_first, bswap):
    w = [int.from_bytes(x.to_bytes(4, "little"), "big") if bswap else x for x in w]
    return [((w[2 * i] << 32) | w[2 * i + 1]) if high_first else ((w[2 * i + 1] << 32) | w[2 * i]) for i in range(25)]
SIG_LEN = 5646
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "target", "release", "quazar-lean")


def req(cmd, payload=b""):
    return bytes([MSG, cmd]) + payload


class TcpTransport:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port))

    def exchange(self, body):
        self.s.sendall(struct.pack(">I", len(body)) + body)
        n = struct.unpack(">I", self._read(4))[0]
        return self._read(n)

    def _read(self, n):
        out = b""
        while len(out) < n:
            chunk = self.s.recv(n - len(out))
            if not chunk:
                raise ConnectionError("device closed the connection")
            out += chunk
        return out


class HidTransport:
    VID, PID = 0x1D50, 0x6197

    def __init__(self):
        try:
            import hidraw as hid  # kernel hidraw backend (pip hidapi's `hid` uses libusb)
        except ImportError:
            import hid
        self.d = hid.device()
        self.d.open(self.VID, self.PID)

    def exchange(self, body):
        frame = struct.pack(">I", len(body)) + body
        for off in range(0, len(frame), 64):
            self.d.write(b"\0" + frame[off:off + 64].ljust(64, b"\0"))  # report id 0
        # Every request is answered within ~200 ms (long jobs answer PENDING), so a missing
        # report means the reply was lost, not that the device is busy.
        first = bytes(self.d.read(64, 5000))
        if not first:
            raise TimeoutError("no reply from the device within 5 s")
        buf = first
        n = struct.unpack(">I", buf[:4])[0]
        while len(buf) < 4 + n:
            chunk = bytes(self.d.read(64, 2000))
            if not chunk:
                raise TimeoutError(f"incomplete reply: got {len(buf) - 4} of {n} bytes (HID reports lost)")
            buf += chunk
        return buf[4:4 + n]


def show_progress(resp, label):
    job, perms, ms = struct.unpack(">BII", resp[2:11])
    if job == 8:
        sys.stderr.write(f"\r  {label}: waiting for Approve / Reject on the device screen ({ms / 1000:.0f} s)      ")
        sys.stderr.flush()
        return -1, ms
    rate = perms / (ms / 1000) if ms else 0
    exp = EXPECTED_PERMS.get(job)
    eta = f", ETA ~{int((exp - perms) / rate)} s" if exp and rate and perms < exp else ""
    pct = f" ({100 * perms // exp}%)" if exp else ""
    sys.stderr.write(f"\r  {label}: job '{JOBS.get(job, job)}' {perms:,} keccak permutations{pct}, "
                     f"{ms / 1000:.1f} s, {rate:,.0f}/s{eta}      ")
    sys.stderr.flush()
    return perms, ms


def call(t, cmd, payload=b""):
    """Send a request; follow PENDING/BUSY with live progress until the real answer arrives.
    A permutation count that stops moving means the device is stuck, not slow."""
    resp = t.exchange(req(cmd, payload))
    while len(resp) >= 11 and resp[0] == MSG and resp[1] == BUSY:
        # a previous job (e.g. from a client that went away) is still running: wait it out
        show_progress(resp, "device busy with an earlier job")
        time.sleep(1)
        r = t.exchange(req(CMD_RESULT))
        if r[1] not in (PENDING, BUSY):
            sys.stderr.write("\n  earlier job finished, sending our request\n")
            resp = t.exchange(req(cmd, payload))
        else:
            resp = r
    last, stalled = -1, 0
    while len(resp) >= 11 and resp[0] == MSG and resp[1] == PENDING:
        perms, ms = show_progress(resp, "working")
        stalled = stalled + 1 if perms == last and perms >= 0 else 0
        last = perms
        if stalled == 10:
            sys.stderr.write("\n  WARNING: no progress for 10 s, the device may be stuck\n")
        time.sleep(1)
        resp = t.exchange(req(CMD_RESULT))
        if len(resp) >= 2 and resp[1] == 1 and b"no job pending" in resp[2:]:
            # the job we watched was someone else's (e.g. the boot key, collected by the
            # bridge): ours was never started, so send it now
            resp = t.exchange(req(cmd, payload))
    if last >= 0:
        sys.stderr.write("\n")
    if len(resp) < 2 or resp[0] != MSG:
        raise RuntimeError(f"malformed response {resp[:16].hex()}")
    if resp[1] != 0:
        raise RuntimeError(f"device error {resp[1]} ({STATUS.get(resp[1], '?')}): {resp[2:].decode(errors='replace')}")
    return resp[2:]


def path(a):
    return struct.pack(">II", a.account, a.generation)


def pubkey(t, a):
    r = call(t, CMD_PUBKEY, path(a))
    return "0x" + r[:32].hex(), "0x" + r[32:64].hex()


def rust_verify(seed, root, h, sig):
    if not os.path.exists(CLI):
        return None
    out = subprocess.run([CLI, "verify", seed, root, h, "0x" + sig.hex()], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


ENGINE_NAMES = {0: "software (CPU)", 1: "combohash engine", 2: "combohash engine + CPU in parallel",
                3: "BIO core", 4: "BIO core + CPU in parallel"}


def engine_of(a):
    # default: the combohash engine and the CPU together (what the wallet uses); --cpu, --hw
    # (engine alone) or --bio pick another backend
    if getattr(a, "cpu", False):
        return 0
    if getattr(a, "all", False):
        return 5  # engine, BIO cores and CPU
    if getattr(a, "bio", False):
        return 4 if getattr(a, "parallel", False) else 3
    if getattr(a, "hw", False) and not getattr(a, "parallel", False):
        return 1
    return 2


def confirm_code(h):
    b = bytes.fromhex(h[2:])
    return f"{b[0]:02X}{b[1]:02X}-{b[2]:02X}{b[3]:02X}"


def sign_once(t, a, h):
    sys.stderr.write(f"  approve on the device screen: code {confirm_code(h)}\n")
    r = call(t, CMD_SIGN_TEST, path(a) + bytes.fromhex(h[2:]) + bytes([engine_of(a)]))
    # the device signs keccak256(0x19 "quazar test hash" 0x00 || hash), never the hash itself,
    # so a test signature is never valid on chain; it returns that digest
    vhashes, ms = struct.unpack(">II", r[:8])
    digest, sig = "0x" + r[8:40].hex(), r[40:]
    if len(sig) != SIG_LEN:
        raise RuntimeError(f"signature is {len(sig)} bytes, expected {SIG_LEN}")
    return vhashes, ms, sig, digest


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--hid", action="store_true", help="talk to the dabao over USB HID")
    p.add_argument("--port", type=int, default=int(os.environ.get("QUAZAR_PORT", 7620)),
                   help="TCP port: 7620 = quazar_display.py bridge (default), 7610 = emulator directly")
    p.add_argument("command", choices=["version", "pubkey", "sign-test", "bench", "keccak-probe", "keccak-bench", "compare", "info", "security", "bio-test"])
    p.add_argument("--cpu", action="store_true", help="sign with the CPU only (default: engine and CPU together)")
    p.add_argument("--hw", action="store_true", help="sign with the combohash Keccak engine alone")
    p.add_argument("--parallel", action="store_true", help="hardware + CPU on paired hashes")
    p.add_argument("--bio", action="store_true", help="use a BIO core instead of the combohash engine")
    p.add_argument("--all", action="store_true", help="engine, BIO cores and CPU together")
    p.add_argument("--account", type=int, default=0)
    p.add_argument("--generation", type=int, default=0)
    p.add_argument("--hash", help="0x-prefixed 32-byte hash for sign-test (default: random)")
    p.add_argument("--out", help="write the signature (binary) here")
    p.add_argument("--rpc", help="devnet RPC, to also verify on chain")
    p.add_argument("--verifier", help="LeanSphincsVerifier address on --rpc")
    p.add_argument("-n", type=int, default=3)
    a = p.parse_args()

    t = HidTransport() if a.hid else TcpTransport(a.port)

    if a.command == "version":
        print(call(t, CMD_VERSION).decode())
    elif a.command == "info":
        print(call(t, CMD_INFO).decode())
    elif a.command == "security":
        r = call(t, CMD_SECURITY)
        attacks, = struct.unpack(">I", r[5:9])
        yn = lambda b: "yes" if b else "no"
        print(f"chip               {'Baochip-1x' if r[1] else 'emulator'}\n"
              f"developer mode     {yn(r[2])}\n"
              f"paranoid mode      {yn(r[3])}\n"
              f"PQ boot required   {yn(r[4])}\n"
              f"possible attacks   {attacks}\n"
              f"seed storage       {['plain keystore slots', 'wrapped with the chip key', 'host file'][r[9]] if r[9] < 3 else r[9]}")
        if r[0] >= 2:
            print(f"PIN                {'set, ' + str(r[11]) + ' wrong tries left' if r[10] else 'not set'}\n"
                  f"wallet             {'passphrase' if r[12] else 'standard'}")
        print(f"firmware           {r[(13 if r[0] >= 2 else 10):].decode(errors='replace')}")
    elif a.command == "bio-test":
        # the BIO display and button engines, checked on the chip by two BIO test cores
        r = t.exchange(req(0x12))  # starts the job (answers PENDING)
        while r[1] == BUSY:  # e.g. still deriving its first key after boot
            time.sleep(1)
            t.exchange(req(CMD_RESULT))
            r = t.exchange(req(0x12))
        if r[1] not in (0, PENDING):
            sys.exit(f"device error {r[1]}: {r[2:].decode(errors='replace')} (firmware without the BIO self-test?)")
        if r[1] == 0:
            print(r[2:].decode(errors="replace"))
            sys.exit(0)
        while True:
            r = t.exchange(req(CMD_RESULT))
            if r[1] == PENDING:
                time.sleep(0.5)
                continue
            print(r[2:].decode(errors="replace"))
            sys.exit(0 if r[1] == 0 else 1)
    elif a.command == "pubkey":
        seed, root = pubkey(t, a)
        print(f"pkSeed {seed}\npkRoot {root}")
    elif a.command == "sign-test":
        seed, root = pubkey(t, a)
        h = a.hash or "0x" + secrets.token_hex(32)
        t0 = time.time()
        vhashes, ms, sig, digest = sign_once(t, a, h)
        print(f"hash        {h}")
        print(f"signed      {digest}  (test digest of the hash: never valid on chain)")
        print(f"pkSeed      {seed}\npkRoot      {root}")
        print(f"verify      {vhashes} keccak calls")
        print(f"engine      {ENGINE_NAMES[engine_of(a)]}")
        print(f"device time {ms} ms   (round trip {int((time.time() - t0) * 1000)} ms)")
        print(f"signature   {len(sig)} bytes, 0x{sig[:16].hex()}...")
        if a.out:
            open(a.out, "wb").write(sig)
            print(f"written     {a.out}")
        v = rust_verify(seed, root, digest, sig)
        if v is None:
            print("rust verify skipped (build it: cargo build --release -p quazar-lean-cli)")
        else:
            print(f"rust verify {'VALID' if v['valid'] else 'INVALID'}")
            if not v["valid"]:
                sys.exit(1)
        if a.rpc and a.verifier:
            out = subprocess.run(
                ["cast", "call", "--rpc-url", a.rpc, a.verifier,
                 "verify(bytes32,bytes32,bytes32,bytes)(bool)", seed, root, digest, "0x" + sig.hex()],
                capture_output=True, text=True, check=True).stdout.strip()
            print(f"on-chain    LeanSphincsVerifier.verify -> {out}")
            if out != "true":
                sys.exit(1)
    elif a.command == "bench":
        seed, root = pubkey(t, a)
        times = []
        for i in range(a.n):
            h = "0x" + secrets.token_hex(32)
            vhashes, ms, sig, digest = sign_once(t, a, h)
            ok = rust_verify(seed, root, digest, sig)
            times.append(ms)
            print(f"  #{i + 1}: {ms} ms, verify {vhashes} hashes, {'valid' if ok is None or ok['valid'] else 'INVALID'}")
        print(f"signing ({ENGINE_NAMES[engine_of(a)]}): min {min(times)} ms, avg {sum(times) // len(times)} ms, max {max(times)} ms")
    elif a.command == "compare":
        seed, root = pubkey(t, a)
        rows = []
        for hw, par, bio in ((False, False, False), (True, False, False), (True, True, False), (True, False, True), (True, True, True)):
            a.hw, a.parallel, a.bio = hw, par, bio
            h = "0x" + secrets.token_hex(32)
            vhashes, ms, sig, digest = sign_once(t, a, h)
            v = rust_verify(seed, root, digest, sig)
            rows.append((ENGINE_NAMES[engine_of(a)], ms, "VALID" if v is None or v["valid"] else "INVALID"))
        base = rows[0][1]
        print(f"\n{'Keccak engine':38s} {'sign time':>10s} {'speed-up':>9s}  result")
        for name, ms, ok in rows:
            print(f"{name:38s} {ms:8d} ms {base / ms:8.2f}x  {ok}")
    elif a.command == "keccak-probe":
        state = [(i * 0x9E3779B97F4A7C15 ^ 0x0123456789ABCDEF) & _M for i in range(25)]
        want = keccak_f(state)
        found = []
        for opt3 in (0x00, 0x30, 0x10, 0x20):
            for hf in (False, True):
                for bs in (False, True):
                    words = lanes_to_words(state, hf, bs)
                    out = call(t, CMD_KECCAK_PROBE, struct.pack(">I", opt3) + b"".join(x.to_bytes(4, "little") for x in words))
                    ow = [int.from_bytes(out[4 * i:4 * i + 4], "little") for i in range(64)]
                    for ohf in (False, True):
                        for obs in (False, True):
                            if words_to_lanes(ow[:50], ohf, obs) == want:
                                found.append((opt3, hf, bs, ohf, obs))
                    if opt3 == 0 and not hf and not bs:
                        print(f"raw HOUT (opt3=0, natural order): {out[:32].hex()}...")
        if found:
            for f in found:
                print(f"MATCH: opt3=0x{f[0]:02x} in(high_first={f[1]}, byteswap={f[2]}) out(high_first={f[3]}, byteswap={f[4]})")
        else:
            print("no layout matched Keccak-f[1600]")
            sys.exit(1)
    elif a.command == "keccak-bench":
        for eng, name in ((0, "CPU (one at a time)"), (1, "combohash (one at a time)"), (2, "pool (CPU+engine+BIO)")):
            try:
                r = call(t, CMD_KECCAK_BENCH, bytes([eng]) + struct.pack(">I", a.n))
            except RuntimeError as e:
                print(f"{name}: {e}")
                continue
            us, ok = struct.unpack(">IB", r)
            n = (max(a.n, 64) + 63) // 64 * 64  # the device runs whole batches of 64
            print(f"{name:26s} {n} permutations in {us} us = {us / n:.1f} us each; matches software: {bool(ok)}")
        try:
            r = call(t, CMD_KECCAK_BENCH, bytes([3]) + struct.pack(">I", a.n))
            us, ok, n = struct.unpack(">IBI", r)
            print(f"{'pool, signing-shaped':26s} {n} permutations in {us} us = {us / n:.1f} us each "
                  f"(tree nodes and 15-step chains); matches software: {bool(ok)}")
        except RuntimeError as e:
            print(f"pool, signing-shaped: {e}")


if __name__ == "__main__":
    try:
        main()
    except ConnectionRefusedError:
        sys.exit("can't reach the device: start the virtual display first (tools/.venv/bin/python "
                 "tools/quazar_display.py [--emu]), or use --hid / --port 7610")
    except (RuntimeError, TimeoutError) as e:
        sys.exit(f"\n{e}")

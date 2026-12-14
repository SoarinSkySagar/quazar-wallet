#!/usr/bin/env python3
"""Run every Keccak-f[1600] variant of the TEMPORARY benchmark firmware (firmware/dabao-bench) and
print a table: time per permutation, permutations per second, and whether the result matched the
reference. No approvals, no wallet: it talks to the board through the bridge (default port 7620),
or to the host build directly (--port 7610).

    tools/.venv/bin/python tools/keccak_bench.py [--port 7620] [--ms 1500] [--only 0,1,2]
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from quazar_client import TcpTransport, req  # noqa: E402

CMD_LIST, CMD_RUN, CMD_POOL, CMD_BIO_CAL = 0x40, 0x41, 0x42, 0x43
ID_CALIBRATE = 200


def call(t, cmd, payload=b""):
    r = t.exchange(req(cmd, payload))
    if r[1] != 0:
        raise SystemExit(f"device error {r[1]}: {r[2:].decode(errors='replace')}")
    return r[2:]


UNITS = ["CPU", "engine", "BIO-A", "BIO-B"]


def pool_matrix(t, a, cpu_variants):
    """Every combination of units, in both workloads: how many hashes per second the pool manages."""
    last = max(cpu_variants)  # the assembly variant is the last CPU one
    rows = []
    for hash_ in ((1,) if a.hash_only else (0, 1)):
        # BIO cores last, so a problem with them can't hide the rest
        for mask in ([] if a.quad_only else [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]):
            variants = (0, last) if mask & 1 else (0,)
            for v in variants:
              for q in ([int(x) for x in a.quantum.split(",")] if (v == last and mask & 1 and mask != 1) else [12]):
                for partial in ((0, 1) if (hash_ and mask & 2) else (0,)):
                  for fast in ([int(x) for x in a.bio.split(",") if hash_ or x not in ("2", "3")] if mask & 12 else [0]):
                    name = "+".join(u for i, u in enumerate(UNITS) if mask >> i & 1)
                    if mask & 12:
                        name += {0: " (BIO C)", 1: " (BIO asm)", 2: " (BIO hash)", 3: " (BIO v2)"}[fast]
                    if mask & 1:
                        name += f"({'asm' if v == last else 'ref'}{', slice ' + str(q) if v == last and mask != 1 else ''})"
                    if hash_ and mask & 2:
                        name += "[partial driver]" if partial else "[full driver]"
                    try:
                        r = call(t, CMD_POOL, bytes([mask, v, hash_, partial, q, fast]) + struct.pack(">I", a.ms))
                    except SystemExit as e:
                        rows.append((hash_, name, None, str(e)))
                        continue
                    ok, us, total, c, e, b0, b1 = struct.unpack(">BQQQQQQ", r)
                    rows.append((hash_, name, (ok, us / total, total / (us / 1e6), c, e, b0, b1, total), ""))
                    print(f"  {'hash' if hash_ else 'perm'} {name:42s} {us / total:7.2f} us each, {total / (us / 1e6):9,.0f}/s {'ok' if ok else 'WRONG'}", flush=True)
    if a.quad:
        combos = [(int(x), int(p), 0) for x in a.quad.split(",") for p in a.quad_prog.split(",")]
        if a.chain:
            combos += [(int(x), cp, int(k)) for x in a.quad.split(",") for k in a.chain.split(",") for cp in [int(c) for c in a.chain_prog.split(",")]]
        ints = lambda t: [int(x) for x in t.split(",")]
        runs = [(n, qp, ck, uc, qq, clc, mask) for (n, qp, ck) in combos for uc in ints(a.unit_chain)
                for qq in ints(a.quantum) for clc in ints(a.cpu_lc) for mask in ((3,) if uc > 1 else (0, 1, 2, 3))]
        for n, qp, ck, uc, qq, clc, mask in runs:
            if True:
                v = last
                name = "+".join(u for i, u in enumerate(UNITS[:2]) if mask >> i & 1)
                name = (name + "+" if name else "") + f"{n} BIO (shared{', v2' if qp == 3 else ''}{f', v2 chains of {ck}' if qp == 4 else ''}{f', own FIFO, chains of {ck}' if qp == 5 else ''}{f', own FIFO + lane complementing, chains of {ck}' if qp == 6 else ''})"
                if mask & 1:
                    name += f"(asm, slice {qq})"
                if uc > 1:
                    name += f" [CPU and engine chains of {uc}]"
                if clc and mask & 1:
                    name += " [CPU lane complementing]"
                elif clc:
                    continue
                try:
                    r = call(t, CMD_POOL, bytes([mask, v, 1, 1, qq, qp]) + struct.pack(">I", a.ms) + bytes([n, ck, uc, uc, clc]))
                except SystemExit as e:
                    rows.append((1, name, None, str(e)))
                    continue
                ok, us, total, c, e, b0, b1 = struct.unpack(">BQQQQQQ", r[:49])
                extra = ""
                if len(r) >= 49 + 24 and any(r[49:73]):
                    w, pu, po = struct.unpack(">QQQ", r[49:73])
                    extra = f"  (host: {w / 1000:.0f} ms waiting for an empty FIFO, {pu / 1000:.0f} ms pushing, {po / 1000:.0f} ms popping)"
                rows.append((1, name, (ok, us / total, total / (us / 1e6), c, e, b0, b1, total), ""))
                print(f"  hash {name:42s} {us / total:7.2f} us each, {total / (us / 1e6):9,.0f}/s {'ok' if ok else 'WRONG'}{extra}", flush=True)
    for hash_ in (0, 1):
        print(f"\n{'hash-shaped blocks' if hash_ else 'whole-state permutations'}: units working together")
        print(f"{'us / perm':>10}  {'perms / s':>10}  check  {'CPU':>6} {'engine':>6} {'BIO-A':>6} {'BIO-B':>6}  units")
        done = [r for r in rows if r[0] == hash_ and r[2]]
        for _, name, v, _ in sorted(done, key=lambda r: r[2][1]):
            ok, per, rate, c, e, b0, b1, total = v
            pct = lambda x: f"{100 * x / total:5.0f}%"
            print(f"{per:10.2f}  {rate:10,.0f}  {'ok' if ok else 'WRONG':5}  {pct(c)} {pct(e)} {pct(b0)} {pct(b1)}  {name}")
        for _, name, v, err in [r for r in rows if r[0] == hash_ and not r[2]]:
            print(f"{'-':>10}  {'-':>10}  -      {name}  ({err})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7620)
    ap.add_argument("--ms", type=int, default=1500, help="time per variant")
    ap.add_argument("--only", help="comma separated ids")
    ap.add_argument("--pool", action="store_true", help="every combination of CPU, engine and the two BIO cores, whole-state permutations and hash-shaped blocks")
    ap.add_argument("--quantum", default="1,3,12", help="CPU slice sizes to try (round pairs, 1..12)")
    ap.add_argument("--bio-cal", action="store_true", help="time one BIO core on plain instructions (clock and cycles per instruction)")
    ap.add_argument("--bio", default="0,1", help="BIO programs to try in the pool: 0 the compiled C, 1 the assembly, 2 the assembly hash worker (12 words in, 6 out)")
    ap.add_argument("--probe", action="store_true", help="time single register accesses (BIO and engine)")
    ap.add_argument("--quad", help="pool: also the shared BIO worker on this many cores (e.g. 2,4); the BIO-A/BIO-B columns then count FIFO pairs")
    ap.add_argument("--quad-prog", default="2,3", help="shared worker: 2 v1, 3 v2 (fused, interleaved)")
    ap.add_argument("--chain", help="shared v2 chain worker: hash steps per BIO job (e.g. 4,8,16)")
    ap.add_argument("--chain-prog", default="5", help="chain worker: 4 two cores per FIFO pair (event handshake), 5 one FIFO per core")
    ap.add_argument("--unit-chain", default="1", help="hash steps per job on the CPU and the engine (e.g. 1,4,16)")
    ap.add_argument("--cpu-lc", default="0", help="CPU kernel with lane complementing: 0, 1 or 0,1")
    ap.add_argument("--quad-only", action="store_true", help="pool: only the --quad rows")
    ap.add_argument("--hash-only", action="store_true", help="pool: only the hash-shaped workload")
    ap.add_argument("--no-single", action="store_true", help="skip the single-unit table")
    a = ap.parse_args()
    t = TcpTransport(a.port)
    print(call(t, 0x01).decode())
    rows = [l.split(" ", 1) for l in call(t, CMD_LIST).decode().splitlines() if l]
    only = {int(x) for x in a.only.split(",")} if a.only else None
    if a.probe:
        v = struct.unpack(">6Q", call(t, 0x45))
        print(f"BIO registers: event status read {v[0]} ns, FIFO level read {v[1]} ns, event set write {v[2]} ns")
        print(f"engine: status read {v[3]} ns, segment write {v[4]} ns, segment read {v[5]} ns")
    if a.bio_cal:
        for kind, what in ((0, "addi"), (1, "lw"), (2, "sw")):
            r = call(t, CMD_BIO_CAL, bytes([kind]) + struct.pack(">I", 200_000))
            us, n, hz = struct.unpack(">QQQ", r)
            per = us * 1000 / n
            print(f"BIO {what:5s}: {per:6.2f} ns per instruction, BIO clock {hz / 1e6:.0f} MHz -> {per * hz / 1e9:.2f} cycles each")
    if a.pool:
        pool_matrix(t, a, [int(l.split(" ", 1)[0]) for l in call(t, CMD_LIST).decode().splitlines() if l and int(l.split(" ", 1)[0]) < 20])
        if a.no_single:
            return
    print(f"\n{'id':>4}  {'us / perm':>10}  {'perms / s':>10}  check  what")
    ref = None
    for id_, name in rows:
        id_ = int(id_)
        if only is not None and id_ not in only:
            continue
        try:
            r = call(t, CMD_RUN, bytes([id_]) + struct.pack(">I", a.ms))
        except SystemExit as e:
            print(f"{id_:>4}  {'-':>10}  {'-':>10}  -      {name}  ({e})")
            continue
        ok, n, us, _ = struct.unpack(">BQQQ", r)
        if id_ == ID_CALIBRATE:
            mhz = n / us  # instructions per microsecond = MHz (one per cycle)
            print(f"{id_:>4}  {'':>10}  {'':>10}  -      {name}: {mhz:.0f} MHz ({n:,} instructions in {us / 1e6:.2f} s)")
            continue
        per = us / n
        mark = {1: "ok", 0: "WRONG", 2: "n/a"}[ok]
        print(f"{id_:>4}  {per:10.2f}  {1e6 / per:10,.0f}  {mark:5}  {name}")
        if id_ == 0:
            ref = per
    if ref:
        print(f"\n(the reference is {ref:.1f} us per permutation)")


if __name__ == "__main__":
    main()

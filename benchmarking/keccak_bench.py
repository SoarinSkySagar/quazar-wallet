#!/usr/bin/env python3
"""Run the benchmark firmware (benchmarking/firmware) on the board and print what the CPU, the combohash engine and the
four BIO cores manage together: microseconds per Keccak-f[1600] permutation on hash chains of the shape of a
leanSPHINCS WOTS chain, whether the results matched the reference, and each unit's share.

    python3 benchmarking/keccak_bench.py [--port 7620] [--ms 1500] [--reboot]

It talks through the bridge (`make bridge`, default port 7620). --reboot resets the board afterwards (it then comes back
in the bootloader when boot wait is on, ready for the next flash).
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
from quazar_client import TcpTransport, req  # noqa: E402

CMD_VERSION, CMD_BENCH, CMD_REBOOT = 0x01, 0x40, 0x44


def call(t, cmd, payload=b""):
    r = t.exchange(req(cmd, payload))
    if r[1] != 0:
        raise SystemExit(f"device error {r[1]}: {r[2:].decode(errors='replace')}")
    return r[2:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7620)
    ap.add_argument("--ms", type=int, default=1500, help="how long to run")
    ap.add_argument("--reboot", action="store_true", help="reset the board afterwards")
    a = ap.parse_args()
    t = TcpTransport(a.port)
    print(call(t, CMD_VERSION).decode())
    r = call(t, CMD_BENCH, struct.pack(">I", a.ms))
    ok = r[0]
    us, total, cpu, eng, *bio = struct.unpack(">8Q", r[1:])
    print(f"{us / total:.2f} us per permutation, {total / (us / 1e6):,.0f} permutations per second, "
          f"results {'match the reference' if ok else 'DO NOT MATCH'}")
    print(f"  CPU {100 * cpu / total:.0f}%   engine {100 * eng / total:.0f}%   BIO cores "
          + " ".join(f"{100 * b / total:.0f}%" for b in bio))
    print(f"  a leanSPHINCS signature is about 77,000 permutations: {77000 * us / total / 1e6:.2f} s at this rate")
    if a.reboot:
        call(t, CMD_REBOOT)
        print("rebooting")


if __name__ == "__main__":
    main()

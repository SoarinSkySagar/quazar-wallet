#!/usr/bin/env python3
"""Development: sign SIGN_TEST hashes in a loop through the bridge (127.0.0.1:7620), pressing Approve and the PIN
through DISPLAY_INPUT like the virtual display's buttons, and print the device time and the pool counters (STATS
0x45) of every signature. Spots a hang (no result, screen unchanged) and slowdowns over many signatures.

  tools/.venv/bin/python tools/sign_loop.py -n 20 --pin 11111111 [--engine 2] [--think 1.5]
"""
import argparse, secrets, socket, struct, sys, time

MSG = 0x51
SIGN_TEST, RESULT, POLL, INPUT, STATS, VERSION = 0x03, 0x20, 0x30, 0x31, 0x45, 0x01
PENDING = 7
STAT_NAMES = ["batches", "batch_us", "cpu", "eng", "bio", "bionew_us", "bio_fail", "single", "loop", "max_batch_us",
              "sigs", "last_sig_us", "bio_claims", "yields", "eng_stall", "bio_stall", "heap", "heap_peak", "heap_cap", "s19"]


class Bridge:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.s.settimeout(15)

    def x(self, cmd, payload=b""):
        body = bytes([MSG, cmd]) + payload
        self.s.sendall(struct.pack(">I", len(body)) + body)
        n = struct.unpack(">I", self._read(4))[0]
        return self._read(n)

    def _read(self, n):
        out = b""
        while len(out) < n:
            c = self.s.recv(n - len(out))
            if not c:
                raise ConnectionError("bridge closed the connection")
            out += c
        return out


def stats(b):
    r = b.x(STATS)
    if r[1] != 0:
        return None
    p = r[2:]
    job, perms = p[0], struct.unpack(">I", p[1:5])[0]
    vals = struct.unpack(f">{(len(p) - 5) // 4}I", p[5:5 + 4 * ((len(p) - 5) // 4)])
    return job, perms, dict(zip(STAT_NAMES, vals))


def screen(b):
    r = b.x(POLL, struct.pack(">I", 0xFFFFFFFF))
    p = r[2:]
    seq, sid, kind = struct.unpack(">IIB", p[:9])
    return seq, sid, kind


def sign_once(b, a, i):
    h = secrets.token_bytes(32)
    s0 = stats(b)
    payload = struct.pack(">II", a.account, 0) + h + bytes([a.engine])
    t0 = time.time()
    r = b.x(SIGN_TEST, payload)
    pressed = set()
    pin_pos = 0
    approved_at = None
    last_change = time.time()
    last_view = None
    while r[1] == PENDING:
        seq, sid, kind = screen(b)
        if (seq, sid, kind) != last_view:
            last_view = (seq, sid, kind)
            last_change = time.time()
        if kind == 1 and sid not in pressed:
            if approved_at is None:
                approved_at = time.time() + a.think
            if time.time() >= approved_at:
                b.x(INPUT, struct.pack(">IB", sid, 1))
                pressed.add(sid)
        elif kind == 3 and sid not in pressed:
            bit = int(a.pin[pin_pos % 8])
            b.x(INPUT, struct.pack(">IB", sid, bit))
            pressed.add(sid)
            pin_pos += 1
        time.sleep(0.05)
        r = b.x(RESULT)
        if time.time() - last_change > a.hang:
            st = stats(b)
            print(f"#{i}: HANG? screen kind {kind} id {sid} unchanged for {a.hang} s; stats {st}", flush=True)
            last_change = time.time()
            if a.stop_on_hang:
                return None
    rt = time.time() - t0
    s1 = stats(b)
    if r[1] != 0:
        print(f"#{i}: error {r[1]} {r[2:].decode(errors='replace')} after {rt:.1f} s", flush=True)
        return False
    vh, ms = struct.unpack(">II", r[2:10])
    d = {k: s1[2][k] - s0[2][k] for k in STAT_NAMES if k not in ("max_batch_us", "last_sig_us")}
    print(f"#{i}: device {ms} ms (sig {s1[2]['last_sig_us'] / 1000:.0f} ms), round trip {rt:.1f} s | "
          f"batches {d['batches']} in {d['batch_us'] / 1000:.0f} ms (max {s1[2]['max_batch_us'] / 1000:.1f} ms) | "
          f"cpu {d['cpu']} eng {d['eng']} bio {d['bio']} single {d['single']} | bio claim {d['bionew_us'] / 1000:.1f} ms "
          f"x{d['bio_claims']} fails {d['bio_fail']} | yields {d['yields']} loop {d['loop']} | stalls eng {d['eng_stall']} bio {d['bio_stall']}", flush=True)
    return ms


def approver(b, a):
    """press Approve and the PIN on whatever approval screen appears (the website or extension sends the request);
    print each signature's counters as the device finishes it"""
    pressed, pin_pos, seen_at = set(), 0, {}
    last = stats(b)
    t_appr = None
    while True:
        seq, sid, kind = screen(b)
        now = time.time()
        if kind in (1, 4) and sid not in pressed:
            seen_at.setdefault(sid, now)
            if now - seen_at[sid] >= a.think:
                b.x(INPUT, struct.pack(">IB", sid, 1))
                pressed.add(sid)
                if kind == 1:
                    t_appr = now
                    pin_pos = 0
                print(f"{time.strftime('%T')} pressed {'Approve' if kind == 1 else 'right'} on screen {sid}", flush=True)
        elif kind == 3 and sid not in pressed:
            b.x(INPUT, struct.pack(">IB", sid, int(a.pin[pin_pos % 8])))
            pressed.add(sid)
            pin_pos += 1
        st = stats(b)
        if st and last and st[2]["sigs"] != last[2]["sigs"]:
            d = {k: st[2][k] - last[2][k] for k in STAT_NAMES}
            print(f"{time.strftime('%T')} signed: {st[2]['last_sig_us'] / 1000:.0f} ms on the chip | batches {d['batches']} "
                  f"in {d['batch_us'] / 1000:.0f} ms | cpu {d['cpu']} eng {d['eng']} bio {d['bio']} single {d['single']} | "
                  f"bio fails {d['bio_fail']} stalls eng {d['eng_stall']} bio {d['bio_stall']}", flush=True)
            last = st
        elif st:
            last = st if st[2]["sigs"] == last[2]["sigs"] else last
        time.sleep(0.2)


def monitor(a):
    """watch only: log each signature (time on the chip, units, BIO drops, stalls) and the screen kind, and say when
    the device stops answering; presses nothing"""
    last, last_kind, down = None, None, None
    b = None
    while True:
        try:
            if b is None:
                b = Bridge(a.port)
            st = stats(b)
            seq, sid, kind = screen(b)
            if down is not None:
                print(f"{time.strftime('%T')} device answers again (silent {time.time() - down:.0f} s)", flush=True)
                down = None
            hp = st[2]["heap_peak"]
            if hp // 32768 != getattr(monitor, "hp", -1):
                monitor.hp = hp // 32768
                print(f"{time.strftime('%T')} heap {st[2]['heap'] // 1024} KiB, peak {hp // 1024} of {st[2]['heap_cap'] // 1024} KiB", flush=True)
            if kind != last_kind:
                names = {0: "idle", 1: "APPROVAL", 2: "result", 3: "PIN", 4: "input"}
                print(f"{time.strftime('%T')} screen: {names.get(kind, kind)} (job {st[0]})", flush=True)
                last_kind = kind
            if last and st[2]["sigs"] < last[2]["sigs"]:
                print(f"{time.strftime('%T')} device restarted (counters reset)", flush=True)
                last = st
            if last and st[2]["sigs"] != last[2]["sigs"]:
                d = {k: st[2][k] - last[2][k] for k in STAT_NAMES}
                print(f"{time.strftime('%T')} SIGNED in {st[2]['last_sig_us'] / 1000:.0f} ms on the chip | batches "
                      f"{d['batches']} in {d['batch_us'] / 1000:.0f} ms | cpu {d['cpu']} eng {d['eng']} bio {d['bio']} | "
                      f"BIO drops {d['bio_fail']} stalls eng {d['eng_stall']} bio {d['bio_stall']} | heap {st[2]['heap'] // 1024} KiB, "
                      f"peak {st[2]['heap_peak'] // 1024} of {st[2]['heap_cap'] // 1024} KiB", flush=True)
            if last is None or st[2]["sigs"] != last[2]["sigs"]:
                last = st
        except Exception as e:
            b = None
            if down is None:
                down = time.time()
                print(f"{time.strftime('%T')} NO ANSWER from the device: {e}", flush=True)
        time.sleep(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=5)
    ap.add_argument("--port", type=int, default=7620)
    ap.add_argument("--engine", type=int, default=2)
    ap.add_argument("--account", type=int, default=0)
    ap.add_argument("--pin", default="11111111")
    ap.add_argument("--think", type=float, default=1.0, help="seconds on the approval screen before Approve")
    ap.add_argument("--hang", type=float, default=90.0)
    ap.add_argument("--gap", type=float, default=1.5, help="idle seconds between signatures")
    ap.add_argument("--stop-on-hang", action="store_true")
    ap.add_argument("--approve-only", action="store_true", help="don't sign: approve what others send")
    ap.add_argument("--monitor", action="store_true", help="watch only: log signatures and stalls, press nothing")
    a = ap.parse_args()
    if a.monitor:
        return monitor(a)
    b = Bridge(a.port)
    if a.approve_only:
        return approver(b, a)
    print(b.x(VERSION)[2:].decode(errors="replace"), flush=True)
    times = []
    for i in range(a.n):
        ms = sign_once(b, a, i)
        if ms is None:
            sys.exit(2)
        if ms:
            times.append(ms)
        time.sleep(a.gap)
    if times:
        print(f"signatures {len(times)}: min {min(times)} ms, max {max(times)} ms, mean {sum(times) / len(times):.0f} ms")


if __name__ == "__main__":
    main()

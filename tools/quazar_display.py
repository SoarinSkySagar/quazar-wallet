#!/usr/bin/env python3
"""Quazar virtual display: the hardware-wallet screen and its Approve / Reject buttons in a
window on the laptop, for firmware built with `--vdisplay` (the default until a real panel).

The screen is rendered **on the chip** into a 240x280 colour framebuffer (16-colour palette,
ST7789-class panel). The chip sends the rows that changed, run-length encoded, with the
palette; this window only maps indices to colours. The real panel gets the same frame.

It is also the bridge to the device: it owns the USB HID connection (or the emulator's TCP
socket) and lets other tools talk to the device through it on 127.0.0.1:7620, so the window
and e.g. `quazar_client.py` / `dabao-tx.mjs` can share the device.

    tools/.venv/bin/python tools/quazar_display.py            # Dabao over USB HID
    tools/.venv/bin/python tools/quazar_display.py --emu      # emulator on 127.0.0.1:7610

Keys: Right / Enter = Approve (or 1), Left / Esc = Reject (or 0).

Signing needs the device's 8-digit PIN, entered with its two buttons (left = 0, right = 1)
after Approve; `device.setPin` / `device.resetPin` start the PIN flows on the device.

DEV ONLY: the laptop draws this screen and sends the button presses, so malware on the
laptop could fake both. The real wallet uses a display and buttons on the device.
"""
import argparse, json, os, signal, socket, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MSG = 0x51
CMD_VERSION, CMD_PUBKEY, CMD_INFO, CMD_SIGN_TX, CMD_SIGN_MESSAGE, CMD_RESULT = 0x01, 0x02, 0x05, 0x06, 0x07, 0x20
CMD_SET_HOME = 0x13
CMD_SET_ASSET = 0x14
CMD_SET_CLEAR_ROOT = 0x17
CMD_TRIPWIRE = 0x18
CMD_SIGN_SPONSOR, CMD_SECURITY = 0x08, 0x09
CMD_SHOW_PHRASE, CMD_RESTORE, CMD_WIPE, CMD_PASSPHRASE = 0x0A, 0x0B, 0x0C, 0x0D
CMD_NEW_WALLET, CMD_SHOW_KEY = 0x15, 0x16
CMD_SET_PIN, CMD_RESET_PIN = 0x0E, 0x0F
CMD_DISPLAY_POLL, CMD_DISPLAY_INPUT = 0x30, 0x31
PENDING, BUSY = 7, 8
STATUS_TEXT = {1: "bad request", 2: "unknown command", 3: "signature budget exhausted (old firmware)", 4: "signing failed",
               5: "counter store failed", 6: "no hardware engine", 9: "rejected", 10: "no approval UI",
               13: "no PIN", 14: "PIN locked"}
SIG_LEN = 5646
SCALE = 2                  # the 240x280 panel shown at 2x
FRAME_W, FRAME_H = 240, 280  # the device's frame (the panel's full glass)
POLL_S = 0.1


# ---------------------------------------------------------------- device transports

class HidDevice:
    VID, PID = 0x1D50, 0x6197

    def __init__(self):
        try:
            import hidraw as hid  # kernel hidraw backend (pip hidapi's `hid` uses libusb)
        except ImportError:
            import hid
        self.d = hid.device()
        self.d.open(self.VID, self.PID)

    def exchange_frame(self, frame):
        for off in range(0, len(frame), 64):
            self.d.write(b"\0" + frame[off:off + 64].ljust(64, b"\0"))
        first = bytes(self.d.read(64, 5000))
        if not first:
            raise TimeoutError("no reply from the device")
        buf = first
        n = struct.unpack(">I", buf[:4])[0]
        while len(buf) < 4 + n:
            chunk = bytes(self.d.read(64, 2000))
            if not chunk:
                raise TimeoutError(f"incomplete reply ({len(buf) - 4} of {n} bytes)")
            buf += chunk
        return buf[:4 + n]


class TcpDevice:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port))

    def exchange_frame(self, frame):
        self.s.sendall(frame)
        head = self._read(4)
        return head + self._read(struct.unpack(">I", head)[0])

    def _read(self, n):
        out = b""
        while len(out) < n:
            c = self.s.recv(n - len(out))
            if not c:
                raise ConnectionError("device closed the connection")
            out += c
        return out


class Device:
    """Serialises access: the window's polling and the bridged clients share one channel."""

    def __init__(self, emu_port):
        self.emu_port = emu_port
        self.lock = threading.Lock()
        self.dev = None

    def _open(self):
        self.dev = TcpDevice(self.emu_port) if self.emu_port else HidDevice()

    def exchange_frame(self, frame):
        with self.lock:
            try:
                if self.dev is None:
                    self._open()
                return self.dev.exchange_frame(frame)
            except Exception:
                self.dev = None  # reconnect next time (e.g. the board was replugged)
                raise

    def call(self, cmd, payload=b""):
        body = bytes([MSG, cmd]) + payload
        r = self.exchange_frame(struct.pack(">I", len(body)) + body)[4:]
        return r[1], r[2:]


# ---------------------------------------------------------------- bridge for other tools

def serve_clients(dev, port, status):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)

    def client(conn):
        with conn:
            while True:
                head = b""
                while len(head) < 4:
                    c = conn.recv(4 - len(head))
                    if not c:
                        return
                    head += c
                n = struct.unpack(">I", head)[0]
                body = b""
                while len(body) < n:
                    c = conn.recv(n - len(body))
                    if not c:
                        return
                    body += c
                try:
                    conn.sendall(dev.exchange_frame(head + body))
                except Exception as e:
                    status["error"] = f"device: {e}"
                    return

    while True:
        conn, _ = srv.accept()
        threading.Thread(target=client, args=(conn,), daemon=True).start()


def decode_rle(enc, n):
    """byte = color << 4 | (run - 1) for runs 1..15; low nibble 15 = run of 16 + next byte."""
    out = bytearray(n)
    pos = i = 0
    while i < len(enc) and pos < n:
        b = enc[i]
        c, r = b >> 4, b & 15
        if r == 15:
            i += 1
            r = 16 + enc[i]
        else:
            r += 1
        out[pos:pos + r] = bytes([c]) * r
        pos += r
        i += 1
    return bytes(out)


def apply_snapshot(screen, p):
    """seq u32, id u32, kind u8, left u8, vdisplay u8, has_frame u8, then with a frame:
    width u16, height u16, rows y0 u16, y1 u16, palette 16 x RGB, RLE indices of rows y0..y1"""
    seq, sid, kind, left, vdisp, has = struct.unpack(">IIBBBB", p[:12])
    upd = dict(seq=seq, id=sid, kind=kind, left=left, vdisplay=bool(vdisp), connected=True)
    if has and len(p) >= 12 + 8 + 48:
        w, h, y0, y1 = struct.unpack(">HHHH", p[12:20])
        palette = [tuple(p[20 + 3 * k:23 + 3 * k]) for k in range(16)]
        old = screen.get("frame")
        if y0 == 0 and y1 == h:
            px = bytearray(decode_rle(p[68:], w * h))
        elif old is not None and len(old["px"]) == w * h:
            px = bytearray(old["px"])
            px[y0 * w:y1 * w] = decode_rle(p[68:], (y1 - y0) * w)
        else:
            px = None  # a partial update without a base frame: ask for a full one
        if px is not None:
            upd["frame"] = {"w": w, "h": h, "px": bytes(px), "palette": palette}
        else:
            screen.pop("frame", None)
            upd.pop("seq")
    screen.update(upd)


def poll_screen(dev, screen, status):
    while True:
        try:
            since = screen.get("seq") if screen.get("connected") and "frame" in screen else None
            st, p = dev.call(CMD_DISPLAY_POLL, struct.pack(">I", since) if since is not None else b"")
            if st == 0 and len(p) >= 12:
                apply_snapshot(screen, p)
                status.pop("error", None)
            else:
                status["error"] = f"device answered {st}: {p[:60]!r}"
        except Exception as e:
            screen.update(connected=False)
            screen.pop("frame", None)
            status["error"] = f"device: {e}"
            time.sleep(1)
        time.sleep(POLL_S)


def frame_to_surface(pygame, frame):
    """Palette indices -> an 8-bit surface with the chip's palette."""
    surf = pygame.image.frombuffer(frame["px"], (frame["w"], frame["h"]), "P")
    surf.set_palette(frame["palette"])
    return surf


# ---------------------------------------------------------------- HTTP API for browsers

class DeviceError(Exception):
    def __init__(self, status, text):
        super().__init__(text)
        self.status = status


def poll_result(dev):
    """CMD_RESULT, riding out a short USB drop (pressing PROG on the Dabao can disconnect USB
    for a moment): the job keeps running on the chip and its reply waits there."""
    for attempt in range(25):
        try:
            return dev.call(CMD_RESULT)
        except Exception:
            time.sleep(0.4)  # Device reopens the link on the next call
    return dev.call(CMD_RESULT)


def call_job(dev, cmd, payload=b"", wait=180):
    """Run a device command to completion, following PENDING / BUSY."""
    st, p = dev.call(cmd, payload)
    deadline = time.time() + wait
    while st in (PENDING, BUSY) and time.time() < deadline:
        time.sleep(0.4)
        if st == BUSY:  # another job is running: wait for it, then send ours
            st2, _ = poll_result(dev)
            if st2 not in (PENDING, BUSY):
                st, p = dev.call(cmd, payload)
            continue
        st, p = poll_result(dev)
    if st != 0:
        raise DeviceError(st, f"{STATUS_TEXT.get(st, 'error ' + str(st))}: {p.decode(errors='replace')}")
    return p


def path(params):
    return struct.pack(">II", int(params.get("account", 0)), int(params.get("generation", 0)))


def unhex(h):
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


SEED_STORAGE = {0: "plain", 1: "wrapped", 2: "hostfile"}


def decode_security(p):
    """CMD_GET_SECURITY: the chip's lifecycle counters, PIN and wallet state (v1 or v2)."""
    if len(p) < 10 or p[0] not in (1, 2, 3):
        raise DeviceError(1, "unknown security report format")
    attacks, = struct.unpack(">I", p[5:9])
    r = {"chip": bool(p[1]), "developerMode": bool(p[2]), "paranoid": bool(p[3]), "requirePq": bool(p[4]),
         "possibleAttacks": attacks, "seedStorage": SEED_STORAGE.get(p[9], "unknown")}
    if p[0] == 3:
        r.update(pinSet=bool(p[10]), pinTriesLeft=p[11], passphrase=bool(p[12]), walletSet=bool(p[13]),
                 firmware=p[14:].decode(errors="replace"))
    elif p[0] == 2:
        r.update(pinSet=bool(p[10]), pinTriesLeft=p[11], passphrase=bool(p[12]), firmware=p[13:].decode(errors="replace"))
    else:
        r.update(firmware=p[10:].decode(errors="replace"))
    return r


def api(dev, method, params):
    # the signing PIN: choose / change it, or reset it with the recovery words (on the device)
    if method == "device.setPin":
        call_job(dev, CMD_SET_PIN, wait=900)
        return {"pinSet": True}
    if method == "device.resetPin":
        call_job(dev, CMD_RESET_PIN, wait=3600)
        return {"pinSet": True}
    if method == "device.info":
        return {"text": call_job(dev, CMD_INFO).decode(errors="replace")}
    if method == "device.security":
        return decode_security(call_job(dev, CMD_SECURITY))
    # recovery flows run on the device's screen and buttons; nothing secret comes back
    if method == "device.showPhrase":
        call_job(dev, CMD_SHOW_PHRASE, wait=900)
        return {"shown": True}
    if method == "device.showKey":
        call_job(dev, CMD_SHOW_KEY, path(params), wait=900)
        return {"shown": True}
    if method == "device.restore":
        call_job(dev, CMD_RESTORE, wait=3600)
        return {"restored": True}
    if method == "device.newWallet":
        # the device makes the seed and shows its 24 words on its own screen
        call_job(dev, CMD_NEW_WALLET, wait=3600)
        return {"created": True}
    if method == "device.wipe":
        call_job(dev, CMD_WIPE, wait=900)
        return {"wiped": True}
    if method == "device.passphrase":
        p = call_job(dev, CMD_PASSPHRASE, wait=1800)
        return {"passphrase": bool(p[:1] == b"\x01")}
    if method == "device.pubkey":
        p = call_job(dev, CMD_PUBKEY, path(params))
        return {"pkSeed": "0x" + p[:32].hex(), "pkRoot": "0x" + p[32:64].hex()}
    if method == "device.home":
        # the home screen: balance + address; the device checks the address against its key
        body = (struct.pack(">I", int(params["account"])) + int(params["balance"]).to_bytes(16, "big")
                + unhex(params["address"]) + unhex(params["factory"]) + unhex(params["verifier"])
                + unhex(params.get("initCode", "0x")))
        p = call_job(dev, CMD_SET_HOME, body)
        return {"addressChecked": {0: False, 1: True}.get(p[0]) if p else None}
    if method == "device.asset":
        # the home screen shows this token's balance instead of ETH ("symbol": "" goes back to ETH)
        body = (struct.pack(">I", int(params["account"])) + bytes([int(params.get("decimals", 18))])
                + int(params.get("amount", "0")).to_bytes(16, "big") + str(params.get("symbol", "")).encode("ascii"))
        call_job(dev, CMD_SET_ASSET, body)
        return {}
    if method == "device.setClearRoot":
        # the clear-signing release root (with the release key's signature), or ask which root is in force
        body = unhex(params["root"]) + unhex(params["signature"]) if params.get("root") else b""
        return {"root": "0x" + call_job(dev, CMD_SET_CLEAR_ROOT, body).hex()}
    if method == "device.tripwire":
        # the tripwire (always on): armed (always), tripped, whether the wire reads right, whether a BIO core
        # watches it; "arm" / "disarm" are refused by the device (kept so the refusal can be tested)
        act = {"status": 0, "arm": 1, "disarm": 2}[params.get("action", "status")]
        p = call_job(dev, CMD_TRIPWIRE, bytes([act]), wait=60)
        return {"armed": bool(p[0]), "tripped": bool(p[1]), "wireOk": bool(p[2]), "bioCore": len(p) > 3 and bool(p[3])}
    if method == "device.status":
        # leanSPHINCS keys are stateless: no signature count, just "is the device there"
        call_job(dev, CMD_VERSION)
        return {}
    if method == "device.signTx":
        engine = int(params.get("engine", 2)) & 0x3F
        hints = b""
        if params.get("tokens"):
            # token symbol + decimals the app read on chain; the device shows them as "from the app"
            h = bytes([len(params["tokens"])])
            for t in params["tokens"]:
                sym = str(t["symbol"]).encode()[:11]
                h += unhex(t["address"]) + bytes([int(t["decimals"]), len(sym)]) + sym
            engine |= 0x80
            hints = struct.pack(">H", len(h)) + h
        clear = b""
        if params.get("clear"):
            # descriptors with Merkle proofs to the signed release root (SET_CLEAR_ROOT): the device checks them
            c = unhex(params["clear"])
            engine |= 0x40
            clear = struct.pack(">H", len(c)) + c
        p = call_job(dev, CMD_SIGN_TX, path(params) + bytes([engine]) + hints + clear + unhex(params["preimage"]))
        vh, ms = struct.unpack(">II", p[:8])
        return {"verifyHashes": vh, "ms": ms, "sigHash": "0x" + p[8:40].hex(),
                "signature": "0x" + p[40:40 + SIG_LEN].hex()}
    if method == "device.signSponsor":
        # pay the gas of someone else's frame tx: the device signs this account's approval tx
        engine = int(params.get("engine", 2))
        sponsored = unhex(params["sponsored"])  # the tx being paid for (shown on the device)
        body = path(params) + bytes([engine]) + struct.pack(">I", len(sponsored)) + sponsored + unhex(params["preimage"])
        p = call_job(dev, CMD_SIGN_SPONSOR, body)
        vh, ms = struct.unpack(">II", p[:8])
        return {"verifyHashes": vh, "ms": ms, "sigHash": "0x" + p[8:40].hex(),
                "signature": "0x" + p[40:40 + SIG_LEN].hex()}
    if method == "device.signMessage":
        engine = int(params.get("engine", 2))
        body = (path(params) + bytes([engine]) + struct.pack(">Q", int(params["chainId"])) + unhex(params["address"])
                + bytes([1 if params.get("kind") == "typed" else 0]) + unhex(params["data"]))
        p = call_job(dev, CMD_SIGN_MESSAGE, body)
        ms, = struct.unpack(">I", p[:4])
        return {"ms": ms, "digest": "0x" + p[4:36].hex(), "signature": "0x" + p[36:36 + SIG_LEN].hex()}
    raise DeviceError(1, f"unknown method {method}")


def allowed_origin(origin):
    if not origin:
        return None
    if origin.startswith("chrome-extension://"):
        return origin
    for host in ("http://localhost", "http://127.0.0.1"):
        if origin == host or origin.startswith(host + ":"):
            return origin
    return None


def serve_http(dev, port, status):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _headers(self, code, origin):
            self.send_response(code)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Headers", "content-type")
                self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
            self.send_header("Content-Type", "application/json")
            self.end_headers()

        def do_OPTIONS(self):
            self._headers(204, allowed_origin(self.headers.get("Origin")))

        def do_GET(self):
            origin = allowed_origin(self.headers.get("Origin"))
            self._headers(200, origin)
            self.wfile.write(json.dumps({"quazar": "bridge", "device": "connected" if status.get("connected") else "?"}).encode())

        def do_POST(self):
            origin = self.headers.get("Origin")
            ok_origin = allowed_origin(origin)
            if origin and not ok_origin:
                self._headers(403, None)
                self.wfile.write(b'{"error":"origin not allowed"}')
                return
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                t0 = time.time()
                result = api(dev, req.get("method", ""), req.get("params", {}))
                # one line per browser request: what was asked and how long the device took
                print(f"[{time.strftime('%H:%M:%S')}] {req.get('method')} {json.dumps(req.get('params', {}))[:80]} -> {time.time() - t0:.1f} s", flush=True)
                self._headers(200, ok_origin)
                self.wfile.write(json.dumps({"result": result}).encode())
            except DeviceError as e:
                self._headers(200, ok_origin)
                self.wfile.write(json.dumps({"error": {"code": e.status, "message": str(e)}}).encode())
            except Exception as e:
                self._headers(500, ok_origin)
                self.wfile.write(json.dumps({"error": {"code": -1, "message": str(e)}}).encode())

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


# ---------------------------------------------------------------- window

def run_window(dev, screen, status, title):
    os.environ.setdefault("PYGAME_HIDE_SUPPORT_PROMPT", "1")
    import pygame

    pygame.init()
    PW, PH = FRAME_W * SCALE, FRAME_H * SCALE
    W, H = PW + 80, PH + 220
    win = pygame.display.set_mode((W, H))
    pygame.display.set_caption(title)
    clock = pygame.time.Clock()

    label = pygame.font.SysFont("dejavusansmono,monospace", 18, bold=True)
    small = pygame.font.SysFont("dejavusans,sans", 13)
    cache = {"frame": None, "surf": None}

    ox, oy = (W - PW) // 2, 40
    btn_w, btn_h, btn_y = (PW - 24) // 2, 64, oy + PH + 34
    reject_rect = pygame.Rect(ox, btn_y, btn_w, btn_h)
    approve_rect = pygame.Rect(ox + PW - btn_w, btn_y, btn_w, btn_h)
    flash = {"text": "", "until": 0}

    def press(approve):
        if screen.get("kind") not in (1, 3, 4):  # approval, PIN, other input
            return
        try:
            st, p = dev.call(CMD_DISPLAY_INPUT, struct.pack(">IB", screen["id"], 1 if approve else 0))
            if st == 0 and len(p) >= 12:
                apply_snapshot(screen, p)  # the chip's new screen, in the same round trip
            else:
                flash.update(text=p.decode(errors="replace"), until=time.time() + 2)
        except Exception as e:
            status["error"] = f"device: {e}"

    while True:
        for ev in pygame.event.get():
            if ev.type == pygame.QUIT:
                pygame.quit()
                return
            if ev.type == pygame.MOUSEBUTTONDOWN and ev.button == 1:
                if approve_rect.collidepoint(ev.pos):
                    press(True)
                elif reject_rect.collidepoint(ev.pos):
                    press(False)
            if ev.type == pygame.KEYDOWN:
                if ev.key in (pygame.K_RIGHT, pygame.K_RETURN, pygame.K_KP_ENTER, pygame.K_1, pygame.K_KP1):
                    press(True)
                elif ev.key in (pygame.K_LEFT, pygame.K_ESCAPE, pygame.K_0, pygame.K_KP0):
                    press(False)

        approval = screen.get("kind") == 1
        live_input = screen.get("kind") in (3, 4)
        # device body: a dark enclosure around the panel
        win.fill((14, 15, 18))
        body = pygame.Rect(16, 16, W - 32, H - 70)
        pygame.draw.rect(win, (32, 34, 40), body, border_radius=26)
        pygame.draw.rect(win, (54, 58, 66), body, width=2, border_radius=26)

        # the panel: the chip's framebuffer, pixel for pixel
        pygame.draw.rect(win, (0, 0, 0), (ox - 8, oy - 8, PW + 16, PH + 16), border_radius=6)
        fr = screen.get("frame") if screen.get("connected") else None
        if fr is not None:
            if fr is not cache["frame"]:
                cache.update(frame=fr, surf=pygame.transform.scale(frame_to_surface(pygame, fr), (PW, PH)))
            win.blit(cache["surf"], (ox, oy))
        else:
            t = label.render("no device", True, (110, 114, 124))
            win.blit(t, t.get_rect(center=(W // 2, oy + PH // 2)))

        # the two hardware buttons
        mouse = pygame.mouse.get_pos()
        names = (("LEFT  0", (200, 204, 212)), ("RIGHT  1", (200, 204, 212))) if live_input else \
            (("REJECT", (255, 74, 74)), ("APPROVE", (46, 224, 122)))
        for rect, (text, col) in zip((reject_rect, approve_rect), names):
            live = approval or live_input
            base = col if live else (70, 74, 82)
            fill = tuple(v // 4 for v in base) if not (live and rect.collidepoint(mouse)) else tuple(v // 3 for v in base)
            pygame.draw.rect(win, fill, rect, border_radius=12)
            pygame.draw.rect(win, base, rect, width=2, border_radius=12)
            t = label.render(text, True, base)
            win.blit(t, t.get_rect(center=rect.center))
        keys = small.render("Left / Esc / 0", True, (110, 114, 124))
        win.blit(keys, keys.get_rect(midtop=(reject_rect.centerx, reject_rect.bottom + 6)))
        keys = small.render("Right / Enter / 1", True, (110, 114, 124))
        win.blit(keys, keys.get_rect(midtop=(approve_rect.centerx, approve_rect.bottom + 6)))
        dot = (46, 224, 122) if screen.get("connected") else (255, 74, 74)
        pygame.draw.circle(win, dot, (W - 40, 30), 5)

        # footer
        msg = flash["text"] if time.time() < flash["until"] else status.get("error", "")
        foot = "Dev mode: pixels come from the chip, buttons from this laptop. Not secure."
        win.blit(small.render(foot, True, (255, 179, 31)), (24, H - 44))
        if msg:
            win.blit(small.render(msg[:90], True, (230, 230, 230)), (24, H - 26))
        elif screen.get("connected") and not screen.get("vdisplay", True):
            win.blit(small.render("firmware built without --vdisplay", True, (255, 74, 74)), (24, H - 26))
        pygame.display.flip()
        clock.tick(30)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--emu", action="store_true", help="use the emulator (127.0.0.1:7610) instead of USB HID")
    ap.add_argument("--emu-port", type=int, default=7610)
    ap.add_argument("--listen", type=int, default=7620, help="bridge port for other tools (raw frames)")
    ap.add_argument("--http", type=int, default=7630, help="HTTP JSON API for the browser extension / web app")
    ap.add_argument("--headless", action="store_true",
                    help="no window: only the bridge (for scripted tests; approve through DISPLAY_INPUT)")
    a = ap.parse_args()

    dev = Device(a.emu_port if a.emu else None)
    screen, status = {"connected": False}, {}
    threading.Thread(target=serve_clients, args=(dev, a.listen, status), daemon=True).start()
    threading.Thread(target=poll_screen, args=(dev, screen, status), daemon=True).start()
    threading.Thread(target=serve_http, args=(dev, a.http, screen), daemon=True).start()
    print(f"Quazar virtual display: device {'emulator :' + str(a.emu_port) if a.emu else 'USB HID'}; "
          f"tools connect to 127.0.0.1:{a.listen}, browsers to http://127.0.0.1:{a.http}/rpc")
    if a.headless:
        # Ctrl+C must stop it even if it was started with SIGINT ignored (e.g. from a script)
        signal.signal(signal.SIGINT, signal.default_int_handler)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        print("headless: no window; screens are still served on DISPLAY_POLL", flush=True)
        while True:
            time.sleep(3600)
    run_window(dev, screen, status, f"Quazar device ({'emulator' if a.emu else 'Dabao'})")


if __name__ == "__main__":
    main()

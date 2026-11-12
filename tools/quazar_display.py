#!/usr/bin/env python3
"""Quazar virtual display: the hardware-wallet screen and its Approve / Reject buttons in a
window on the laptop, for firmware built with `--vdisplay` (the default until a real OLED).

The screen is rendered **on the chip** into a 128x64 1-bit framebuffer (SSD1306 layout); this
window only turns those bits into pixels. The real OLED will get the same bytes.

It is also the bridge to the device: it owns the USB HID connection (or the emulator's TCP
socket) and lets other tools talk to the device through it on 127.0.0.1:7620, so the window
and e.g. `quazar_client.py` / `dabao-tx.mjs` can share the device.

    tools/.venv/bin/python tools/quazar_display.py            # Dabao over USB HID
    tools/.venv/bin/python tools/quazar_display.py --emu      # emulator on 127.0.0.1:7610

Keys: Right / Enter = Approve, Left / Esc = Reject.

DEV ONLY: the laptop draws this screen and sends the button presses, so malware on the
laptop could fake both. The real wallet uses a display and buttons on the device.
"""
import argparse, json, os, socket, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MSG = 0x51
CMD_PUBKEY, CMD_STATUS, CMD_INFO, CMD_SIGN_TX, CMD_SIGN_MESSAGE, CMD_RESULT = 0x02, 0x04, 0x05, 0x06, 0x07, 0x20
CMD_DISPLAY_POLL, CMD_DISPLAY_INPUT = 0x30, 0x31
PENDING, BUSY = 7, 8
STATUS_TEXT = {1: "bad request", 2: "unknown command", 3: "signature budget exhausted", 4: "signing failed",
               5: "counter store failed", 6: "no hardware engine", 9: "rejected", 10: "no approval UI"}
SIG_LEN = 6512
OLED_W, OLED_H = 128, 64   # the SSD1306-class panel; the chip renders every pixel
SCALE = 4
FRAME_LEN = OLED_W * OLED_H // 8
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


def apply_snapshot(screen, p):
    """seq u32, id u32, kind u8, left u8, vdisplay u8, has_frame u8, [frame 1024]"""
    seq, sid, kind, left, vdisp, has = struct.unpack(">IIBBBB", p[:12])
    upd = dict(seq=seq, id=sid, kind=kind, left=left, vdisplay=bool(vdisp), connected=True)
    if has and len(p) >= 12 + FRAME_LEN:
        upd["frame"] = bytes(p[12:12 + FRAME_LEN])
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
    """SSD1306 page layout -> 128x64 surface (white pixels on black)."""
    px = bytearray(OLED_W * OLED_H * 3)
    for page in range(OLED_H // 8):
        row = page * OLED_W
        for x in range(OLED_W):
            b = frame[row + x]
            if not b:
                continue
            for k in range(8):
                if b >> k & 1:
                    i = ((page * 8 + k) * OLED_W + x) * 3
                    px[i:i + 3] = b"\xeb\xf0\xff"
    return pygame.image.frombuffer(bytes(px), (OLED_W, OLED_H), "RGB")


# ---------------------------------------------------------------- HTTP API for browsers

class DeviceError(Exception):
    def __init__(self, status, text):
        super().__init__(text)
        self.status = status


def call_job(dev, cmd, payload=b""):
    """Run a device command to completion, following PENDING / BUSY."""
    st, p = dev.call(cmd, payload)
    deadline = time.time() + 180
    while st in (PENDING, BUSY) and time.time() < deadline:
        time.sleep(0.4)
        if st == BUSY:  # another job is running: wait for it, then send ours
            st2, _ = dev.call(CMD_RESULT)
            if st2 not in (PENDING, BUSY):
                st, p = dev.call(cmd, payload)
            continue
        st, p = dev.call(CMD_RESULT)
    if st != 0:
        raise DeviceError(st, f"{STATUS_TEXT.get(st, 'error ' + str(st))}: {p.decode(errors='replace')}")
    return p


def path(params):
    return struct.pack(">II", int(params.get("account", 0)), int(params.get("generation", 0)))


def unhex(h):
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def api(dev, method, params):
    if method == "device.info":
        st, p = dev.call(CMD_INFO)
        return {"text": p.decode(errors="replace")}
    if method == "device.pubkey":
        p = call_job(dev, CMD_PUBKEY, path(params))
        return {"pkSeed": "0x" + p[:32].hex(), "pkRoot": "0x" + p[32:64].hex()}
    if method == "device.status":
        used, remaining, rot = struct.unpack(">IIB", call_job(dev, CMD_STATUS, path(params)))
        return {"used": used, "remaining": remaining, "rotateRecommended": bool(rot)}
    if method == "device.signTx":
        engine = int(params.get("engine", 2))
        p = call_job(dev, CMD_SIGN_TX, path(params) + bytes([engine]) + unhex(params["preimage"]))
        counter, vh, ms = struct.unpack(">III", p[:12])
        return {"counter": counter, "verifyHashes": vh, "ms": ms, "sigHash": "0x" + p[12:44].hex(),
                "signature": "0x" + p[44:44 + SIG_LEN].hex()}
    if method == "device.signMessage":
        engine = int(params.get("engine", 2))
        body = (path(params) + bytes([engine]) + struct.pack(">Q", int(params["chainId"])) + unhex(params["address"])
                + bytes([1 if params.get("kind") == "typed" else 0]) + unhex(params["data"]))
        p = call_job(dev, CMD_SIGN_MESSAGE, body)
        counter, ms = struct.unpack(">II", p[:8])
        return {"counter": counter, "ms": ms, "digest": "0x" + p[8:40].hex(), "signature": "0x" + p[40:40 + SIG_LEN].hex()}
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
                result = api(dev, req.get("method", ""), req.get("params", {}))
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
    W, H = 640, 500
    win = pygame.display.set_mode((W, H))
    pygame.display.set_caption(title)
    clock = pygame.time.Clock()

    ui = pygame.font.SysFont("dejavusans,sans", 18, bold=True)
    cache = {"frame": None, "surf": None}
    small = pygame.font.SysFont("dejavusans,sans", 13)

    SCALE_PX = SCALE
    ox, oy = (W - OLED_W * SCALE_PX) // 2, 70
    btn_w, btn_h = 220, 64
    reject_rect = pygame.Rect(W // 2 - btn_w - 20, oy + OLED_H * SCALE_PX + 40, btn_w, btn_h)
    approve_rect = pygame.Rect(W // 2 + 20, oy + OLED_H * SCALE_PX + 40, btn_w, btn_h)
    flash = {"text": "", "until": 0}

    def press(approve):
        if screen.get("kind") != 1:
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
                if ev.key in (pygame.K_RIGHT, pygame.K_RETURN, pygame.K_KP_ENTER):
                    press(True)
                elif ev.key in (pygame.K_LEFT, pygame.K_ESCAPE):
                    press(False)

        approval = screen.get("kind") == 1
        # device body
        win.fill((24, 26, 30))
        body = pygame.Rect(20, 20, W - 40, H - 60)
        pygame.draw.rect(win, (52, 56, 64), body, border_radius=28)
        pygame.draw.rect(win, (80, 86, 98), body, width=2, border_radius=28)
        win.blit(ui.render("QUAZAR", True, (200, 205, 215)), (40, 32))
        win.blit(small.render("screen rendered on the Baochip", True, (140, 146, 158)), (W - 290, 36))
        dot = (60, 200, 90) if screen.get("connected") else (200, 60, 60)
        pygame.draw.circle(win, dot, (W - 50, 44), 6)

        # OLED: the chip's framebuffer, pixel for pixel
        bezel = pygame.Rect(ox - 10, oy - 10, OLED_W * SCALE_PX + 20, OLED_H * SCALE_PX + 20)
        pygame.draw.rect(win, (8, 8, 10), bezel, border_radius=8)
        fr = screen.get("frame") if screen.get("connected") else None
        if fr is not None:
            if fr is not cache["frame"]:
                cache.update(frame=fr, surf=pygame.transform.scale(frame_to_surface(pygame, fr),
                                                                   (OLED_W * SCALE_PX, OLED_H * SCALE_PX)))
            win.blit(cache["surf"], (ox, oy))
        else:
            win.fill((0, 0, 0), (ox, oy, OLED_W * SCALE_PX, OLED_H * SCALE_PX))
            t = ui.render("no device", True, (120, 120, 130))
            win.blit(t, t.get_rect(center=(W // 2, oy + OLED_H * SCALE_PX // 2)))

        # buttons
        mouse = pygame.mouse.get_pos()
        for rect, label, col in ((reject_rect, "REJECT", (200, 64, 64)), (approve_rect, "APPROVE", (52, 168, 90))):
            c = col if approval else (90, 94, 102)
            if approval and rect.collidepoint(mouse):
                c = tuple(min(255, v + 30) for v in c)
            pygame.draw.rect(win, c, rect, border_radius=14)
            t = ui.render(label, True, (255, 255, 255))
            win.blit(t, t.get_rect(center=rect.center))

        # footer
        msg = flash["text"] if time.time() < flash["until"] else status.get("error", "")
        foot = "DEV MODE - virtual display: pixels from the chip, buttons via the laptop (not secure)"
        win.blit(small.render(foot, True, (230, 170, 80)), (30, H - 34))
        if msg:
            win.blit(small.render(msg[:80], True, (230, 230, 230)), (30, H - 54))
        if screen.get("connected") and not screen.get("vdisplay", True):
            win.blit(small.render("firmware built without --vdisplay", True, (230, 90, 90)), (30, H - 74))
        pygame.display.flip()
        clock.tick(30)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--emu", action="store_true", help="use the emulator (127.0.0.1:7610) instead of USB HID")
    ap.add_argument("--emu-port", type=int, default=7610)
    ap.add_argument("--listen", type=int, default=7620, help="bridge port for other tools (raw frames)")
    ap.add_argument("--http", type=int, default=7630, help="HTTP JSON API for the browser extension / web app")
    a = ap.parse_args()

    dev = Device(a.emu_port if a.emu else None)
    screen, status = {"connected": False}, {}
    threading.Thread(target=serve_clients, args=(dev, a.listen, status), daemon=True).start()
    threading.Thread(target=poll_screen, args=(dev, screen, status), daemon=True).start()
    threading.Thread(target=serve_http, args=(dev, a.http, screen), daemon=True).start()
    print(f"Quazar virtual display: device {'emulator :' + str(a.emu_port) if a.emu else 'USB HID'}; "
          f"tools connect to 127.0.0.1:{a.listen}, browsers to http://127.0.0.1:{a.http}/rpc")
    run_window(dev, screen, status, f"Quazar device ({'emulator' if a.emu else 'Dabao'})")


if __name__ == "__main__":
    main()

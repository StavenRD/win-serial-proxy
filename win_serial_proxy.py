#!/usr/bin/env python3
"""
win_serial_proxy - serial sniffer / interceptor for Windows programs, via a virtual COM port.

    application --COM9 (HW VSP, virtual)--TCP 127.0.0.1:5000--> win_serial_proxy --COM3 (real)--> device
    application --COM9 (com0com pair)--COM10--------------------> win_serial_proxy --COM3 (real)--> device

The application opens the virtual port. Either HW VSP connects to this program over TCP (raw mode, NVT
disabled), or, with --app-port, this program opens the other end of a virtual port pair (com0com).
It forwards bytes to/from the real serial port and prints/logs every chunk with timestamps. An optional
hook module can rewrite, swallow, decode or inject traffic.

Usage:
    win_serial_proxy.py --port COM3 [--baud 115200] [--listen 5000] [--hook my_hook.py]
    win_serial_proxy.py --port COM3 --app-port COM10 [--baud 115200] [--hook my_hook.py]

Serial settings (baud etc.) are fixed here: the virtual port does not pass on
the baud rate the application asks for.

Requires: pyserial  (pip install pyserial)
"""
from __future__ import annotations

import argparse
import datetime as _dt
import importlib.util
import inspect
import os
import queue
import socket
import sys
import threading
import time

try:
    import serial
except ImportError:
    sys.exit("pyserial is missing: pip install pyserial")

TO_DEV = "APP>DEV"   # application (virtual COM / TCP) -> device (real COM)
TO_APP = "DEV>APP"   # device -> application

# ---------------------------------------------------------------- logging

class Printer(threading.Thread):
    """Formats traffic off the forwarding path. Consecutive chunks in the same
    direction closer than `gap` seconds are merged into one record."""

    def __init__(self, logfile, gap: float, width: int, quiet: bool, hook):
        super().__init__(daemon=True)
        self.q: queue.Queue = queue.Queue()
        self.log = logfile
        self.gap = gap
        self.width = width
        self.quiet = quiet
        self.hook = hook
        self.t0 = time.perf_counter()
        self.lock = threading.Lock()

    # called from forwarding threads
    def data(self, direction: str, data: bytes, note: str = ""):
        self.q.put(("data", time.perf_counter(), direction, data, note))

    def mark(self, text: str):
        ts = time.perf_counter()
        fn = getattr(self.hook, "mark", None) if self.hook else None
        if fn is not None:
            try:
                fn(text, ts)
            except Exception as e:
                self.info(f"hook mark() error: {e!r}")
        self.q.put(("info", ts, "", f"MARK: {text}".encode(), ""))

    def info(self, text: str):
        self.q.put(("info", time.perf_counter(), "", text.encode(), ""))

    def _emit(self, text: str | None):
        if text is None:
            return
        if not self.quiet:
            print(text, flush=True)
        if self.log:
            self.log.write(text + "\n")
            self.log.flush()

    def _describe(self, ts: float, direction: str, data: bytes, note: str):
        fn = getattr(self.hook, "describe", None) if self.hook else None
        if fn is None:
            return None
        try:
            if len(inspect.signature(fn).parameters) >= 4:
                return fn(direction, data, ts, note)
            return fn(direction, data)
        except Exception as e:  # never let a decoder kill the sniffer
            return f"describe() error: {e!r}"

    def _fmt(self, ts: float, direction: str, data: bytes, note: str) -> str | None:
        d = self._describe(ts, direction, data, note)
        if d is False:          # the hook asked to hide this record
            return None
        rel = ts - self.t0
        head = f"{rel:12.6f}  {direction}  {len(data):5d}"
        if note:
            head += f"  [{note}]"
        lines = [head]
        if getattr(self.hook, "HEXDUMP", True):
            for i in range(0, len(data), self.width):
                blk = data[i:i + self.width]
                hx = " ".join(f"{b:02X}" for b in blk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in blk)
                lines.append(f"    {hx:<{self.width * 3}} |{asc}|")
        if d:
            lines.extend("    # " + s for s in str(d).splitlines())
        return "\n".join(lines)

    def run(self):
        pend = None  # [ts_first, ts_last, direction, bytearray, note]
        while True:
            try:
                kind, ts, direction, data, note = self.q.get(
                    timeout=self.gap if pend else None)
            except queue.Empty:
                self._emit(self._fmt(pend[0], pend[2], bytes(pend[3]), pend[4]))
                pend = None
                continue
            if kind == "info":
                if pend:
                    self._emit(self._fmt(pend[0], pend[2], bytes(pend[3]), pend[4]))
                    pend = None
                rel = ts - self.t0
                stamp = _dt.datetime.now().strftime("%H:%M:%S")
                self._emit(f"{rel:12.6f}  ----   {data.decode()}  ({stamp})")
                continue
            if pend and pend[2] == direction and pend[4] == note \
                    and ts - pend[1] < self.gap:
                pend[3] += data
                pend[1] = ts
                continue
            if pend:
                self._emit(self._fmt(pend[0], pend[2], bytes(pend[3]), pend[4]))
            pend = [ts, ts, direction, bytearray(data), note]


# ---------------------------------------------------------------- hook

class HookApi:
    """Passed to hook.setup(api): lets a hook inject bytes at any time."""

    def __init__(self, bridge: "Bridge", args: dict[str, str]):
        self._b = bridge
        self.args = args          # from --hook-arg KEY=VALUE

    def send_to_device(self, data: bytes):
        self._b.write_dev(bytes(data), injected=True)

    def send_to_app(self, data: bytes):
        self._b.write_app(bytes(data), injected=True)

    def log(self, text: str):
        self._b.pr.info(text)


def load_hook(path: str):
    spec = importlib.util.spec_from_file_location("proxy_hook", path)
    if spec is None or spec.loader is None:
        sys.exit(f"cannot load hook {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_filter(hook, name: str, data: bytes, pr: Printer) -> bytes:
    """hook.<name>(data) -> None (pass unchanged) | bytes (replace; b'' = drop)."""
    fn = getattr(hook, name, None) if hook else None
    if fn is None:
        return data
    try:
        out = fn(data)
    except Exception as e:
        pr.info(f"hook {name}() error: {e!r} - passing data unchanged")
        return data
    return data if out is None else bytes(out)


# ---------------------------------------------------------------- bridge

class Bridge:
    def __init__(self, args, pr: Printer, hook):
        self.a = args
        self.pr = pr
        self.hook = hook
        self.ser: serial.Serial | None = None
        self.ser_lock = threading.Lock()
        self.cli: socket.socket | None = None
        self.cli_lock = threading.Lock()
        self.app_ser: serial.Serial | None = None
        self.app_lock = threading.Lock()
        self.stop = threading.Event()

    # ---- serial side
    def open_serial(self) -> bool:
        a = self.a
        try:
            s = serial.serial_for_url(
                a.port, baudrate=a.baud, bytesize=a.bytesize, parity=a.parity,
                stopbits=a.stopbits, rtscts=a.rtscts, xonxoff=a.xonxoff,
                timeout=0.02, write_timeout=2, do_not_open=True)
            if a.dtr is not None:
                s.dtr = a.dtr
            if a.rts is not None:
                s.rts = a.rts
            s.open()
        except (serial.SerialException, ValueError) as e:
            self.pr.info(f"cannot open {a.port}: {e}")
            return False
        with self.ser_lock:
            self.ser = s
        self.pr.info(f"opened {a.port} {a.baud} {a.bytesize}{a.parity}{a.stopbits}")
        return True

    def close_serial(self):
        with self.ser_lock:
            s, self.ser = self.ser, None
        if s:
            try:
                s.close()
            except Exception:
                pass

    def write_dev(self, data: bytes, injected=False):
        if not data:
            return
        with self.ser_lock:
            s = self.ser
            if s is None:
                self.pr.data(TO_DEV, data, "DROPPED: serial port closed")
                return
            try:
                s.write(data)
            except (serial.SerialException, OSError) as e:
                self.pr.info(f"serial write error: {e}")
                return
        if injected:
            self.pr.data(TO_DEV, data, "INJECTED")

    def serial_reader(self):
        while not self.stop.is_set():
            if self.ser is None and not self.open_serial():
                time.sleep(1.0)
                continue
            try:
                s = self.ser
                data = s.read(s.in_waiting or 1) if s else b""
            except (serial.SerialException, OSError, TypeError, AttributeError) as e:
                self.pr.info(f"serial read error: {e} - reopening")
                self.close_serial()
                time.sleep(1.0)
                continue
            if not data:
                continue
            out = run_filter(self.hook, "dev_to_app", data, self.pr)
            sent = self.write_app(out)
            note = "" if sent else "no client"
            if out != data:
                self.pr.data(TO_APP, data, "ORIGINAL, " + note if note else "ORIGINAL")
                self.pr.data(TO_APP, out, "MODIFIED" if out else "SWALLOWED")
            else:
                self.pr.data(TO_APP, data, note)

    # ---- application side
    def write_app(self, data: bytes, injected=False) -> bool:
        if not data:
            return True
        if self.a.app_port:
            with self.app_lock:
                s = self.app_ser
                if s is None:
                    if injected:
                        self.pr.data(TO_APP, data, "DROPPED: app port closed")
                    return False
                try:
                    s.write(data)
                except (serial.SerialException, OSError) as e:
                    self.pr.info(f"app port write error: {e}")
                    return False
            if injected:
                self.pr.data(TO_APP, data, "INJECTED")
            return True
        with self.cli_lock:
            c = self.cli
            if c is None:
                if injected:
                    self.pr.data(TO_APP, data, "DROPPED: no client")
                return False
            try:
                c.sendall(data)
            except OSError as e:
                self.pr.info(f"tcp send error: {e}")
                return False
        if injected:
            self.pr.data(TO_APP, data, "INJECTED")
        return True

    def from_app(self, data: bytes):
        out = run_filter(self.hook, "app_to_dev", data, self.pr)
        self.write_dev(out)
        if out != data:
            self.pr.data(TO_DEV, data, "ORIGINAL")
            self.pr.data(TO_DEV, out, "MODIFIED" if out else "SWALLOWED")
        else:
            self.pr.data(TO_DEV, data)

    def serve_app_port(self):
        """--app-port: the application side is a serial port (other end of a com0com pair)."""
        a = self.a
        while not self.stop.is_set():
            if self.app_ser is None:
                try:
                    s = serial.serial_for_url(a.app_port, baudrate=a.baud, bytesize=a.bytesize,
                                              parity=a.parity, stopbits=a.stopbits, timeout=0.02,
                                              write_timeout=2)
                except (serial.SerialException, ValueError) as e:
                    self.pr.info(f"cannot open app port {a.app_port}: {e}")
                    self.stop.wait(1.0)
                    continue
                with self.app_lock:
                    self.app_ser = s
                self.pr.info(f"opened app port {a.app_port}")
            try:
                s = self.app_ser
                data = s.read(s.in_waiting or 1)
            except (serial.SerialException, OSError, TypeError, AttributeError) as e:
                self.pr.info(f"app port read error: {e} - reopening")
                with self.app_lock:
                    s, self.app_ser = self.app_ser, None
                try:
                    s.close()
                except Exception:
                    pass
                self.stop.wait(1.0)
                continue
            if data:
                self.from_app(data)

    def client_loop(self, c: socket.socket, peer):
        try:
            while not self.stop.is_set():
                try:
                    data = c.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                self.from_app(data)
        finally:
            with self.cli_lock:
                if self.cli is c:
                    self.cli = None
            try:
                c.close()
            except OSError:
                pass
            self.pr.info(f"client {peer[0]}:{peer[1]} disconnected")

    # ---- step markers
    def mark_server(self, port: int):
        """Each line received on 127.0.0.1:<port> is logged as a MARK."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", port))
        except OSError as e:
            self.pr.info(f"mark port {port} unavailable: {e}")
            return
        srv.listen(4)
        while not self.stop.is_set():
            c, _ = srv.accept()
            with c:
                c.settimeout(2)
                buf = b""
                try:
                    while True:
                        d = c.recv(1024)
                        if not d:
                            break
                        buf += d
                except OSError:
                    pass
            for line in buf.decode("utf-8", "replace").splitlines():
                if line.strip():
                    self.pr.mark(line.strip())

    def stdin_marks(self):
        for line in sys.stdin:
            if line.strip():
                self.pr.mark(line.strip())

    def serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.a.bind, self.a.listen))
        srv.listen(1)
        srv.settimeout(0.5)
        self.pr.info(f"listening on {self.a.bind}:{self.a.listen} "
                     f"(point HW VSP here, NVT disabled)")
        while not self.stop.is_set():
            try:
                c, peer = srv.accept()
            except socket.timeout:
                continue
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self.cli_lock:
                old, self.cli = self.cli, c
            if old is not None:
                self.pr.info("new client replaces the old one")
                try:
                    old.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            self.pr.info(f"client {peer[0]}:{peer[1]} connected")
            threading.Thread(target=self.client_loop, args=(c, peer),
                             daemon=True).start()
        srv.close()


# ---------------------------------------------------------------- main

def onoff(v: str) -> bool:
    if v.lower() in ("1", "on", "true", "yes"):
        return True
    if v.lower() in ("0", "off", "false", "no"):
        return False
    raise argparse.ArgumentTypeError("use on/off")


def main():
    ap = argparse.ArgumentParser(
        description="Serial sniffer/interceptor behind a HW VSP (raw TCP) virtual COM port.")
    ap.add_argument("--port", required=True,
                    help="real serial port, e.g. COM3 (any pyserial URL works, e.g. loop://)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--bytesize", type=int, default=8, choices=(5, 6, 7, 8))
    ap.add_argument("--parity", default="N", choices=("N", "E", "O", "M", "S"))
    ap.add_argument("--stopbits", type=float, default=1, choices=(1, 1.5, 2))
    ap.add_argument("--rtscts", action="store_true", help="hardware flow control")
    ap.add_argument("--xonxoff", action="store_true", help="software flow control")
    ap.add_argument("--dtr", type=onoff, default=None, help="force DTR on/off at open")
    ap.add_argument("--rts", type=onoff, default=None, help="force RTS on/off at open")
    ap.add_argument("--app-port", default=None,
                    help="application side is this serial port (other end of a com0com pair) "
                         "instead of a TCP connection from HW VSP")
    ap.add_argument("--listen", type=int, default=5000, help="TCP port (default 5000)")
    ap.add_argument("--bind", default="127.0.0.1",
                    help="listen address (default 127.0.0.1; 0.0.0.0 = allow other PCs)")
    ap.add_argument("--log", default=None,
                    help="log file (default proxy_<date>_<time>.log, 'none' = no file)")
    ap.add_argument("--gap", type=float, default=5.0,
                    help="merge same-direction chunks closer than this many ms (default 5)")
    ap.add_argument("--width", type=int, default=16, help="bytes per hex line")
    ap.add_argument("--hook", default=None,
                    help="python file with app_to_dev/dev_to_app/describe/setup functions")
    ap.add_argument("--hook-arg", action="append", default=[], metavar="KEY=VALUE",
                    help="setting passed to the hook (api.args), repeatable")
    ap.add_argument("--mark-port", type=int, default=5001,
                    help="TCP port on 127.0.0.1 for step markers, one per line (0 = off)")
    ap.add_argument("--quiet", action="store_true", help="log to file only")
    a = ap.parse_args()

    if a.log is None:
        a.log = _dt.datetime.now().strftime("proxy_%Y%m%d_%H%M%S.log")
    logf = None if a.log.lower() == "none" else open(a.log, "a", encoding="utf-8")

    hook = load_hook(a.hook) if a.hook else None
    pr = Printer(logf, a.gap / 1000.0, a.width, a.quiet, hook)
    pr.start()
    pr.info(f"win_serial_proxy start, log: {os.path.abspath(a.log) if logf else 'none'}"
            + (f", hook: {a.hook}" if hook else ""))

    br = Bridge(a, pr, hook)
    if hook is not None and hasattr(hook, "setup"):
        hargs = {}
        for kv in a.hook_arg:
            k, _, v = kv.partition("=")
            hargs[k.strip()] = v.strip()
        hook.setup(HookApi(br, hargs))
    threading.Thread(target=br.serial_reader, daemon=True).start()
    if a.mark_port:
        threading.Thread(target=br.mark_server, args=(a.mark_port,), daemon=True).start()
    if sys.stdin is not None and sys.stdin.isatty():
        threading.Thread(target=br.stdin_marks, daemon=True).start()
    try:
        if a.app_port:
            br.serve_app_port()
        else:
            br.serve()
    except KeyboardInterrupt:
        pass
    except OSError as e:
        pr.info(f"cannot listen on {a.bind}:{a.listen}: {e}")
    finally:
        br.stop.set()
        pr.info("stopped")
        time.sleep(0.2)   # let the printer flush
        br.close_serial()
        if logf:
            logf.close()


if __name__ == "__main__":
    main()

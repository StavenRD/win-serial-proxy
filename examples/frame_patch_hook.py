"""
Example interceptor: decode the frames of a binary protocol, change one byte, fix the checksum.

    python win_serial_proxy.py --port COM3 --hook examples/frame_patch_hook.py ^
        --hook-arg match=10 --hook-arg offset=2 --hook-arg value=05

Frame format assumed by this example (edit FRAME_* and checksum() to match your protocol):

    AA 55 | len | payload (len bytes) | sum
    sum = (len + all payload bytes) & 0xFF

Hook args (--hook-arg KEY=VALUE):
    dir=app|dev|both   direction to patch: app = program->device (default), dev = device->program
    match=<hex>        only patch frames whose payload starts with these bytes (default: every frame)
    offset=<n>         payload byte to change (0 = first payload byte)
    value=<hex>        new value of that byte
    Without offset/value the hook only decodes.

Frames can arrive split over several chunks, or several in one chunk. The Reassembler below keeps an
incomplete frame back until the rest arrives, and passes bytes that are not part of a frame on unchanged.
"""

import time

FRAME_HEADER = b"\xAA\x55"
FRAME_OVERHEAD = len(FRAME_HEADER) + 2      # header + len byte + checksum byte
STALE_S = 0.2                                # a partial frame older than this is given up as noise


def checksum(length: int, payload: bytes) -> int:
    return (length + sum(payload)) & 0xFF


def parse(frame: bytes):
    """frame -> (payload, checksum_ok)."""
    n = frame[len(FRAME_HEADER)]
    payload = frame[len(FRAME_HEADER) + 1:len(FRAME_HEADER) + 1 + n]
    return payload, frame[-1] == checksum(n, payload)


def build(payload: bytes) -> bytes:
    return FRAME_HEADER + bytes([len(payload)]) + payload + bytes([checksum(len(payload), payload)])


class Reassembler:
    """Splits a byte stream into complete frames and other bytes, across chunk borders."""

    def __init__(self):
        self.buf = b""
        self.since = 0.0

    def feed(self, data: bytes):
        """Yields ('frame', bytes) and ('other', bytes) in stream order; keeps an incomplete frame back."""
        now = time.monotonic()
        if self.buf and now - self.since > STALE_S:     # the rest never came: pass it on as is
            yield "other", self.buf
            self.buf = b""
        if not self.buf:
            self.since = now
        self.buf += data
        while self.buf:
            i = self.buf.find(FRAME_HEADER)
            if i < 0:
                # keep a trailing first header byte, it may be the start of the next frame
                keep = 1 if self.buf.endswith(FRAME_HEADER[:1]) else 0
                if len(self.buf) > keep:
                    yield "other", self.buf[:len(self.buf) - keep]
                self.buf = self.buf[len(self.buf) - keep:]
                return
            if i > 0:
                yield "other", self.buf[:i]
                self.buf = self.buf[i:]
            if len(self.buf) < len(FRAME_HEADER) + 1:
                return                                    # length byte not here yet
            total = self.buf[len(FRAME_HEADER)] + FRAME_OVERHEAD
            if len(self.buf) < total:
                return                                    # rest of the frame not here yet
            yield "frame", self.buf[:total]
            self.buf = self.buf[total:]
            self.since = now


_api = None
_cfg = {"dir": "app", "match": b"", "offset": None, "value": None}
_rx = {"app": Reassembler(), "dev": Reassembler()}


def setup(api):
    global _api
    _api = api
    a = api.args
    _cfg["dir"] = a.get("dir", "app")
    _cfg["match"] = bytes.fromhex(a.get("match", ""))
    if "offset" in a and "value" in a:
        _cfg["offset"] = int(a["offset"], 0)
        _cfg["value"] = int(a["value"], 16)
        api.log(f"frame_patch: payload[{_cfg['offset']}] := {_cfg['value']:02X} in frames starting "
                f"{_cfg['match'].hex() or '(any)'}, direction {_cfg['dir']}")
    else:
        api.log("frame_patch: decode only (no offset/value given)")


def _patch(frame: bytes) -> bytes:
    payload, ok = parse(frame)
    off, val = _cfg["offset"], _cfg["value"]
    if off is None or not ok or not payload.startswith(_cfg["match"]) or off >= len(payload):
        return frame                      # never "fix" a frame that was already broken
    p = bytearray(payload)
    p[off] = val
    return build(bytes(p))


def _filter(side: str, data: bytes):
    if _cfg["offset"] is None or _cfg["dir"] not in (side, "both"):
        return None                       # not patching this direction: pass through untouched
    out = b"".join(_patch(b) if kind == "frame" else b for kind, b in _rx[side].feed(data))
    return out                            # may be b"" while a frame is incomplete; it follows later


def app_to_dev(data: bytes):
    return _filter("app", data)


def dev_to_app(data: bytes):
    return _filter("dev", data)


def describe(direction: str, data: bytes):
    """One line per frame found in the logged record (records may hold several frames)."""
    lines, i = [], 0
    while True:
        i = data.find(FRAME_HEADER, i)
        if i < 0 or i + len(FRAME_HEADER) >= len(data):
            break
        total = data[i + len(FRAME_HEADER)] + FRAME_OVERHEAD
        frame = data[i:i + total]
        if len(frame) < total:
            lines.append(f"partial frame ({len(frame)}/{total} bytes)")
            break
        payload, ok = parse(frame)
        lines.append(f"frame cmd={payload[:1].hex() or '-'} payload={payload.hex(' ')} "
                     f"{'sum ok' if ok else 'SUM BAD'}")
        i += total
    return "\n".join(lines) or None

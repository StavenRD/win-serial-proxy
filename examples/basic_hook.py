"""
Basic example hook for win_serial_proxy.py.  Use:  python win_serial_proxy.py --port COM3 --hook examples/basic_hook.py

Every function is optional; delete the ones you don't need.

  app_to_dev(data) / dev_to_app(data):
      Called with each chunk as it is read (a chunk can be part of a message,
      or several messages).
      Return None to pass the data unchanged, new bytes to replace it, or b"" to drop it.
      Keep these fast: they run on the forwarding path.

  describe(direction, data) -> str | None:
      Decoder for the log. Called with the merged record (see --gap); the text
      is printed under the hex dump. direction is "APP>DEV" or "DEV>APP".

  setup(api):
      Called once at start. api.send_to_device(b), api.send_to_app(b) and
      api.log(text) can be called at any time, from any thread.
"""

import threading

_api = None


def setup(api):
    global _api
    _api = api
    api.log("example_hook loaded")


def app_to_dev(data: bytes):
    # Example: rewrite a command on the fly.
    # if data.startswith(b"G28"):
    #     return b"G28 X Y\n"
    return None


def dev_to_app(data: bytes):
    # Example: swallow a reply entirely.
    # if data == b"busy\n":
    #     return b""
    return None


def describe(direction: str, data: bytes):
    # Example: label text lines.
    if data.endswith(b"\n") and all(32 <= b < 127 or b in (10, 13) for b in data):
        return "text: " + data.decode().strip()
    return None


# Example: inject a byte sequence 10 s after start.
# threading.Timer(10, lambda: _api.send_to_device(b"?\n")).start()

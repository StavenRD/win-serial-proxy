"""
Run a hook's describe() over a saved proxy log, to develop a decoder offline from a real capture.

    python tools/replay_log.py proxy_20261205_101500.log --hook my_hook.py [--hook-arg KEY=VALUE]

Reads the logged records (direction + hex dump) and prints each one with the hook's decoding. Records the proxy
marked as INJECTED or MODIFIED are skipped, so the replay shows the original traffic. The log must contain hex
dumps, i.e. it was recorded with no hook or with a hook that keeps HEXDUMP on.
"""
import argparse
import importlib.util
import inspect
import re
import sys

HEAD = re.compile(r"^\s*([\d.]+)\s+(APP>DEV|DEV>APP)\s+(\d+)(?:\s+\[(.*)\])?\s*$")
HEX = re.compile(r"^\s{4}((?:[0-9A-F]{2} ?)+)\s*\|")


class _Api:
    def __init__(self, args):
        self.args = args

    def log(self, text):
        print(f"[hook] {text}")

    def send_to_device(self, data):
        print(f"[hook would inject to device] {bytes(data).hex(' ')}")

    def send_to_app(self, data):
        print(f"[hook would inject to program] {bytes(data).hex(' ')}")


def records(path):
    cur = None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = HEAD.match(line)
        if m:
            if cur:
                yield cur
            cur = [float(m.group(1)), m.group(2), m.group(4) or "", bytearray()]
            continue
        h = HEX.match(line)
        if cur and h:
            cur[3] += bytes.fromhex(h.group(1))
        elif cur and not line.startswith("    "):
            yield cur
            cur = None
    if cur:
        yield cur


def main():
    ap = argparse.ArgumentParser(description="Decode a saved proxy log with a hook.")
    ap.add_argument("log")
    ap.add_argument("--hook", required=True)
    ap.add_argument("--hook-arg", action="append", default=[], metavar="KEY=VALUE")
    a = ap.parse_args()

    spec = importlib.util.spec_from_file_location("proxy_hook", a.hook)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    if hasattr(hook, "setup"):
        hook.setup(_Api(dict(kv.partition("=")[::2] for kv in a.hook_arg)))
    describe = getattr(hook, "describe", None)
    if describe is None:
        sys.exit("the hook has no describe() function")
    four = len(inspect.signature(describe).parameters) >= 4

    n = 0
    for ts, direction, note, data in records(a.log):
        if note.startswith(("INJECTED", "MODIFIED", "SWALLOWED")):
            continue
        n += 1
        d = describe(direction, bytes(data), ts, note) if four else describe(direction, bytes(data))
        if d is False:
            continue
        print(f"{ts:12.6f}  {direction}  {len(data):5d}  {bytes(data[:24]).hex(' ')}{' ...' if len(data) > 24 else ''}")
        if d:
            for s in str(d).splitlines():
                print(f"    # {s}")
    print(f"\n{n} records")


if __name__ == "__main__":
    main()

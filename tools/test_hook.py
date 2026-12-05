"""
Test a hook without hardware: runs win_serial_proxy with an echo port (pyserial loop://), sends bytes as the
program would, and prints what came back plus the proxy log.

    python tools/test_hook.py --hook examples/frame_patch_hook.py ^
        --hook-arg match=10 --hook-arg offset=2 --hook-arg value=05 ^
        --send "AA 55 03 10 01 02 16" --split 2

Each byte sent goes through app_to_dev(), the echo port returns it, and it comes back through dev_to_app().
--split N sends the data in N-byte pieces (with a short pause between them) to test frame reassembly.
Exit code 0 = proxy ran and something came back; the comparison is up to you (or use --expect).
"""
import argparse
import pathlib
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser(description="Run a hook against an echo port and show the result.")
    ap.add_argument("--hook", required=True)
    ap.add_argument("--hook-arg", action="append", default=[], metavar="KEY=VALUE")
    ap.add_argument("--send", action="append", required=True, help="hex bytes, repeatable")
    ap.add_argument("--split", type=int, default=0, help="send in pieces of N bytes")
    ap.add_argument("--expect", default=None, help="hex bytes expected back (exit 1 if different)")
    ap.add_argument("--listen", type=int, default=5077)
    a = ap.parse_args()

    cmd = [sys.executable, str(ROOT / "win_serial_proxy.py"), "--port", "loop://", "--listen", str(a.listen),
           "--mark-port", "0", "--log", "none", "--hook", a.hook]
    for kv in a.hook_arg:
        cmd += ["--hook-arg", kv]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    got = b""
    try:
        for _ in range(50):
            try:
                s = socket.create_connection(("127.0.0.1", a.listen), timeout=2)
                break
            except OSError:
                time.sleep(0.1)
        else:
            sys.exit("proxy did not start")
        time.sleep(0.3)
        for h in a.send:
            data = bytes.fromhex(h)
            step = a.split or len(data)
            for i in range(0, len(data), step):
                s.sendall(data[i:i + step])
                time.sleep(0.05)
        s.settimeout(0.5)
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                got += d
        except socket.timeout:
            pass
        s.close()
        time.sleep(0.2)
    finally:
        p.terminate()
        out = p.communicate(timeout=5)[0]
    print(out.rstrip())
    print(f"\nsent:     {' '.join(h.strip() for h in a.send)}")
    print(f"received: {got.hex(' ').upper() or '(nothing)'}")
    if a.expect is not None:
        ok = got == bytes.fromhex(a.expect)
        print("expected: " + ("match" if ok else f"MISMATCH, wanted {bytes.fromhex(a.expect).hex(' ').upper()}"))
        sys.exit(0 if ok else 1)
    sys.exit(0 if got else 1)


if __name__ == "__main__":
    main()

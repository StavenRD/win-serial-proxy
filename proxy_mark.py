"""Write a step marker into a running win_serial_proxy log.

    python proxy_mark.py "pressed Start"      [--port 5001]
"""
import socket
import sys

args = sys.argv[1:]
port = 5001
if "--port" in args:
    i = args.index("--port")
    port = int(args[i + 1])
    del args[i:i + 2]
if not args:
    sys.exit(__doc__)
with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
    s.sendall((" ".join(args) + "\n").encode("utf-8"))

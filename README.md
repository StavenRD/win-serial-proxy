# win-serial-proxy

A serial sniffer and interceptor for Windows: it logs, and can change, the traffic between a program and a device
on a COM port. No extra hardware is needed, but it **requires a virtual serial port driver**: HW VSP, com0com or
SerialTool.

```
program ── COM9 (HW VSP) ── TCP 127.0.0.1:5000 ──────── win_serial_proxy ── COM3 (real) ── device
program ── COM9 ═ COM10 (com0com or SerialTool pair) ── win_serial_proxy ── COM3 (real) ── device
```

The program talks to a virtual COM port instead of the real one. `win_serial_proxy` receives its bytes, passes them
on to the real port and logs both directions with timestamps. A small Python hook can decode the traffic, or
change, drop or inject messages.

## What you need

- **A virtual serial port driver**, one of:
  - **HW VSP** from HW group (free single-port version): a virtual COM port that forwards to TCP.
  - **com0com** (open source): a pair of linked virtual COM ports. On Windows 10/11 with Secure Boot, use a signed
    build; some unsigned or newer builds are blocked ("Code 52").
  - **SerialTool** (free version): a pair of linked virtual COM ports. Start SerialTool as administrator to create
    the pair.

  Installing the driver needs admin rights once.
- Python 3.9+ with `pip install pyserial`, or `win_serial_proxy.exe` built with `build_exe.bat`.

## Setup

1. Find the program's real COM port, for example in Device Manager. This example uses **COM3**.
2. Create the virtual port and start the proxy with the settings the program normally uses:

   **With HW VSP:**
   ```
   python win_serial_proxy.py --port COM3 --baud 115200
   ```
   In HW VSP, create a virtual port: port name a free number, e.g. **COM9**; IP address `127.0.0.1`, port `5000`;
   in Settings **turn off "NVT Enable"** (raw mode); click *Create COM*.

   **With com0com or SerialTool:** create a pair, e.g. **COM9 ↔ COM10**, then:
   ```
   python win_serial_proxy.py --port COM3 --app-port COM10 --baud 115200
   ```
3. In the program, select **COM9** instead of COM3 and use it as normal.

The log goes to `proxy_<date>_<time>.log` and the console:

```
    2.104311  APP>DEV     12
    AA 55 01 02 03 04 05 06 07 08 09 0A             |.U..........|
    2.109870  DEV>APP      8
    AA 55 81 00 00 00 12 34                         |.U.....4|
```

To mark steps in the log, type a line in the proxy's console or run `python proxy_mark.py "pressed Start"`.

When you're done, close the program first, then stop the proxy. Switch the program back to COM3; you can
remove the virtual port in the driver.

## Options

| Option | Default | |
|---|---|---|
| `--port` | (required) | Real port, e.g. `COM3` (any pyserial URL works, e.g. `loop://` for tests) |
| `--baud`, `--bytesize`, `--parity`, `--stopbits` | 115200 8N1 | Real port settings. The virtual port doesn't pass on the program's settings, so set them here |
| `--rtscts`, `--xonxoff` | off | Flow control |
| `--dtr on/off`, `--rts on/off` | driver default | Force the control lines when the port opens |
| `--app-port` | | Program side is this serial port (the other end of a virtual port pair) instead of HW VSP over TCP |
| `--listen` | 5000 | TCP port for HW VSP |
| `--bind` | 127.0.0.1 | `0.0.0.0` lets HW VSP on another PC connect |
| `--log` | auto name | Log file, or `none` |
| `--gap` | 5 | Chunks in the same direction less than this many ms apart are shown as one record |
| `--width` | 16 | Bytes per hex dump line |
| `--hook` | | Python file that decodes, changes, drops or injects data |
| `--hook-arg KEY=VALUE` | | Setting for the hook (repeatable) |
| `--mark-port` | 5001 | Local TCP port for `proxy_mark.py`; 0 = off |
| `--quiet` | | Write to the log file only |

## Decoders and interceptors

See **[HOOKS.md](HOOKS.md)**: the hook functions, how to handle messages split over several chunks, and an example
that decodes frames, changes one byte and fixes the checksum
([examples/frame_patch_hook.py](examples/frame_patch_hook.py)). Hooks can be tested without hardware with
`tools/test_hook.py` (echo port) and `tools/replay_log.py` (saved log).

## AI agent skills

For AI coding agents such as Claude Code (copy a folder to `.claude/skills/`; other agents can be given the
`SKILL.md` text):

- [skills/serial-capture](skills/serial-capture/SKILL.md): run a capture session with you and summarise it.
- [skills/serial-hook](skills/serial-hook/SKILL.md): write and test a decoder or interceptor hook.

## Limitations

- Only data bytes are passed on. Baud rate changes, DTR/RTS changes and break signals from the program don't
  reach the real port.
- Forwarding adds well under 1 ms, but the gaps between bytes can change. Protocols that use gaps to mark the end
  of a message (Modbus RTU style) may have trouble.
- One program at a time.

## License

MIT, see [LICENSE](LICENSE).

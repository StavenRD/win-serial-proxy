---
name: serial-capture
description: Record the serial traffic between a Windows program and a device with win-serial-proxy (HW VSP, com0com or SerialTool virtual COM port), while the human operates the program through a list of steps, then summarise the capture. Use when someone wants to sniff, capture or log a COM port, see what a program sends to a device, or prepare data for a protocol decoder.
---

# Serial capture session

You record what a Windows program sends to a device over a COM port, and what the device answers.

Roles:
- **The human operates the program and the device.** They click every button and watch the device.
- **You** set up and run the proxy, write step markers into the log, read the log and write the summary.

## Safety rules

1. **The human does every action** in the program. Before each step, say what they'll do and what should happen,
   then wait until they say it's done. Never automate the program.
2. **Record only.** Run the proxy with no hook, or with a decode-only hook. Never rewrite, drop or inject data in
   a capture session. That needs the `serial-hook` skill and the human's explicit go-ahead.
3. **Never stop the proxy while the program is connected.** The device would lose its link in the middle of an
   action. The human closes the program first, then you stop the proxy.
4. **Stop and ask** on any error, alarm or unexpected behaviour of the device.
5. **Privacy:** don't read or copy licence files, keys or the program's config files. Replace user names in paths
   with `<user>` in anything you hand over.

## What you need

- This repo: `win_serial_proxy.py`, `proxy_mark.py`, `README.md` (read it).
- Python 3.9+ with `pip install pyserial`.
- A virtual serial port driver: HW VSP (free single-port version), com0com or SerialTool. Installing it needs admin rights,
  so the human does it.
- From the human: the device and program names, the real COM port, and the serial settings (baud rate etc.). If
  the settings are unknown, look for them in the program's settings screen; ask before guessing.

## Setup

1. Make a session folder, e.g. `capture-<date>`, and put all output there.
2. The human closes the program. Start the proxy in the background:
   ```
   python win_serial_proxy.py --port COM3 --baud 115200 --quiet --log <session>\capture.log
   ```
   With a port pair (com0com, SerialTool), add `--app-port COM10` (the pair's other end). The log must show `opened COM3` and either
   `listening on 127.0.0.1:5000` (HW VSP) or `opened app port COM10` (port pair).
3. HW VSP only: the human creates the virtual port as described in `README.md` (e.g. COM9 → 127.0.0.1:5000,
   **NVT off**). The log shows `client ... connected`.
4. The human switches the program from COM3 to COM9 and starts it. Traffic should appear in both directions.
   - Only `APP>DEV` and no answers: device off, wrong cable, or wrong real port.
   - Answers look like garbage: wrong baud rate or other serial settings.

## Steps

Agree a short list of steps with the human (e.g. connect, one action at a time, disconnect). Mark each one:

```
python proxy_mark.py "S2 home: start"
python proxy_mark.py "S2 home: done"
```

Read the new part of the log after each step and note what was sent and answered.

At the end: the human closes the program, then you stop the proxy. The human switches the program back to the
real port and can delete the virtual port.

## Summary

Write `<session>\capture-summary.md`:

1. Setup: program and version, device, serial settings, OS.
2. Per step: what the human did, what the device did, and the relevant log records.
3. Observations: repeating structures (headers, lengths, checksums, counters), request/answer pairs, timing.
   Keep what the log shows separate from what you infer.

Hand over the summary and `capture.log` after the privacy check.

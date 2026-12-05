---
name: serial-hook
description: Write a win-serial-proxy hook that decodes a serial protocol for the log, or changes, drops or injects messages between a Windows program and a device (for example, change one byte in a command and fix its checksum). Use when someone wants to decode a captured COM-port protocol, fix or work around a program's behaviour on the wire, or test how a device reacts to modified messages.
---

# Writing a decoder or interceptor hook

Read `HOOKS.md` first, then `examples/frame_patch_hook.py` (reassembly, decoding, one-byte change, checksum).

## Rules

1. **Decoder first, interceptor second.** Understand the protocol from real traffic before changing anything.
2. **Changing traffic needs the human's explicit go-ahead,** for each kind of change, with the device in a safe
   state and the human watching it. Explain what the change does and what could go wrong.
3. **Every change must be switchable** with a hook arg, so the hook can also run decode-only.
4. **Test without hardware first** (`tools/test_hook.py`, `tools/replay_log.py`). The first live run is
   decode-only; only then turn the change on.
5. Filters must be fast and never wait. Never "fix" an already broken message. Recompute checksums. Drop the
   device's answer to anything you inject.

## Workflow

1. **Get a capture.** If there's no log yet, run the `serial-capture` skill. Record without a hook, so the log
   has full hex dumps.
2. **Find the framing** in the log: a fixed header or start byte, a length field, an end byte or a time gap
   between messages, and a checksum. To identify the checksum, try the common ones on a few messages: 8-bit sum,
   XOR, two's complement of the sum, CRC-16/MODBUS, CRC-16/CCITT, CRC-32. Note whether it covers the header.
3. **Write a decode-only hook:** copy `examples/frame_patch_hook.py` and adapt `FRAME_HEADER`, `parse()`, `build()`
   and `checksum()`. Extend `describe()` to name the fields you understand. Iterate offline:
   ```
   python tools/replay_log.py <session>\capture.log --hook my_hook.py
   ```
   Done when every record decodes, checksums are OK, and request/answer pairs make sense. Write down open
   questions instead of guessing.
4. **Add the change** (only after rule 2). Typical patterns:
   - change a field in matching messages: reassemble, patch, rebuild, recompute the checksum;
   - drop a message: return `b""` for that frame;
   - inject a message after a trigger: in the filter, note the trigger; send from a thread with
     `api.send_to_device()`; drop the device's answer to it in `dev_to_app`.
   Mind timing: a device may expect an answer within a time limit, and injected writes should land when the device
   is idle.
5. **Test without hardware:**
   ```
   python tools/test_hook.py --hook my_hook.py --hook-arg ... --send "<hex>" --split 1 --expect "<hex>"
   ```
   Cover: a whole message, a split message (`--split 1`), two messages in one chunk, a non-matching message
   (unchanged), and a message with a bad checksum (unchanged).
6. **Live test** with the human at the device: first decode-only, then with the change. Check `[ORIGINAL]` and
   `[MODIFIED]` in the log and confirm the device behaves as intended.
7. **Hand over:** the hook file with a docstring (protocol format, hook args, what it changes), the test commands
   with expected results, and what was verified live.

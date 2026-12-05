# Writing hooks

A hook is a Python file passed with `--hook my_hook.py`. It can decode traffic for the log (a **decoder**) and
change, drop or add traffic (an **interceptor**). Every function is optional.

| Function | Called | Return |
|---|---|---|
| `setup(api)` | once at start | – |
| `app_to_dev(data)` | for each chunk from the program to the device | `None` = pass unchanged, `bytes` = send these instead, `b""` = drop |
| `dev_to_app(data)` | for each chunk from the device to the program | same |
| `describe(direction, data)` | for each logged record | text printed under the hex dump, `None` = nothing, `False` = hide the record |
| `mark(text, ts)` | when a step marker is logged | – |

`api` has:
- `api.args`: dict from `--hook-arg KEY=VALUE`
- `api.send_to_device(b)`, `api.send_to_app(b)`: inject bytes, from any thread at any time
- `api.log(text)`: write a line to the log

Set `HEXDUMP = False` in the hook to log only your decoded text.

## Chunks are not messages

`app_to_dev` and `dev_to_app` get the bytes as they arrive. A message can be split over several calls, and one call
can contain several messages. A hook that changes messages must reassemble them first: keep an incomplete message
back (return `b""`) and send it once the rest has arrived. [examples/frame_patch_hook.py](examples/frame_patch_hook.py)
shows how, with a `Reassembler` class you can copy.

`describe()` gets merged records (chunks less than `--gap` ms apart), so it usually sees whole messages, but it
must still handle partial ones.

## What the log shows

When a filter changes data, the log shows both versions:

```
0.735185  APP>DEV  13  [ORIGINAL]
0.735190  APP>DEV  13  [MODIFIED]       (or [SWALLOWED] if dropped)
```

Injected data is marked `[INJECTED]`.

## Rules

- **Keep filters fast.** They run on the forwarding path. Never sleep or wait in them; use a thread (started in
  `setup`) and `api.send_to_*` for anything delayed.
- **Never "fix" a broken message.** If the checksum is already wrong, pass it on unchanged.
- **Recompute checksums** after changing a byte.
- **Injecting a command?** The device will probably answer it. The program didn't send that command, so drop the
  answer in `dev_to_app`, or the program may get confused.
- **Make changes switchable** with a hook arg, so the same hook can run in decode-only mode.
- An exception in a filter is logged and the data passes unchanged; an exception in `describe` is logged.

## Example: change one byte

[examples/frame_patch_hook.py](examples/frame_patch_hook.py) handles frames `AA 55 | len | payload | sum`. It
decodes every frame for the log and, if asked, changes one payload byte in matching frames and fixes the
checksum:

```
python win_serial_proxy.py --port COM3 --hook examples/frame_patch_hook.py ^
    --hook-arg match=10 --hook-arg offset=2 --hook-arg value=05
```

This sets payload byte 2 to `05` in every program→device frame whose payload starts with `10`. Adapt
`FRAME_HEADER`, `parse()`, `build()` and `checksum()` to your protocol.

## Testing without hardware

**Live, against an echo port:**

```
python tools/test_hook.py --hook examples/frame_patch_hook.py ^
    --hook-arg match=10 --hook-arg offset=2 --hook-arg value=05 ^
    --send "AA 55 03 10 01 02 16" --split 2 --expect "AA 55 03 10 01 05 19"
```

The data goes through `app_to_dev`, is echoed back, and comes back through `dev_to_app`. `--split 2` sends it in
2-byte pieces to test reassembly.

**Offline, on a real capture:** record once without a hook, then develop the decoder against the log:

```
python tools/replay_log.py proxy_20261205_101500.log --hook my_hook.py
```

`[ORIGINAL]` records are replayed. Records marked `[MODIFIED]`, `[SWALLOWED]` or `[INJECTED]` are skipped.

#!/usr/bin/env python3
"""Drive the PS5 by hand with a DualSense on this desktop.

Reads the DualSense evdev stream and forwards button/d-pad presses to the Pi USB
pad (ps5padd on pi-zero-w.local:9555) using the same JSON protocol ps5nav uses.
Momentary: each physical button-down sends one `press`/`dpad` (one menu step).

It takes ps5nav's pad flock for the session so OCR walks can't fight it; reading
the screen (snapshots) needs no lock, so screenshots keep working while you drive.

Env knobs:
  PAD_HOST / PAD_PORT   override pad target (default pi-zero-w.local:9555)
  PS_HOLD_MS            long-press ms for the PS button (default 0 = tap)
"""
import fcntl
import glob
import json
import os
import socket
import struct
import sys

PAD_HOST = os.environ.get("PAD_HOST", "pi-zero-w.local")
PAD_PORT = int(os.environ.get("PAD_PORT", "9555"))
PS_HOLD_MS = int(os.environ.get("PS_HOLD_MS", "0"))
LOCK_PATH = "/run/user/%d/ps5nav-pad.lock" % os.getuid()

EV_SYN, EV_KEY, EV_ABS = 0x00, 0x01, 0x03
ABS_HAT0X, ABS_HAT0Y = 0x10, 0x11
EVENT_FMT = "llHHi"  # struct input_event on 64-bit: timeval(16) + type + code + value
EVENT_SIZE = struct.calcsize(EVENT_FMT)

# Standard Linux gamepad (hid-playstation) key codes -> ps5padd button names.
KEYMAP = {
    0x130: "cross", 0x131: "circle", 0x133: "triangle", 0x134: "square",
    0x136: "l1", 0x137: "r1", 0x138: "l2", 0x139: "r2",
    0x13a: "share", 0x13b: "options", 0x13c: "ps",
    0x13d: "l3", 0x13e: "r3",
}


def find_device():
    pats = [
        "/dev/input/by-id/*DualSense*event-joystick",
        "/dev/input/by-id/*DualSense*if03-event-joystick",
        "/dev/input/by-id/*Wireless_Controller*event-joystick",
    ]
    for pat in pats:
        hits = sorted(glob.glob(pat))
        if hits:
            return hits[0]
    return None


def pad_send(cmd, *args):
    req = (json.dumps({"cmd": cmd, "args": [str(a) for a in args]}) + "\n").encode()
    try:
        s = socket.create_connection((PAD_HOST, PAD_PORT), timeout=10)
    except OSError as exc:
        print("  ! pad unreachable (%s)" % exc, flush=True)
        return None
    try:
        with s:
            s.sendall(req)
            line = s.makefile("rb").readline()
        resp = json.loads(line or b"{}")
        if not resp.get("ok"):
            print("  ! pad %s %s -> %s" % (cmd, args, resp.get("result")), flush=True)
        return resp
    except Exception as exc:
        print("  ! pad send failed: %s" % exc, flush=True)
        return None


def take_lock():
    fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        owner = os.pread(fd, 512, 0).decode(errors="replace").strip() or "unknown"
        print("pad busy: %s\nStop that ps5nav input first, then rerun." % owner, flush=True)
        sys.exit(1)
    os.ftruncate(fd, 0)
    os.pwrite(fd, ("pid %d: dualsense_bridge\n" % os.getpid()).encode(), 0)
    return fd  # keep fd open to hold the lock


def main():
    dev = find_device()
    if not dev:
        print("No DualSense event-joystick node under /dev/input/by-id. Is it connected?", flush=True)
        sys.exit(1)
    _lock_fd = take_lock()
    try:
        f = open(dev, "rb", buffering=0)
    except PermissionError:
        print("Permission denied opening %s (add yourself to the 'input' group or run via sudo)." % dev, flush=True)
        sys.exit(1)
    print("DualSense bridge up: %s -> %s:%d" % (os.path.basename(dev), PAD_HOST, PAD_PORT), flush=True)
    print("D-pad + face/shoulder/menu/PS buttons forward as momentary presses. Ctrl-C to stop.", flush=True)
    while True:
        data = f.read(EVENT_SIZE)
        if not data or len(data) < EVENT_SIZE:
            continue
        _sec, _usec, etype, code, value = struct.unpack(EVENT_FMT, data)
        if etype == EV_KEY and value == 1:  # button down only (momentary tap)
            name = KEYMAP.get(code)
            if name:
                if name == "ps" and PS_HOLD_MS > 0:
                    print("PS (hold %dms)" % PS_HOLD_MS, flush=True)
                    pad_send("hold", "ps", PS_HOLD_MS)
                else:
                    print("btn %s" % name, flush=True)
                    pad_send("press", name)
            else:
                print("unmapped key 0x%x (down)" % code, flush=True)
        elif etype == EV_ABS:
            if code == ABS_HAT0X and value != 0:
                d = "left" if value < 0 else "right"
                print("dpad %s" % d, flush=True)
                pad_send("dpad", d)
            elif code == ABS_HAT0Y and value != 0:
                d = "up" if value < 0 else "down"
                print("dpad %s" % d, flush=True)
                pad_send("dpad", d)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nbridge stopped.", flush=True)

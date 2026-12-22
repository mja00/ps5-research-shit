#!/usr/bin/env python3
"""probe757 loader hit-rate A/B driver.

Two modes:
  observe  (default)  tail host.log, classify each attempt, tally the funnel.
                      Touches NOTHING on the console. Safe to run while the user
                      drives the pad manually.
  drive    --drive    take the Pi pad via ps5nav and run the MotoSquid retry FSM
                      (Circle -> Cross for fresh WebContent) autonomously, tally
                      the funnel, stop on a loader (:9021 open) or after --max.

Per-attempt classification (grounded in real beacons):
  attempt spans BOOT/first P756A .. next `beacon VERDICT`.
  ready/hit/p24/tbB come from the attempt's P756F line.
  SUCCESS = :9021 open after the VERDICT (authoritative), or rootFinal/elfOk=1.
  VERDICT token: a number = pid (completed); INCONCLUSIVE_* = calibration bail.

Usage:
  python3 ab_driver.py --label baseline --max 25            # observe
  python3 ab_driver.py --label fd17fresh --drive --max 25   # autonomous drive
"""
import argparse, os, re, socket, subprocess, sys, time

PS5_IP   = "192.168.48.93"
PS5_PORT = 9021
HOST_LOG = "galberik-userland/logs/host.log"
PS5NAV   = os.path.expanduser("~/.local/share/ps5ocr/venv/bin/ps5nav")

RE_BOOT    = re.compile(r"beacon BOOT ")
RE_A       = re.compile(r"beacon P756A .*pid=(\d+)")
RE_B       = re.compile(r"beacon P756B .*firstDup=(-?\d+)")
RE_F       = re.compile(r"beacon P756F ")
RE_G       = re.compile(r"beacon P756G ")
RE_VERDICT = re.compile(r"beacon VERDICT (\S+)")
RE_FIELD   = lambda k: re.compile(k + r"=(-?[0-9a-fx]+)")

def now(): return time.strftime("%H:%M:%S")

def loader_up(ip=PS5_IP, port=PS5_PORT, t=2.0):
    try:
        with socket.create_connection((ip, port), timeout=t):
            return True
    except OSError:
        return False

def press(btn, wait_lock=120):
    """Single pad input via ps5nav. Only called in drive mode."""
    try:
        r = subprocess.run([PS5NAV, "press", btn, "--wait-lock", str(wait_lock)],
                           capture_output=True, text=True, timeout=60)
        return r.returncode == 0
    except Exception as e:
        print(f"[{now()}] press {btn} error: {e}", file=sys.stderr)
        return False

def nav(*args, timeout=180):
    try:
        r = subprocess.run([PS5NAV, *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, f"{e}"

class Attempt:
    __slots__ = ("pid", "firstDup", "ready", "p24", "tbB", "hit", "elfOk",
                 "rootFinal", "verdict", "loader")
    def __init__(self):
        self.pid=self.firstDup=self.ready=self.p24=self.tbB=self.hit=None
        self.elfOk=self.rootFinal=0; self.verdict=None; self.loader=False
    def located(self):  return self.ready == 1
    def success(self):  return self.loader or self.elfOk == 1 or self.rootFinal == 1

def field(line, key, cast=int):
    m = RE_FIELD(key).search(line)
    if not m: return None
    v = m.group(1)
    try:    return cast(v, 0) if cast is int and v.startswith("0x") else cast(v)
    except Exception: return None

def follow(path):
    """Yield new lines appended to path, starting from current EOF."""
    f = open(path, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    while True:
        line = f.readline()
        if line:
            yield line
        else:
            yield None
            time.sleep(0.1)

def retry_once():
    print(f"[{now()}] miss -> Circle -> Cross (fresh WebContent)", flush=True)
    # circle backs the webview out to the guide menu (User's Guide focused);
    # it needs ~2s to animate in before cross reopens it. Too-short = no reload.
    time.sleep(1.5); press("circle")
    time.sleep(2.8); press("cross")

def answer_no():
    print(f"[{now()}] stall -> answering stop-loading with No (Left + Cross)", flush=True)
    press("left"); time.sleep(0.25); press("cross")

def summarize(label, done, records):
    loc  = sum(1 for a in records if a.located())
    hits = sum(1 for a in records if a.success())
    inc  = sum(1 for a in records if a.verdict and a.verdict.startswith("INCONCLUSIVE"))
    fds  = {}
    for a in records:
        if a.firstDup is not None: fds[a.firstDup] = fds.get(a.firstDup, 0) + 1
    n = len(records)
    print("\n" + "="*56)
    print(f"A/B SUMMARY  label={label}  attempts={n}")
    if n:
        print(f"  ready=1 (located) : {loc:3d} / {n}  = {100*loc/n:4.1f}%")
        print(f"  loader hits       : {hits:3d} / {n}  = {100*hits/n:4.1f}%")
        if loc:
            print(f"  located -> hit    : {hits:3d} / {loc}  = {100*hits/loc:4.1f}%")
        print(f"  CAL_BOUNDARY bails : {inc:3d} / {n}")
        print(f"  firstDup histogram: {dict(sorted(fds.items()))}")
    print("="*56, flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="run")
    ap.add_argument("--max", type=int, default=25, help="attempts to measure / max misses before giving up")
    ap.add_argument("--drive", action="store_true", help="take the pad and auto-retry (else observe only)")
    ap.add_argument("--no-open", action="store_true", help="guide already running; skip goto, Circle->Cross to start")
    ap.add_argument("--host-log", default=HOST_LOG)
    ap.add_argument("--attempt-timeout", type=float, default=90.0)
    ap.add_argument("--stall", type=float, default=25.0, help="no-beacon seconds before a stop-loading nudge (drive)")
    args = ap.parse_args()

    if loader_up():
        print(f"[{now()}] NOTE: :{PS5_PORT} already OPEN — a loader is already up. Nothing to measure.")
        return 0

    if args.drive:
        rc, out = nav("where")
        print(f"[{now()}] ps5nav where -> rc={rc}\n{out.strip()[:400]}")
        if rc != 0:
            print(f"[{now()}] pad/console not ready (Pi still booting?). Aborting drive.", file=sys.stderr)
            return 2
        if args.no_open:
            print(f"[{now()}] DRIVE (--no-open): guide already up; Circle->Cross to start a fresh attempt")
            retry_once()
        else:
            print(f"[{now()}] DRIVE MODE: opening User's Guide for a fresh page...")
            nav("goto", "guide-open", timeout=180)

    print(f"[{now()}] {'DRIVE' if args.drive else 'OBSERVE'} label={args.label} max={args.max} "
          f"log={args.host_log}", flush=True)

    records, cur = [], None
    last_beacon = time.time()
    deadline = time.time() + args.attempt_timeout
    gen = follow(args.host_log)
    try:
        while True:
            line = next(gen)
            if line is None:
                # idle tick
                if cur is not None and args.drive:
                    if time.time() - last_beacon > args.stall:
                        answer_no(); last_beacon = time.time()
                    if time.time() > deadline:
                        print(f"[{now()}] attempt timed out; forcing retry", flush=True)
                        if cur and cur.verdict is None:
                            cur.verdict = "TIMEOUT"; records.append(cur)
                        cur = None
                        if len(records) >= args.max: break
                        retry_once(); deadline = time.time() + args.attempt_timeout
                continue

            if RE_BOOT.search(line) or (RE_A.search(line) and cur is None):
                cur = Attempt(); last_beacon = time.time()
                deadline = time.time() + args.attempt_timeout
            if cur is None:
                cur = Attempt()  # catch mid-stream start
            last_beacon = time.time()

            m = RE_A.search(line)
            if m: cur.pid = int(m.group(1))
            m = RE_B.search(line)
            if m: cur.firstDup = int(m.group(1))
            if RE_F.search(line):
                cur.ready = field(line, "ready"); cur.p24 = field(line, "p24")
                cur.tbB = field(line, "tbB");     cur.hit = field(line, "hit")
            if RE_G.search(line):
                cur.elfOk = field(line, "elfOk") or 0
                cur.rootFinal = field(line, "rootFinal") or 0

            mv = RE_VERDICT.search(line)
            if mv:
                cur.verdict = mv.group(1)
                cur.loader = loader_up()
                records.append(cur)
                tag = "LOADER!" if cur.success() else ("ready=1" if cur.located() else "ready=0")
                print(f"[{now()}] #{len(records):2d} pid={cur.pid} fd={cur.firstDup} "
                      f"{tag} p24={cur.p24} tbB={cur.tbB} hit={cur.hit} verdict={cur.verdict}", flush=True)
                if cur.success():
                    print(f"[{now()}] *** LOADER UP (:{PS5_PORT}) — stopping, preserving the win ***", flush=True)
                    summarize(args.label, True, records); return 0
                if len(records) >= args.max:
                    print(f"[{now()}] reached max={args.max}", flush=True)
                    break
                cur = None
                if args.drive:
                    retry_once()
                deadline = time.time() + args.attempt_timeout
    except KeyboardInterrupt:
        print(f"\n[{now()}] interrupted", flush=True)
    summarize(args.label, False, records)
    return 0

if __name__ == "__main__":
    sys.exit(main())

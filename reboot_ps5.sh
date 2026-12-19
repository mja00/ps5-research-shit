#!/usr/bin/env bash
# Reboot the PS5 via the control-center power menu, with safety verification.
# Sequence: PS -> down (into dock) -> left (menu wraps to Power) -> cross
#           -> down to Restart -> cross. Verifies focus before each commit so it
#           can never land on "Turn Off PS5" (which leaves the console unreachable).
set -u
P=~/.local/share/ps5ocr/venv/bin/ps5nav
CAP=http://192.168.48.52:8090/snapshot.jpg
PAD=pi-zero-w.local

press() { timeout 10 "$P" press "$@" >/dev/null 2>&1; }
focus() { timeout 12 "$P" where 2>&1 | grep -oE "focus '[^']*'" | head -1 | sed "s/focus '//;s/'//"; }

echo "[reboot] opening control center..."
press ps;      sleep 2
press down;    sleep 1          # drop focus into the dock
press left;    sleep 1          # dock wraps: leftmost -> Power (rightmost)

f=$(focus); echo "[reboot] dock focus: '$f'"
if ! echo "$f" | grep -qi "Power"; then
  echo "[reboot] ABORT: expected 'Power' focus, got '$f'. Not touching power menu."
  exit 1
fi

press cross;   sleep 2          # open the power submenu (Rest / Turn Off / Restart)

# Walk down to 'Restart PS5', verifying focus; never press cross on anything else.
for i in 1 2 3; do
  f=$(focus); echo "[reboot] submenu focus: '$f'"
  if echo "$f" | grep -qi "Restart"; then
    echo "[reboot] Restart PS5 focused -> confirming."
    press cross
    echo "[reboot] restart issued. monitoring for down+up cycle..."
    down=0
    for t in $(seq 1 40); do
      curl -s --max-time 5 "$CAP" -o /tmp/reboot_mon.jpg 2>/dev/null
      b=$(python3 -c "from PIL import Image; import statistics; im=Image.open('/tmp/reboot_mon.jpg').convert('L'); print(round(statistics.mean(list(im.getdata())),1))" 2>/dev/null || echo 0)
      bi=${b%.*}
      [ "${bi:-0}" -lt 6 ] 2>/dev/null && down=1
      pad=$(timeout 3 ssh -o ConnectTimeout=2 "$PAD" 'systemctl is-active ps5padd 2>/dev/null' 2>/dev/null)
      echo "  t$t: brightness=$b down=$down pad=$pad"
      if [ "$down" = "1" ] && [ "${bi:-0}" -gt 18 ] 2>/dev/null && [ "$pad" = "active" ]; then
        echo "[reboot] REBOOTED + PAD UP."
        exit 0
      fi
      sleep 7
    done
    echo "[reboot] reboot issued but did not observe full down+up+pad cycle in time."
    exit 2
  fi
  press down; sleep 1
done

echo "[reboot] ABORT: never saw 'Restart PS5' focus in the submenu."
exit 1

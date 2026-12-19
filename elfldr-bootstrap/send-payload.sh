#!/usr/bin/env bash
# Push an ELF to the PS5 elfldr daemon (default :9021).
#
#   send-payload.sh [-i IP] [-p PORT] [-w WAIT_SECS] [-c] FILE.elf
#
#   -i  console IP            (env PS5_IP,   default 192.168.48.93)
#   -p  elfldr port           (env PS5_PORT, default 9021)
#   -w  keep retrying for this many seconds (default 60)
#   -c  readiness check only: wait for the port to open, send nothing
#
# Exit: 0 ok, 1 usage/file error, 2 port never opened / send never succeeded.
#
# The send itself is the readiness check: a closed port refuses instantly and
# we retry every 2s. A separate probe connection is avoided on purpose, because
# it would hand elfldr an empty (zero byte) "ELF" before the real one.
set -u

IP="${PS5_IP:-192.168.48.93}"
PORT="${PS5_PORT:-9021}"
WAIT=60
CHECK_ONLY=0

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

while getopts "i:p:w:ch" opt; do
  case "$opt" in
    i) IP="$OPTARG" ;;
    p) PORT="$OPTARG" ;;
    w) WAIT="$OPTARG" ;;
    c) CHECK_ONLY=1 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
FILE="${1:-}"

if [ "$CHECK_ONLY" -eq 0 ]; then
  [ -n "$FILE" ] || usage
  [ -f "$FILE" ] || { echo "no such file: $FILE" >&2; exit 1; }
fi

# OpenBSD nc needs -N to half-close after stdin EOF (elfldr reads to EOF before
# launching); ncat spells it --send-only. -w bounds connect and idle time.
nc_send() {
  if nc -h 2>&1 | grep -q -- '-N'; then
    nc -N -w 30 "$IP" "$PORT" < "$FILE"
  else
    nc --send-only -w 30 "$IP" "$PORT" < "$FILE"
  fi
}

# Connect-and-close; only used by -c.
port_open() {
  nc -z -w 2 "$IP" "$PORT" 2>/dev/null
}

deadline=$((SECONDS + WAIT))
attempt=0

if [ "$CHECK_ONLY" -eq 1 ]; then
  while ! port_open; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "$IP:$PORT closed" >&2
      exit 2
    fi
    sleep 1
  done
  echo "$IP:$PORT open"
  exit 0
fi

SIZE=$(stat -c %s "$FILE")
while :; do
  attempt=$((attempt + 1))
  echo "[try $attempt] sending $FILE ($SIZE bytes) to $IP:$PORT"
  nc_send
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "sent"
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "gave up after ${WAIT}s (last nc exit $rc)" >&2
    exit 2
  fi
  echo "  nc exit $rc, retrying in 2s" >&2
  sleep 2
done

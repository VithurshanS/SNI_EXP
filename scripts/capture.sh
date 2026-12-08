#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <exp_name> <client|server> [iface=any] [port=8443]" >&2
  exit 2
fi

EXP_NAME="$1"
SIDE="$2"
IFACE="${3:-any}"
PORT="${4:-8443}"

mkdir -p captures
OUT="captures/${EXP_NAME}_${SIDE}.pcapng"

echo "Starting tcpdump on interface=${IFACE}, port=${PORT} -> ${OUT}"
echo "Press Ctrl+C to stop capture."
exec sudo tcpdump -i "$IFACE" -s 0 -w "$OUT" "(tcp port ${PORT} or udp port ${PORT})"

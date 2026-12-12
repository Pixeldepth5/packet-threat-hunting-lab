#!/usr/bin/env bash
# Capture the lab traffic. Usage: ./run_lab.sh [output-folder]
# Uses dumpcap directly so no root is needed once Wireshark's ChmodBPF
# (macOS) or the wireshark group (Linux) is set up.
set -euo pipefail
cd "$(dirname "$0")"
out="${1:-captures}"
mkdir -p "$out"
export PATH="$PATH:/Applications/Wireshark.app/Contents/MacOS"
case "$(uname)" in Darwin) iface=lo0 ;; *) iface=lo ;; esac

# Only the lab's own ports, so other localhost traffic never gets recorded.
filter="host 127.0.0.1 and (tcp portrange 18000-18119 or tcp port 18443 or udp port 15300)"

for mode in baseline attack; do
  echo "== capturing $mode"
  dumpcap -q -P -i "$iface" -f "$filter" -w "$out/$mode.pcap" 2>/dev/null &
  capture=$!
  trap 'kill "$capture" 2>/dev/null || true' EXIT
  sleep 2
  python3 lab/traffic_lab.py "$mode" --truth "$out/$mode.truth.json"
  sleep 1
  kill -INT "$capture"
  wait "$capture" || true
  trap - EXIT
done
ls -lh "$out"

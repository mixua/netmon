#!/bin/bash
# Host-side (root): copy new AP-STA-CONNECTED/DISCONNECTED journal lines to a file the netmon container reads.
# Line format: <unix_ts> <iface> <CONNECTED|DISCONNECTED> <MAC>
set -euo pipefail
DIR=/var/lib/netmon
OUT=$DIR/ap_events.log
CUR=$DIR/apjournal.cursor
MAX=20000
umask 027

since=()
[ -f "$CUR" ] || since=(--since=-1h) # first run: no cursor yet
journalctl -t wpa_supplicant -t hostapd -o short-unix --no-pager -q --cursor-file="$CUR" "${since[@]}" |
  awk '{ for (i = 2; i < NF; i++) if ($i ~ /^AP-STA-(CONNECTED|DISCONNECTED)$/) {
           ifc = $(i - 1); sub(/:$/, "", ifc)
           printf "%d %s %s %s\n", $1, ifc, ($i ~ /DIS/ ? "DISCONNECTED" : "CONNECTED"), toupper($(i + 1)); next } }' >>"$OUT"

# trim in 5000-line steps so the reader's byte offset is always past the new end of file
if [ "$(wc -l <"$OUT")" -gt $((MAX + 5000)) ]; then
  tail -n "$MAX" "$OUT" >"$OUT.tmp" && mv "$OUT.tmp" "$OUT"
fi
chown --reference="$DIR" "$OUT"
chmod 0640 "$OUT"

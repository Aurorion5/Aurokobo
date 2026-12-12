#!/bin/bash
# Usage: bash scripts/capture-slice.sh <slice-name>
# Marks the start, waits while you act in the browser, then saves the Juice Shop
# log lines and the Wazuh alerts from that window. A raw copy goes to
# evidence/raw/ (never committed). The copy in evidence/ has public IPs and the
# Codespace host name replaced.
set -u
NAME="${1:?Give the slice a name, e.g. s1-failed-logins}"
MANAGER="single-node-wazuh.manager-1"
SENSOR="single-node-juiceshop-sensor-1"
LOG="/var/log/juiceshop/access.log.*"
ALERTS="/var/ossec/logs/alerts/alerts.json"
RAW="evidence/raw/EV-A-${NAME}.txt"
OUT="evidence/EV-A-${NAME}.txt"
MAP="evidence/raw/ip-map.txt"
mkdir -p evidence/raw
touch "$MAP"

logcount()   { docker exec "$SENSOR" sh -c "cat $LOG | wc -l" | tr -d ' '; }
alertcount() { docker exec "$MANAGER" sh -c "wc -l < $ALERTS" | tr -d ' '; }

# Replace public IPv4 addresses with 198.51.100.x (same address, same label
# every time) and the Codespace host with CODESPACE-HOST.
sanitise() {
  awk -v MAP="$MAP" '
    function priv(ip) { return ip ~ /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/ }
    BEGIN { while ((getline l < MAP) > 0) { split(l, p, " "); map[p[1]] = p[2]; n++ } close(MAP) }
    { out = ""; s = $0
      while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
        ip = substr(s, RSTART, RLENGTH)
        before = (RSTART > 1) ? substr(s, RSTART - 1, 1) : ""
        if (!priv(ip) && before != "/") {
          if (!(ip in map)) { map[ip] = "198.51.100." (10 + n); n++; print ip, map[ip] >> MAP }
          ip = map[ip]
        }
        out = out substr(s, 1, RSTART - 1) ip
        s = substr(s, RSTART + RLENGTH)
      }
      print out s }' | sed -E 's#[a-z0-9-]+-3000\.app\.github\.dev#CODESPACE-HOST#g'
}

L0=$(logcount); A0=$(alertcount); T0=$(date -u +%FT%TZ)
echo "Slice '$NAME' started at $T0."
echo "Do the actions in the browser now. Press Enter here when you have finished."
read -r _
echo "Waiting 20 seconds for the alerts to arrive..."
sleep 20
L1=$(logcount); A1=$(alertcount); T1=$(date -u +%FT%TZ)

{
  echo "# Slice: $NAME"
  echo "# Window: $T0 to $T1 (UTC)"
  echo "# Class O for what the log and Wazuh recorded. The story around it is S."
  echo
  echo "## Juice Shop access log lines in this window"
  docker exec "$SENSOR" sh -c "cat $LOG" | sed -n "$((L0+1)),${L1}p"
  echo
  echo "## Wazuh alerts from agent juiceshop-sensor (time, level, rule, description)"
  docker exec "$MANAGER" sh -c "cat $ALERTS" | sed -n "$((A0+1)),${A1}p" \
    | grep '"name":"juiceshop-sensor"' | grep -v '"groups":\["sca"\]' \
    | sed -E 's/.*"timestamp":"([^"]*)".*"rule":\{"level":([0-9]+),"description":"([^"]*)","id":"([0-9]+)".*/\1  L\2  rule \4  \3/'
} > "$RAW"

sanitise < "$RAW" > "$OUT"
cat "$OUT"
echo
echo "Saved: $OUT (sanitised). Raw copy stays in evidence/raw/ and is not committed."
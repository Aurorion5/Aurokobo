#!/usr/bin/env bash
# Makes the Juice Shop sensor agent read Juice Shop's access log.
# Safe to run more than once.
set -euo pipefail

SENSOR="single-node-juiceshop-sensor-1"
CONF="/var/ossec/etc/ossec.conf"

if docker exec "$SENSOR" grep -q "/var/log/juiceshop" "$CONF"; then
  echo "Sensor already collects the Juice Shop log."
else
  docker exec -i "$SENSOR" sh -c "cat >> $CONF" <<'BLOCK'

<ossec_config>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/juiceshop/access.log.*</location>
  </localfile>
</ossec_config>
BLOCK
  docker restart "$SENSOR" >/dev/null
  echo "Added the log source and restarted the sensor."
fi
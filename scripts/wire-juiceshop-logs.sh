#!/bin/bash
# Adds the Juice Shop access log to the sensor agent's config.
# Safe to run more than once.
set -u
MANAGER="single-node-wazuh.manager-1"
SENSOR="single-node-juiceshop-sensor-1"
CONF="/var/ossec/etc/ossec.conf"

echo "Waiting for the sensor to enrol with the manager (first boot can take a few minutes)..."
ready=no
for i in $(seq 1 90); do
  if docker exec "$MANAGER" /var/ossec/bin/agent_control -l 2>/dev/null | grep -q "juiceshop-sensor.*Active"; then
    ready=yes
    break
  fi
  sleep 3
done
if [ "$ready" != "yes" ]; then
  echo "Sensor did not become Active in time. Run this script again later."
  exit 1
fi

if docker exec "$SENSOR" grep -q "/var/log/juiceshop" "$CONF"; then
  echo "Sensor is already collecting the Juice Shop log."
else
  docker exec -i "$SENSOR" sh -c "cat >> $CONF" <<'BLOCK'

<ossec_config>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/juiceshop/access.log.*</location>
  </localfile>
</ossec_config>
BLOCK
  docker restart "$SENSOR" > /dev/null
  echo "Added the log source and restarted the sensor."
fi
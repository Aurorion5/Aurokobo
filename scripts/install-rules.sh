#!/bin/bash
# Installs the AuroKobo custom rules into the Wazuh manager, checks them, and
# reloads Wazuh's services so live traffic uses them. Safe to run again.
set -u
MANAGER="single-node-wazuh.manager-1"
SRC="$(dirname "$0")/../overrides/local_rules.xml"
RULES="/var/ossec/etc/rules/local_rules.xml"
docker cp "$SRC" "$MANAGER:$RULES"
docker exec "$MANAGER" chown root:wazuh "$RULES"
docker exec "$MANAGER" chmod 660 "$RULES"
echo "Checking that the rules load without errors..."
if ! docker exec "$MANAGER" /var/ossec/bin/wazuh-analysisd -t; then
  echo "Rule check FAILED. Fix overrides/local_rules.xml and run again."
  exit 1
fi
echo "Rules OK. Reloading Wazuh services in the manager..."
docker exec "$MANAGER" /var/ossec/bin/wazuh-control restart > /dev/null 2>&1
echo "Waiting for the sensor to reconnect..."
for i in $(seq 1 60); do
  if docker exec "$MANAGER" /var/ossec/bin/agent_control -l 2>/dev/null | grep -q "juiceshop-sensor.*Active"; then
    echo "Sensor is Active. Rules are live."
    exit 0
  fi
  sleep 3
done
echo "Sensor did not reconnect in time. Check: docker exec $MANAGER /var/ossec/bin/agent_control -l"
exit 1
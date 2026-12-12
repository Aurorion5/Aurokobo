#!/bin/bash
# Installs the AuroKobo custom rules into the Wazuh manager and checks them.
set -u
MANAGER="single-node-wazuh.manager-1"
SRC="$(dirname "$0")/../overrides/local_rules.xml"
RULES="/var/ossec/etc/rules/local_rules.xml"
docker cp "$SRC" "$MANAGER:$RULES"
docker exec "$MANAGER" chown root:wazuh "$RULES"
docker exec "$MANAGER" chmod 660 "$RULES"
echo "Checking that the rules load without errors..."
if docker exec "$MANAGER" /var/ossec/bin/wazuh-analysisd -t; then
  echo "Rules OK."
else
  echo "Rule check FAILED. Fix overrides/local_rules.xml and run again."
  exit 1
fi
#!/usr/bin/env bash
# Shows whether Juice Shop log lines reach the Wazuh manager.
M="single-node-wazuh.manager-1"
date -u
echo "--- waiting for the sensor to enrol"
for i in $(seq 1 30); do
  docker exec "$M" /var/ossec/bin/agent_control -l | grep -q "juiceshop-sensor.*Active" && break
  sleep 3
done
echo "--- agents"
docker exec "$M" /var/ossec/bin/agent_control -l
echo "--- sending 6 failed logins"
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "%{http_code} " -X POST -H "Content-Type: application/json" \
    -d '{"email":"nobody@aurokobo.test","password":"wrong"}' http://localhost:3000/rest/user/login
done
echo
sleep 30
echo "--- events the manager received from the Juice Shop log (archives)"
docker exec "$M" sh -c 'grep -c "/var/log/juiceshop" /var/ossec/logs/archives/archives.*'
echo "--- latest alerts from the Juice Shop log"
docker exec "$M" sh -c 'grep "/var/log/juiceshop" /var/ossec/logs/alerts/alerts.json | tail -3' | cut -c1-400
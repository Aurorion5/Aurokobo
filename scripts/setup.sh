#!/usr/bin/env bash
set -euo pipefail

# Pinned to the latest stable Wazuh release as of this scaffold.
# Do NOT point this at "main" - main tracks the 5.0 beta line, which
# has a different architecture (no Filebeat, clustering-by-default).
# Check for a newer stable tag yourself occasionally:
# https://github.com/wazuh/wazuh-docker/releases
WAZUH_TAG="v4.14.7"
WAZUH_DIR="wazuh-docker"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGER="single-node-wazuh.manager-1"

echo "==> [1/8] Kernel tuning required by the Wazuh indexer (OpenSearch)"
sudo sysctl -w vm.max_map_count=262144

echo "==> [2/8] Fetching official Wazuh docker-compose stack (pinned to $WAZUH_TAG)"
cd "$REPO_ROOT"
if [ ! -d "$WAZUH_DIR" ]; then
  git clone --branch "$WAZUH_TAG" --depth 1 https://github.com/wazuh/wazuh-docker.git "$WAZUH_DIR"
else
  echo "    $WAZUH_DIR already exists, skipping clone"
fi

echo "==> [3/8] Adding target-node (agent) service via compose override"
cp "$REPO_ROOT/overrides/docker-compose.override.yml" \
   "$REPO_ROOT/$WAZUH_DIR/single-node/docker-compose.override.yml"

cd "$REPO_ROOT/$WAZUH_DIR/single-node"

echo "==> [4/8] Rotating default credentials BEFORE first boot"

if [ -z "${WAZUH_ADMIN_PASSWORD:-}" ]; then
  echo "    WARNING: WAZUH_ADMIN_PASSWORD Codespaces secret not set."
  echo "    Leaving default credentials in place. See PERSISTENCE.md."
else
  # Generate the hash fresh, right now, from the secret 
  NEW_HASH="$(docker run --rm wazuh/wazuh-indexer:4.14.7 bash \
    /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh \
    -p "$WAZUH_ADMIN_PASSWORD" | tail -1)"
  # Match by YAML position (admin block down to kibanaserver block)
  # rather than the old hash's exact text, since we can't rely on
  # the default hash staying identical across Wazuh versions.
  sed -i "/^admin:/,/^kibanaserver:/ s|hash: \".*\"|hash: \"${NEW_HASH}\"|" \
    config/wazuh_indexer/internal_users.yml
  # docker-compose.yml references the same password in plaintext for
  # other services talking to the indexer. "SecretPassword" is
  # Wazuh's documented, stable default - safe to match on literally.
  sed -i "s/SecretPassword/${WAZUH_ADMIN_PASSWORD}/g" docker-compose.yml
fi

echo "==> [5/8] Enabling full telemetry capture BEFORE first boot"
# Same reasoning as the password
CONF="config/wazuh_cluster/wazuh_manager.conf"
sed -i '/<logall>/d; /<logall_json>/d' "$CONF"
sed -i '0,/<global>/{s|<global>|<global>\n    <logall>yes</logall>\n    <logall_json>yes</logall_json>|}' "$CONF"

echo "==> [6/8] Generating indexer TLS certificates (one-time, required before first boot)"
docker compose -f generate-indexer-certs.yml run --rm generator

echo "==> [7/8] Starting the Wazuh stack (manager, indexer, dashboard, target agent)"
docker compose up -d

echo "==> [8/8] Starting the archives shipper"
echo "    Works around a known upstream Filebeat bug in v4.14.x - see"
echo "    PART1-STEPS.md for the full story. It's normal for this to"
echo "    log a few connection errors for the first minute while the"
echo "    indexer finishes starting - it retries automatically as new"
echo "    events come in, no action needed."
if [ -n "${WAZUH_ADMIN_PASSWORD:-}" ]; then
  docker exec -i "$MANAGER" bash -c 'cat > /tmp/ship-archives.sh' << 'SHIPEOF'
#!/bin/bash
PASSWORD="$1"
tail -F /var/ossec/logs/archives/archives.json | while IFS= read -r line; do
  curl -s -k -u "admin:${PASSWORD}" -X POST "https://wazuh.indexer:9200/wazuh-archives-manual/_doc" \
    -H "Content-Type: application/json" \
    -d "$line" >> /tmp/ship-archives.log 2>&1
done
SHIPEOF
  docker exec "$MANAGER" chmod +x /tmp/ship-archives.sh
  docker exec -d "$MANAGER" /tmp/ship-archives.sh "$WAZUH_ADMIN_PASSWORD"
else
  echo "    Skipping - WAZUH_ADMIN_PASSWORD secret not set. See PERSISTENCE.md"
fi
echo "==> Wiring the Juice Shop log into the sensor agent"
bash "$REPO_ROOT/scripts/wire-juiceshop-logs.sh"
echo "==> Installing the AuroKobo detection rules"
bash "$REPO_ROOT/scripts/install-rules.sh"
cat <<'EOF'

==================================================================
Wazuh stack is starting. First boot can take 2-4 minutes.

Check status:
  cd wazuh-docker/single-node && docker compose ps

If WAZUH_ADMIN_PASSWORD was set as a Codespaces secret, your login
is admin / (your chosen password) - not the default. If it wasn't
set, see PERSISTENCE.md.

Verify the target agent connected:
  Dashboard -> Agents management -> should show "target-node" active

Verify archives (both the manager's own log and the shipped index):
  docker exec single-node-wazuh.manager-1 tail -f /var/ossec/logs/archives/archives.json
  docker exec single-node-wazuh.manager-1 curl -s -k -u admin:$WAZUH_ADMIN_PASSWORD \
    "https://wazuh.indexer:9200/wazuh-archives-manual/_count"

Reminder: the shipper is a background process, not a supervised
service. Containers survive a paused/resumed Codespace on their own;
the shipper does not. If archives-manual stops growing after
resuming an idle Codespace, restart it:
  docker exec -d single-node-wazuh.manager-1 /tmp/ship-archives.sh "$WAZUH_ADMIN_PASSWORD"

Troubleshooting:
  - Dashboard unhealthy after 5+ min: docker compose logs wazuh.indexer
  - Cert errors: rerun the generator command from step 6 above
  - Memory pressure: docker stats (watch for OOM kills)
==================================================================
EOF

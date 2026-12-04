# SOC Lab: Wazuh SIEM in GitHub Codespaces

A from-scratch Wazuh manager + indexer + dashboard deployment, built and
torn down on demand in a free Codespace. No cloud provider, no card.

## What's actually vendored vs. what's yours

- `wazuh-docker/` is cloned fresh from the official repo on every Codespace
  build (pinned to `v4.14.7`) and is **not** committed to this repo - see
  `.gitignore`. That's Wazuh's code, not yours.
- `.devcontainer/`, `scripts/`, `overrides/` are yours. This is what you're
  actually demonstrating: the deployment automation, the network design,
  and (as you add them) custom detection rules.

## First-time setup

1. Push this repo to GitHub.
2. On GitHub, go to **Code -> Codespaces -> Create codespace on main**.
3. Wait for `postCreateCommand` to finish (3-5 minutes: clone, cert
   generation, first boot). Watch the terminal output.
4. Open the **Ports** tab, click the globe icon next to port `443`.
5. Log in with `admin` / `SecretPassword`. **Change this password
   immediately** - go to Dashboard -> Security -> Internal users.
6. Confirm the target agent connected: **Agents management** should show
   `target-node` as active. If it's not there yet, give it another minute
   and refresh.

## Verifying it's actually working (not just "up")

Don't stop at "the dashboard loaded." Generate a real event and confirm it
shows up as an alert:

```bash
# from inside the Codespace terminal, exec into the target agent
docker exec -it wazuh-docker-single-node-wazuh.agent-1 bash
# trigger something Wazuh's default ruleset will catch, e.g. a failed su:
su nonexistentuser
exit
```

Then check the dashboard's **Threat Hunting** view for the corresponding
alert. If you see it, the full pipeline - agent to manager to indexer to
dashboard - is genuinely working, not just running.

## Before you delete the Codespace

Indexer data (alerts, logs) lives inside the Codespace's Docker volumes and
is **gone** when the Codespace is deleted - only what's git-committed
survives. Before tearing down:

- Screenshot any dashboard views/alerts you want as portfolio evidence.
- If you've written custom detection rules, copy them out of the running
  container into this repo before deleting (ask me to wire up an automated
  copy step once you're actively iterating on rules - it depends on the
  exact mount path in the cloned repo's `docker-compose.yml`, worth
  checking once you're at that stage rather than guessing now).
- Commit and push anything you've changed in `overrides/` or `scripts/`.

## Rebuilding

Just recreate the Codespace from this same repo - `setup.sh` runs the
whole pipeline again from a clean slate, pinned to the same Wazuh version.

## Troubleshooting

| Symptom | Check |
|---|---|
| Dashboard unhealthy after 5+ min | `docker compose logs wazuh.indexer` inside `wazuh-docker/single-node/` |
| Cert-related errors on boot | Re-run the generator: `docker compose -f generate-indexer-certs.yml run --rm generator` |
| Containers getting killed / high memory | `docker stats` - watch for OOM; see resource notes below |
| Target agent never shows as active | `docker compose logs wazuh.agent`, confirm it resolved `wazuh.manager` |

## Resource notes (why this fits in an 8GB Codespace)

- Wazuh manager image: ~1-1.5GB
- Wazuh indexer (OpenSearch-based): ~1.2-1.5GB
- Wazuh dashboard: ~1-1.3GB
- Wazuh agent: a few hundred MB

~4-5GB of images total, well inside the 32GB Codespace disk. RAM is the
tighter constraint - if you see OOM kills in `docker stats`, the indexer's
JVM heap is the first place to look (`OPENSEARCH_JAVA_OPTS` in the cloned
`docker-compose.yml`).

## What this is / isn't

This proves you can stand up, configure, and troubleshoot a working Wazuh
SIEM pipeline. It is a Codespace, not production infrastructure - see the
project write-up for the distinction between "environment where you build
and validate the skill" and "where an org would actually host this
(a persistent VPS, not an ephemeral dev container)."

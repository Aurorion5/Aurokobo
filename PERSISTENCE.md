# Note: One Secret Required

`setup.sh` reads a Codespaces secret called `WAZUH_ADMIN_PASSWORD` and
uses it to rotate the default password and generate its hash fresh on
every build — nothing about the password, hashed or not, is ever
stored in this repo.

Reminder: the archives shipper is a background process, not a
supervised one. It survives a paused/resumed Codespace only if the
main containers stayed up; after a full rebuild it starts fresh
automatically. If `wazuh-archives-manual`'s count stops growing after
resuming an idle Codespace, restart it by hand:

```bash
docker exec -d single-node-wazuh.manager-1 /tmp/ship-archives.sh "$WAZUH_ADMIN_PASSWORD"
```

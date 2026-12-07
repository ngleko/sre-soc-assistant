# Rendered by lab/scripts/bootstrap.sh into internal_users.yml (git-ignored).
# Upstream demo users (kibanaro, logstash, readall, snapshotrestore) were removed.
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "__ADMIN_HASH__"
  reserved: true
  backend_roles:
  - "admin"
  description: "Lab administrator"
kibanaserver:
  hash: "__KIBANASERVER_HASH__"
  reserved: true
  description: "Wazuh dashboard service account"

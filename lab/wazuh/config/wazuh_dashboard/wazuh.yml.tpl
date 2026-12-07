# Rendered by lab/scripts/bootstrap.sh into wazuh.yml (git-ignored).
# Keep the host id 1513629884013: the dashboard's entrypoint appends a second `hosts:` block
# (and breaks the YAML) when it does not find this exact id.
hosts:
  - 1513629884013:
      url: https://wazuh.manager
      port: 55000
      username: wazuh-wui
      password: "__API_PASSWORD__"
      run_as: true

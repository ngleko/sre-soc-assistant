# The stock Wazuh agent plus what the SOC assistant's lab executor needs: iptables to block an
# address, jq to read the active-response request, and the soc-firewall script.
FROM wazuh/wazuh-agent:4.14.11
RUN dnf install -y --setopt=install_weak_deps=False iptables-nft jq && dnf clean all
COPY --chown=root:wazuh --chmod=0750 soc-firewall /var/ossec/active-response/bin/soc-firewall

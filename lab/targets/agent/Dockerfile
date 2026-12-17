# The stock Wazuh agent plus what the SOC assistant's executor needs on a Linux agent: the
# soc-response active response and its tools (iptables, jq, usermod, ps, tar), and the lab's
# local account "deploy" (uid 1000), the one the recorded attack takes over.
FROM wazuh/wazuh-agent:4.14.11
RUN dnf install -y --setopt=install_weak_deps=False \
      iptables-nft jq shadow-utils procps-ng tar gzip findutils \
    && dnf clean all \
    && (id deploy >/dev/null 2>&1 || useradd -M -u 1000 -s /bin/bash deploy)
COPY --chown=root:wazuh --chmod=0750 soc-response /var/ossec/active-response/bin/soc-response
# The log must exist before the agent starts: a file that appears later is opened at its end, and
# the first action's report (written as the file is created) would never reach the manager.
RUN install -o root -g wazuh -m 0660 /dev/null /var/ossec/logs/soc-response.log

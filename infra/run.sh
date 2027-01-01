#!/bin/bash
set -euo pipefail
cd /var/ossec
cp -a data_tmp/exclusion/var/ossec/. .
chown -R wazuh:wazuh etc/lists
install -o root -g wazuh -m 0640 /lab/soc.xml etc/rules/soc.xml
bin/wazuh-db
bin/wazuh-analysisd -t
bin/wazuh-analysisd
for i in {1..30}; do
  if test -S queue/sockets/logtest; then break; fi
  sleep 0.25
done
bin/wazuh-logtest < /lab/events.ndjson
if grep -E 'ERROR:|CRITICAL:' logs/ossec.log >&2; then exit 1; fi

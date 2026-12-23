#!/bin/sh
# Runs the whole lab scenario against a Cortex lab, then checks the security event log.
# Usage: run.sh LAB_NAME BASE_URL, from a shell where cortex-lab and jahia-provisioning are on the
# PATH (cd ~/cortex && mise exec -- sh .../tests/lab/run.sh siem http://localhost:8500).
# The lab must mount .lab/ at /opt/cortex-provisioning (JAHIA_PROVISIONING_DIR) and run the module.
set -eu
lab=${1:?usage: run.sh LAB_NAME BASE_URL}
url=${2:?usage: run.sh LAB_NAME BASE_URL}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
sh "$here/prepare.sh"
# A first cleanup removes what an earlier run that failed left.
jahia-provisioning apply "$root/.lab/scenario-cleanup.yaml" --lab "$lab"
jahia-provisioning apply "$root/.lab/scenario-admin.yaml" --lab "$lab"
sh "$here/scenario-http.sh" "$url"
jahia-provisioning apply "$root/.lab/scenario-cleanup.yaml" --lab "$lab"
sleep 2
cortex-lab exec --name "$lab" --service jahia -- cat /var/log/jahia/security-events.log \
    | python3 "$here/verify.py" "$root/.lab"

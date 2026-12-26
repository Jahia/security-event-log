#!/bin/sh
# Runs the cluster scenario against a Cortex lab of the configuration jahia/cluster.
# Usage: cluster-run.sh LAB_NAME PROCESSING_URL BROWSING_URL BALANCER_URL, from a shell where
# cortex-lab and jahia-provisioning are on the PATH. Run tests/lab/prepare.sh before the lab starts:
# each node must mount .lab/ at /opt/cortex-provisioning (JAHIA_PROVISIONING_DIR).
set -eu
usage='usage: cluster-run.sh LAB_NAME PROCESSING_URL BROWSING_URL BALANCER_URL'
lab=${1:?$usage}
processing=${2:?$usage}
browsing=${3:?$usage}
balancer=${4:?$usage}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# The manifest installs app-shell 4.1.0 and the module, then creates the test user.
jahia-provisioning apply "$root/.lab/cluster-setup.yaml" --lab "$lab"
# The cleanup removes the test user, also when the check fails or when a signal stops the script.
trap 'jahia-provisioning apply "$root/.lab/cluster-cleanup.yaml" --lab "$lab"' EXIT
trap 'exit 130' INT TERM
python3 -B "$here/cluster_check.py" "$lab" "$root/.lab" "$processing" "$browsing" "$balancer"

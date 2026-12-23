#!/bin/sh
# Assembles .lab/, the folder that a lab mounts at /opt/cortex-provisioning: the scenario scripts,
# their manifests, and two new random values for the test user: its secret, and a wrong one for the
# failed logins. Jahia runs as another user in the container, so every file is readable by all.
# The test user exists only in the lab and only during the test. Git ignores .lab/.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
lab="$root/.lab"
mkdir -p "$lab"
cp "$root"/tests/lab/*.groovy "$root"/tests/lab/*.yaml "$lab"/
random_value() {
    printf '%sx1' "$(head -c 18 /dev/urandom | base64 | tr '+/' 'Aa')"
}
random_value > "$lab/password.txt"
random_value > "$lab/wrong-password.txt"
chmod 755 "$lab"
chmod 644 "$lab"/*
echo "prepared $lab"

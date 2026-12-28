#!/bin/bash
source ./set-env.sh

if [[ -e ../target ]]; then
  # A JAR of an older version would be installed beside the new one, and Jahia would start both.
  mkdir -p ./artifacts
  rm -f ./artifacts/security-event-log-*.jar
  cp ../target/security-event-log-*-SNAPSHOT.jar ./artifacts/
fi

version=$(node -p "require('./package.json').devDependencies['@jahia/cypress']")
echo Using @jahia/cypress@$version...
npx --yes --package @jahia/cypress@$version ci.build

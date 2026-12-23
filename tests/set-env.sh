#!/bin/bash
# Exports the values of the tests: the ones of .env when it exists, or else the ones of .env.example.
# Without a file, the script exports nothing. A bare "export" would print the whole environment,
# and the Jahia license with it.

for values in .env .env.example; do
  if [[ -f ${values} ]]; then
    source "${values}"
    export $(sed 's/=.*//g' "${values}" | xargs)
    break
  fi
done

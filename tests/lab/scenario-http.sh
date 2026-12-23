#!/bin/sh
# The HTTP part of the lab scenario: logins, a logout and refused calls, as the test user that
# scenario-admin.groovy creates. Usage: scenario-http.sh BASE_URL
# The script reads each credential from a file of .lab/ and never puts one on a command line.
set -eu
url=${1:?usage: scenario-http.sh BASE_URL}
root=$(cd "$(dirname "$0")/../.." && pwd)
good="$root/.lab/password.txt"
wrong="$root/.lab/wrong-password.txt"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
umask 077
printf 'user = "siemtest:%s"\n' "$(cat "$good")" > "$work/basic.conf"
printf 'user = "siemtest:%s"\n' "$(cat "$wrong")" > "$work/basic-wrong.conf"
printf 'user = "siemadmin:%s"\n' "$(cat "$good")" > "$work/basic-admin.conf"

call() { # NAME, then the arguments of curl: prints the HTTP status
    name=$1; shift
    printf '%-34s %s\n' "$name" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "$@")"
}

# 1. A wrong secret.
call "form login, wrong secret" \
    -d username=siemtest --data-urlencode "password@$wrong" "$url/cms/login"
# 2. A user that does not exist.
call "form login, unknown user" -d username=siem-nobody --data-urlencode "password@$wrong" "$url/cms/login"
# 3. A good login, then a logout with the same session.
call "form login, good secret" -c "$work/cookies" \
    -d username=siemtest --data-urlencode "password@$good" "$url/cms/login"
call "logout" -b "$work/cookies" "$url/cms/logout"
# 4. Basic credentials that Jahia rejects.
call "basic credentials, wrong" -K "$work/basic-wrong.conf" -H 'Content-Type: application/json' \
    -d '{"query":"{ currentUser { name } }"}' "$url/modules/graphql"
# 5. The provisioning API and the Groovy console, as a user that has no right to them.
call "provisioning API, no right" -K "$work/basic.conf" -H 'Content-Type: application/yaml' \
    --data-binary '- karafCommand: "bundle:list -s"' "$url/modules/api/provisioning"
call "Groovy console, no credentials" -d runScript=true -d script=1 "$url/modules/tools/groovyConsole.jsp"
# 6. The Groovy console as a user that Jahia knows and that has no right to it.
call "Groovy console, no right" -K "$work/basic.conf" -d runScript=true -d script=1 \
    "$url/modules/tools/groovyConsole.jsp"
# 7. The Groovy console as a user that has the right: first without the token of the form, which
# the tools refuse, then with a session and the token, as a browser does. The script only returns 1.
call "Groovy console, no form token" -K "$work/basic-admin.conf" -d runScript=true -d script=1 \
    "$url/modules/tools/groovyConsole.jsp"
call "form login, administrator" -c "$work/admin-cookies" \
    -d username=siemadmin --data-urlencode "password@$good" "$url/cms/login"
curl -s --max-time 30 -b "$work/admin-cookies" -o "$work/console.html" "$url/modules/tools/groovyConsole.jsp"
sed -n 's/.*name="toolAccessToken" value="\([^"]*\)".*/\1/p' "$work/console.html" | head -n 1 | tr -d '\n' > "$work/form-token"
call "Groovy console, with the right" -b "$work/admin-cookies" -d runScript=true -d script=1 \
    --data-urlencode "toolAccessToken@$work/form-token" "$url/modules/tools/groovyConsole.jsp"
# 8. The same script run with GET: the console accepts it, so the log must record it too.
call "Groovy console, run with GET" -b "$work/admin-cookies" -G -d runScript=true -d script=1 \
    --data-urlencode "toolAccessToken@$work/form-token" "$url/modules/tools/groovyConsole.jsp"

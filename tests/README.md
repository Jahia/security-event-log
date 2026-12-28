# End-to-end tests

The Cypress specs of this folder run against a Jahia server that has the module. They use the
`@jahia/cypress` harness, as the other Jahia modules do. Docker runs Jahia, and Docker or your local
Node.js runs Cypress.

The folder `lab/` contains two scenarios for a lab of the Cortex harness, and the Cypress specs do
not use them. The first one is an older check of the events. The second one checks the settings on
a cluster: see [A cluster](#a-cluster). The folder `screen-reader/` contains a test with a screen
reader: see [A screen reader](#a-screen-reader).

## What the specs check

Each spec does an action, then reads the log file of the module and looks for the event.

| Spec | Events |
| --- | --- |
| `01-loginEvents.cy.ts` | `LOGIN_FAILURE` for a wrong password, for an unknown user and for Basic credentials, also on a request that signs in with the form. `LOGIN_SUCCESS` and `LOGOUT` of a user who is not an administrator. |
| `02-accountEvents.cy.ts` | `USER_CREATED`, `USER_UPDATED`, `USER_DELETED`, `GROUP_CREATED`, `GROUP_MEMBER_ADDED`, `ACL_ENTRY_ADDED` and `ACL_ENTRY_REMOVED`. One test writes a member node and an entry whose names say another principal, and a group below the node of a user. |
| `03-privilegedToolEvents.cy.ts` | `PROVISIONING_API_CALL` and `GROOVY_CONSOLE_EXECUTION`, with the outcomes `success` and `denied`. |
| `04-platformEvents.cy.ts` | `OSGI_CONFIG_UPDATED`, `OSGI_CONFIG_DELETED`, `MODULE_STOPPED`, `MODULE_STARTED` and an event of another module. |
| `05-logFormat.cy.ts` | The format of each line, the identifiers and the permissions of the file. |
| `06-settingsApi.cy.ts` | The GraphQL API of the settings: a read, a save and the values that the server refuses. `AUDIT_LOG_SETTINGS_SAVED`, with the user, the old values and the new values. The spec also reads the configuration file after a save. |
| `07-settingsScreen.cy.ts` | The administration screen in a browser: the stored values, a save and the errors. The question before a save that stops the record or can delete files. The keyboard, and a column of 320 pixels. The menu entry, which a user who has only the administration of Jahia does not see. |

The specs also check that the log contains no password, no session identifier, no script text and
no configuration value. Each of these values is random, so a spec can search the whole log for it.

Five specs act as a user who is not `root`. The two specs of the settings use a user who has the
role `security-event-log-administrator`, and a user who has no role. The spec of the screen also
creates a role that gives only the administration of Jahia, and a user who has that role. The user
`root` passes every access check of Jahia.
A test as `root` therefore proves nothing about a refused request, or about the actor of an event.

## How a spec reads the log

The module has no HTTP API that gives its log, and its file is in the container of Jahia. The file is readable by the
user of Jahia only. The specs read it with the Groovy script
`cypress/fixtures/groovy/readSecurityEvents.groovy`, which the provisioning API of Jahia runs. The
helpers are in `cypress/utils/securityEvents.ts`.

Each read is a call of the provisioning API, so each read adds a `PROVISIONING_API_CALL` event to
the log. For that reason, a spec reads the number of lines before its action, and looks for its
event after that line.

The module writes its file from another thread. The helper `findEvent` reads the log again every
half second, for 10 seconds, until the event is there.

## Requirements

- Docker, with Docker Compose.
- Node.js 22 and Yarn Classic 1.22. The file `yarn.lock` has the format of Yarn Classic. Yarn 4
  rewrites it in another format, and the test image cannot read that format.
- A Jahia Enterprise license. Put its base64 text in the `JAHIA_LICENSE` variable, or put the file
  at `/tmp/license.xml`.
- The module, built with `mvn clean install` in the parent folder, with a Java 11 JDK. The script `ci.build.sh` copies
  `../target/*-SNAPSHOT.jar` to `artifacts/`.

## Configuration

The scripts read the file `.env` when it exists, and the file `.env.example` if not. Git ignores
`.env`.

Do not put a secret, such as the license, in `.env` or in `.env.example`. The script `ci.build.sh`
copies this folder into the Cypress image, and the file `.env` goes with it. That build uses the
ignore file of `@jahia/cypress`, which does not exclude `.env`. The file `.dockerignore` of this
folder excludes `.env`. Docker reads that file only for a build with the `Dockerfile` of this
folder, or for a build without BuildKit.

Give the license in the `JAHIA_LICENSE` variable of your shell, or as the file `/tmp/license.xml`.
Do not push the Cypress image to a registry, and do not share it.

| Variable | Value in `.env.example` | Meaning |
| --- | --- | --- |
| `MANIFEST` | `provisioning-manifest-build.yml` | The provisioning manifest that the harness runs before the specs. |
| `TESTS_IMAGE` | `jahia/security-event-log:latest` | The name of the Cypress image that `ci.build.sh` builds. |
| `JAHIA_IMAGE` | `jahia/jahia-ee:8.2.3.12` | The Jahia image under test. |
| `JAHIA_CLUSTER_ENABLED` | `false` | The specs use one Jahia node. |
| `MODULE_ID` | `security-event-log` | The harness stops when Jahia does not have this module. |
| `JAHIA_URL` | `http://localhost:8080` | The URL of Jahia, for Cypress in Docker and for Cypress on your machine. |
| `JAHIA_PORT` | `8080` | The port of your machine for Jahia. Docker opens it on `127.0.0.1` only. |
| `JAHIA_DEBUG_PORT` | `8000` | The port of your machine for the Java debugger. Docker opens it on `127.0.0.1` only. |
| `SUPER_USER_PASSWORD` | `root1234` | The password of `root` in the test container. It is a test value only: the scripts of `@jahia/cypress` print it in the output of a run. |
| `NEXUS_USERNAME`, `NEXUS_PASSWORD` | empty | The manifest downloads `app-shell` from the public repository of Jahia, so the tests need no account. |

The Cypress container uses the network of the Jahia container, so Jahia is at `localhost:8080`
for it. The scripts of `@jahia/cypress` read `.env.example` inside the Cypress container too, and
its `JAHIA_URL` replaces the one of `docker-compose.yml`. With this network, one URL is correct in
Docker and on your machine.

Another machine cannot reach the two ports. The Java debugger asks for no password, and the
account of `root` has a test password, so do not publish these ports on another address.

If another program uses port 8080, set `JAHIA_PORT` to another port in `.env`. Do not change
`JAHIA_URL` in `.env`, because the Cypress container reads this file too. For a Cypress on your
machine, set `JAHIA_URL` with the new port in your shell, after `source set-env.sh`.

## The provisioning

The manifest `assets/provisioning.yml` installs `app-shell` 4.1.0 before the module, because the
Jahia image has `app-shell` 3.4.1 and the module does not start with it. The Jahia container
therefore needs access to `devtools.jahia.com`.

## Run everything in Docker

The continuous integration uses this method.

```bash
bash ci.build.sh      # build the Cypress image, with the module from ../target
bash ci.startup.sh    # start Jahia, install the module, run the specs
docker cp "cypress:/home/jahians/results" .   # copy the reports to results/
```

Run `ci.build.sh` again after each change of the module or of this folder. If you do not, the image
has the old files.

`ci.startup.sh` also starts when `ci.build.sh` failed. It then runs the image of an earlier build,
with the old specs and the old module. A green result then says nothing about your change. In the
output of the run, check the line `Specs: 7 found` and the name of the JAR in the line
`Submitting module from`.

A build with no network can also leave a bad layer in the cache of Docker. The step that installs
`curl` fails, and Docker keeps the layer because the step still exits with 0. Each later build
then succeeds with that layer, and the run prints `curl: command not found` and installs nothing.
Build the image again with no cache:

```bash
source set-env.sh
docker build --no-cache --build-arg YARN_VERSION=1.22.19 \
  -f node_modules/@jahia/cypress/env.Dockerfile -t "$TESTS_IMAGE" .
```

The reports stay in the Cypress container until you copy them. To stop and remove the containers, run
`source set-env.sh && docker-compose down`.

The containers have the fixed names `jahia` and `cypress`. The test harnesses of other modules use
the same names, so run one harness at a time on one machine.

## Run Cypress on your machine

Use this method to write or debug a spec.

```bash
yarn                      # install the dependencies, with Yarn Classic
source set-env.sh         # export the variables, in each new terminal
bash ci.build.sh          # build the image and copy the module to artifacts/
npx --yes --package @jahia/cypress@7.4.0 ci.startup notests   # start Jahia only
./env.run.sh              # install the module and run the specs one time
yarn e2e:debug            # open the Cypress runner
```

The script `ci.startup.sh` of this folder does not pass `notests` to the harness. For that reason,
the block above calls the harness directly for this step. Use the version of `@jahia/cypress` that
`package.json` gives.

To run the specs against a Jahia server that is already running, set `JAHIA_URL` and
`SUPER_USER_PASSWORD` in your shell and run `yarn e2e:ci`. The server must have the module.

## Limits

- The specs use one Jahia node. The scenario of [A cluster](#a-cluster) covers two nodes.
- The specs use the default configuration of the module. No spec covers file rotation, the size
  limit, `clientIpHeader` or `trustedProxies`. The unit tests cover them.
- The specs leave nothing on the server but log lines. They delete the users, the group and the
  configuration that they create. The two specs of the settings save the first settings again
  before each test and at their end.
- No spec covers the screen in another language of the Jahia interface. The test of
  [A screen reader](#a-screen-reader) reads the screen with Orca.
- The spec `04-platformEvents.cy.ts` stops and starts the module `tags`.

## A cluster

The scenario of `lab/cluster-run.sh` checks the settings on a Jahia cluster. It needs the Cortex
harness, which gives the commands `cortex-lab` and `jahia-provisioning`. Run the commands of this
block from the folder of the module, after `mvn clean install`:

```bash
sh tests/lab/prepare.sh
cortex-lab up --name sel-cluster --conf jahia/cluster \
    --set JAHIA_PROVISIONING_DIR="$PWD/.lab" --set JAHIA_MEM_LIMIT=6g
cortex-lab info --name sel-cluster
sh tests/lab/cluster-run.sh sel-cluster <processing URL> <browsing URL> <load balancer URL>
```

- `prepare.sh` writes the folder `.lab/`, which Git ignores. The folder contains the module, the
  manifests and a new random secret for the test user. Do not run `prepare.sh` again while the lab
  has the test user. The secret of the folder would then differ from the secret of the user.
- `JAHIA_MEM_LIMIT=6g` is necessary: with the default of 4 GB, the system stopped the processing
  node of the test cluster during its first start.
- `cortex-lab info` gives the three URLs.
- `cluster-run.sh` installs `app-shell` 4.1.0 and the module, and creates the user `siemcluster`
  with the role `security-event-log-administrator`. It runs `cluster_check.py`, then removes the
  user. The check saves the first settings again at its end.
- To create the user again on the same lab, apply `.lab/cluster-cleanup.yaml` first, then wait 15
  seconds before you apply `.lab/cluster-setup.yaml`. Without this pause, the membership cache of
  Jahia can keep the groups of the old user, and the administration then answers with HTTP 403.

The check calls the GraphQL API with a `Basic` credential. Jahia accepts such a call only when
its `Origin` header is equal to the URL of the node, so the check sends this header.

## A screen reader

The test of `screen-reader/run.sh` reads the administration screen with the Orca screen reader. It
needs Docker, and a Jahia on your machine that has the module and the user `siemcluster`. The
manifest `.lab/cluster-setup.yaml` of [A cluster](#a-cluster) creates this user.

```bash
sh tests/screen-reader/run.sh <URL of a Jahia node>
```

The script builds an image with Xvfb, Orca, Chromium and `xdotool`, and starts one container.
Nothing opens on your desktop, and the sound goes to a device that throws it away. In the
container, `session.sh` starts the display, the accessibility bus, Orca and Chromium. Then
`scenario.py` signs the user in and sends each key with `xdotool`, as a keyboard does. Orca writes
each phrase that it speaks to its debug file, and the scenario reads the phrases there.

The folder `screen-reader/out/`, which Git ignores, receives four files:

| File | Content |
|---|---|
| `transcript.txt` | Each phrase that Orca spoke, in order. |
| `transcript.json` | The same phrases, for each step of the scenario. |
| `orca-debug.log` | The debug file of Orca. |
| `final.png` | A picture of the display at the end. |

The script exits with 1 when a check fails. The scenario needs the value 0 in the field of the
days, and it saves the first settings again at its end. It also signs the user out, because the
license of a lab limits the number of open sessions.

Orca does not start in a container without two settings, which `session.sh` contains. The option
`--disable braille` is necessary, because Orca waits for a braille service until its own timer
stops it. The speech service needs a sound device, so `audio.sh` declares a null device.

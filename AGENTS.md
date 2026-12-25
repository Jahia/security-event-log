# Agent guide

Security Event Log is a Jahia 8.2 module that writes one JSON line for each security event to a file
that a SIEM can collect. The module records the events of the Jahia core, and another module adds
events through an OSGi Event Admin topic. The module never writes a secret. Read `README.md` first for
the behaviour, the configuration and the limits, which this guide does not repeat.

## Layout

The Java sources are in `src/main/java/org/jahia/community/securityeventlog/`.

| Package | Role |
| -- | -- |
| (root) | The model and the API of the module: `SecurityEvent`, `SecurityEventLog`, `Outcome` and `EventNames`. `EventNames` holds the schema version, the topic prefix, the categories and the sources. |
| `collect` | The collectors turn the signals of Jahia and OSGi into events. The signals are logins, logouts, failed logins and JCR changes. They also are bundles, configurations, HTTP requests and the topic of other modules. |
| `config` | `Settings` reads the OSGi configuration. `WatchedRequest` is one rule of `watchedRequests`. |
| `context` | What a request tells: the client address, the hash of the session identifier and the users of an elevated request. |
| `json` | `EventJson` builds a line, `JsonEncoder` escapes it, and `FieldCleaner` cuts values and refuses the names of secrets. |
| `sink` | `SecurityEventLogImpl` is the log, `AsyncLineWriter` writes on its own thread, and `RollingFileSink` rotates and deletes the files. |

Other files:

- `src/main/resources/META-INF/configurations/` holds the default `.cfg` file.
- `src/test/java/` holds the unit tests (JUnit 4 and Mockito).
- `tests/` holds the Cypress suite, which runs in Docker. See `tests/README.md`.
- `tests/lab/` holds a second scenario for a lab of the Cortex harness.
- `.github/` holds the Dependabot configuration and the workflow that runs on `main`.

## Build and test

Build the module with a Java 11 JDK:

```bash
JAVA_HOME=/path/to/jdk-11 mvn clean install
```

Run the unit tests, which write the JaCoCo coverage report in `target/site/jacoco/`. Keep the line
coverage above 80 %.

```bash
JAVA_HOME=/path/to/jdk-11 mvn test
```

Run the SonarQube scan with a JDK 17 or later, which the scanner needs. The project key is
`org.jahia.community:security-event-log`. The server and the token come from your Maven settings.

```bash
JAVA_HOME=/path/to/jdk-17 mvn clean install sonar:sonar
```

Run the Cypress suite. It needs Docker and a Jahia Enterprise license, in the `JAHIA_LICENSE`
variable or in the file `/tmp/license.xml`. Build the module first.

```bash
cd tests
./ci.build.sh && ./ci.startup.sh
docker cp "cypress:/home/jahians/results" .
source set-env.sh && docker-compose down
```

The containers have the fixed names `jahia` and `cypress`. The test harnesses of other modules use
the same names. Before you start, make sure that no other harness runs on the machine. Do not stop
a container that you did not start.

Check the style of the specs after `yarn` installed the dependencies:

```bash
cd tests && node_modules/.bin/eslint --ext .ts,.js cypress
```

The folder `tests/` uses Yarn Classic 1.22. Do not run Yarn Berry there: it rewrites `yarn.lock` in a
format that the test image cannot read.

## Rules that a change must keep

- Never log a secret: no password, token, session identifier, cookie, `Authorization` value,
  configuration value, property value, request body or query string. A new collector reads names,
  not values.
- Write one JSON line for each event, in printable ASCII only. Every value goes through `EventJson`.
- Keep the schema stable: the names and the order of the fields. A change of the format needs a new
  value of `schemaVersion` (`EventNames.SCHEMA_VERSION`).
- Write a list as a JSON array with `detailList`, never as one text with a separator. Add no mark to
  a value that the module cuts: `EventJson` names the cut field in the `truncated` field.
- Read what Jahia applies, not what a name says. A user who can write a node chooses its name. The
  principal of a member node or of an access control entry therefore comes from its properties.
- A failure of the log never fails a request, a save or a login.
- A lost event is counted and reported, so never drop one without a count. A collector that catches
  an exception calls `SecurityEventLog.recordLoss()`.
- The manifest of the JAR never names a folder or an account of the build machine. The build checks
  the header `Jahia-Source-Folders` in the `verify` phase.
- Use OSGi Declarative Services only. No Spring.
- The default `.cfg` file starts with the exact line `# default configuration - won't be overridden`.
- Some unit tests compare `README.md` with the code, so an edit of the README can fail the build.
  `JsonTest` compares the three lists of the names of secrets. `SettingsTest` looks for the default
  rules of `watchedRequests` in the README and in the `.cfg` file. Change the code and the text
  together.
- The unit tests do not call `Thread.sleep`. Wait with a latch and a time limit, or give a clock to
  the class under test.
- Write the test first, and see it fail.
- A behaviour that a user sees gets a Cypress spec. A spec that tests a refusal or an actor uses a
  user who is not `root`.

## Add an event type

1. Write or extend a collector in `collect/`. For a JCR change, add the node type to
   `JcrChangeListener` and the mapping to `JcrEventMapper`.
2. If the type needs a new category or source, add it to `EventNames`. A new source also goes in the
   list of `tests/cypress/e2e/05-logFormat.cy.ts`.
3. Add the type to the tables of the section "The events" of `README.md`, with its ISO 27001 Annex A
   control.
4. Add unit tests, then a Cypress spec when a running Jahia can produce the event.

An event of another module needs no change here: it uses the topic that `README.md` describes.

## Add a setting

1. In `Settings`, add the key, its default, its limits and its getter. A value that is not valid
   takes the default and gives a warning that names the key and never the value.
2. Add the key with a comment to the default `.cfg` file.
3. Add a row to the configuration table of `README.md`, and the limits when the value has some.
4. Add tests in `SettingsTest`.

## Git

- `main` is protected. Work on a branch and open a pull request.
- Sign each commit and add the sign-off line: `git commit -S -s`.
- Use conventional messages: `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`, `perf:` or `ci:`.
- A release tag has the format `X_X_X`, such as `1_0_0`.

## Never commit

- A `.env` file.
- A license, a password, a token or a key.
- The folders `target/`, `tests/results/` and `tests/artifacts/`.

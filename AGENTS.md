# Agent guide

Security Event Log is a Jahia 8.2 module that writes one JSON line for each security event to a file
that a SIEM can collect. The module records the events of the Jahia core, and another module adds
events through an OSGi Event Admin topic. The module never writes a secret. Read `README.md` first for
the behaviour, the configuration and the limits, which this guide does not repeat.

## Layout

The Java sources are in `src/main/java/org/jahia/community/securityeventlog/`.

| Package | Role |
| -- | -- |
| (root) | The model and the API of the module: `SecurityEvent`, `SecurityEventLog`, `Outcome`, `LossCounter` and `EventNames`. `EventNames` holds the schema version, the topic prefix, the categories and the sources. |
| `collect` | The collectors turn the signals of Jahia and OSGi into events. The signals are logins, logouts, failed logins and JCR changes. They also are bundles, configurations, HTTP requests and the topic of other modules. |
| `config` | `Settings` reads the OSGi configuration. `WatchedRequest` is one rule of `watchedRequests`. |
| `startup` | `JahiaSettingsCollector` compares the settings of Jahia with the ones of the last start. `ReferenceFile` keeps names and keyed hashes in the data folder of Jahia, never a value. Save the reference only in the action that `recordEvent` runs once the line is in the file, so that a lost event is reported again. |
| `context` | What a request tells: the client address, the hash of the session identifier and the users of an elevated request. |
| `json` | `EventJson` builds a line, `JsonEncoder` escapes it, and `FieldCleaner` cuts values and refuses the names of secrets. |
| `sink` | `SecurityEventLogImpl` is the log, `AsyncLineWriter` writes on its own thread, and `RollingFileSink` rotates and deletes the files. |
| `admin` | `SettingsService` reads and saves the settings for a user who has the permission of `AdminPermission`. `SettingsUpdate` holds and checks the values of a save. |
| `graphql` | The GraphQL API of the settings. `SecurityEventLogQuery` and `SecurityEventLogMutation` are the two containers, and `SettingsAccess` calls `SettingsService`. |

The sources of the administration screen are in `src/javascript/`. The screen is a UI extension
that `app-shell` 4.1.0 loads.

| File | Role |
| -- | -- |
| `init.js` | The entry point that Vite exposes. It adds a callback that loads the texts, then calls `register.jsx`. |
| `SecurityEventLog/register.jsx` | Adds the screen to the server administration, with the key `securityEventLog`. |
| `SecurityEventLog/SettingsScreen.jsx` | Loads the settings and shows the form, or an error. |
| `SecurityEventLog/SettingsForm.jsx` | The form: its state, the save, its messages and the buttons. |
| `SecurityEventLog/SettingsFields.jsx`, `fields.jsx` | The four sections of the form, and the three kinds of field. |
| `SecurityEventLog/ConfirmQuestion.jsx` | The question before a save that turns the log off or that can delete files. |
| `SecurityEventLog/shapes.js` | The `prop-types` shapes that the components share. Each component declares its props, and the lint fails without them. |
| `SecurityEventLog/form.js` | The logic without React: the values of the form, the checks and the variables of the save. |
| `SecurityEventLog/settings.gql.js` | The GraphQL query and the mutation. |
| `SecurityEventLog/SettingsScreen.module.css` | The styles. Each colour pair gives its contrast ratio. |
| `test/` | The setup of Vitest and the fixtures of the tests. A test file is beside its source, as `*.test.js` or `*.test.jsx`. |

Other files:

- `src/main/resources/META-INF/configurations/` holds the default `.cfg` file, and the file
  `org.jahia.bundles.api.authorization-security-event-log.yml`, which opens the GraphQL API to a
  user who has the permission.
- `src/main/import/` holds the permission and the role, which Jahia imports once for each version
  of the module.
- `src/main/resources/javascript/locales/en.json` holds the texts of the screen. Vite writes the
  screen in `src/main/resources/javascript/apps/`, which Git ignores.
- `package.json`, `vite.config.ts`, `vitest.config.js` and `.eslintrc.cjs` configure the build, the
  tests and the style of the screen.
- `src/test/java/` holds the unit tests (JUnit 4 and Mockito).
- `tests/` holds the Cypress suite, which runs in Docker. See `tests/README.md`.
- `tests/lab/` holds two scenarios for a lab of the Cortex harness. `cluster-run.sh` checks the
  settings on a cluster of two nodes.
- `tests/screen-reader/` holds a test that reads the administration screen with the Orca screen
  reader, in a container. Run it after a change of the screen: a test of the DOM does not show what
  a screen reader says.
- `.github/` holds the Dependabot configuration and the workflow that runs on `main`.

## Build and test

Build the module with a Java 11 JDK:

```bash
JAVA_HOME=/path/to/jdk-11 mvn clean install
```

The build installs Node.js 22 in the folder `node/` and runs Yarn 4 through Corepack. It builds
the screen with Vite and runs the tests of the screen with Vitest.

Run the unit tests, which write the JaCoCo coverage report in `target/site/jacoco/`. Keep the line
coverage above 80 %.

```bash
JAVA_HOME=/path/to/jdk-11 mvn test
```

Work on the screen without Maven. These commands need Node.js 22 and Corepack. The tests write
their coverage report in `coverage/`, and they fail below 80 %.

```bash
corepack yarn install
corepack yarn test:coverage
corepack yarn lint
corepack yarn build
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
  an exception calls `LossCounter.lose()`. It catches `LinkageError` beside `RuntimeException`,
  because a bundle that is being replaced can no longer load a class.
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
- The GraphQL API is the only way from the web to the settings. `SettingsService` checks the
  permission itself, also when the GraphQL field already checked it. The API never changes
  `directory`, `fileName` or `filePermissions`.
- A save of the settings is recorded before the write, with the user, the old values and the new
  values.
- The API accepts less than the configuration file. Felix replaces `${...}` in the file by a system
  property or an environment variable. A text that the API stores therefore never holds `$`, `{`,
  `}` or a backslash. `SettingsUpdate` holds the format of each value.
- A list that the API stores fits whole in one line of the log. The limits of `SettingsUpdate` are
  the ones of `FieldCleaner`, and a test compares them.
- The screen sends only the values that the user changed, and the keys whose stored value is not
  valid. Do not send the whole form: a form that is not up to date would undo the change of another
  administrator.
- The size cleanup never deletes the newest rotated file. Each cleanup that deletes a file gives an
  `AUDIT_LOG_FILES_DELETED` event.
- A line is always shorter than 64 KiB, and `JsonTest` measures the largest one.
- The screen meets WCAG 2.2 level AAA. Each field has a label and a hint. An error is a text below
  its field, and the focus moves to the first field that is not valid. A message stays until the
  next action of the user. A text has a contrast of 7:1 or more, and a target has 44 px or more.
- The screen uses the libraries that `app-shell` gives: they are the `peerDependencies` of
  `package.json`. Put JSX in a `.jsx` file only, and name a stylesheet `*.module.css`.
- Each text of the screen is a key of `en.json`. The tests fail on a key that the file does not
  hold.
- Another module can show the entry of the screen in its own menu. It depends on the route key
  `securityEventLog`, on the callback `security-event-log` with the target `jahiaApp-init:50`, and
  on the permission `securityEventLogAdmin`. Do not change them without a major version.
- A behaviour that a user sees gets a Cypress spec. A spec that tests a refusal or an actor uses a
  user who is not `root`.

## Add an event type

1. Write or extend a collector in `collect/`. For a JCR change, add the node type to
   `JcrChangeListener` and the mapping to `JcrEventMapper`.
2. Add the type to `COLLECTOR_TYPES` of `EventNames`, so that no rule of `watchedRequests` can take
   it. If the type needs a new category or source, add it to `EventNames` too. A new source also goes
   in the list of `tests/cypress/e2e/05-logFormat.cy.ts`.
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

When an administrator can change the setting on the screen, also do these steps:

5. Add the key to `SettingsUpdate`, with its check, and to `SettingsService.valueOf`. Add tests in
   `SettingsServiceTest`.
6. Add the field to `GqlSettings` and the argument to `SecurityEventLogMutation.saveSettings`. Add
   the field to the `.yml` file of the API when it is a new type. Add tests in
   `SettingsGraphQLTest`.
7. Add the key to `form.js`, to `settings.gql.js` and to `formShape` of `shapes.js`. Add the field
   to `SettingsFields.jsx`. Add the texts `field.<key>.label`, `field.<key>.hint` and `error.<key>`
   to `en.json`. A text with a count needs four keys: `key` and `key_plural` for `app-shell` 4,
   `key_one` and `key_other` for `app-shell` 5. Add tests.
8. Add the key to the section "The administration screen" of `README.md`, and to the specs
   `06-settingsApi.cy.ts` and `07-settingsScreen.cy.ts`.

A setting that chooses a file, a folder or a program on the server stays out of the screen.

## Git

- `main` is protected. Work on a branch and open a pull request.
- Sign each commit and add the sign-off line: `git commit -S -s`.
- Use conventional messages: `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`, `perf:` or `ci:`.
- A release tag has the format `X_X_X`, such as `1_0_0`.

## Never commit

- A `.env` file.
- A license, a password, a token or a key.
- The folders `target/`, `tests/results/` and `tests/artifacts/`.
- The folders `node/`, `node_modules/`, `coverage/` and `src/main/resources/javascript/apps/`.

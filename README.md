# Security Event Log

Security Event Log is a Jahia 8.2 module that writes one JSON line for each security event to a
file that a SIEM can collect. A SIEM is a Security Information and Event Management system.

The module records the events that the Jahia core produces:

- logins, failed logins and logouts,
- changes of users, groups, roles, access rights and personal API tokens,
- changes of modules and of OSGi configurations,
- calls to administration endpoints, such as the provisioning API and the Groovy console.

Another module can add its own events with one OSGi call and no dependency on this module.

The module helps an organisation to meet controls 8.15 (Logging) and 8.16 (Monitoring activities) of
ISO/IEC 27001:2022 Annex A.

After [the installation](#installation), the module writes to `security-events.log` in the log folder
of Jahia, with no configuration.

## Requirements

- Jahia 8.2.3.0 or later. The lab test of this module ran on Jahia 8.2.3.12.
- The module `app-shell` 4.1.0 or later, for [the administration screen](#the-administration-screen).
  Jahia 8.2.3 contains `app-shell` 3.4.1, so you install the newer version first.
  [The installation](#installation) gives the steps.
- The modules `graphql-dxm-provider` and `serverSettings`, which each Jahia contains.
- Java 11 and Maven to build the module. The build installs Node.js 22 and Yarn in the folder of
  the project, for the administration screen.

## Installation

The module is one JAR file. Take the JAR of a release, or build it from the sources.

1. Install `app-shell` 4.1.0 or later, if the server has an older version. The module does not
   start without it, and it then records no event. The module page of the server administration
   shows the version that the server has. This step of a provisioning script installs version
   4.1.0 from the public repository of Jahia:

   ```yaml
   - installOrUpgradeBundle:
         - 'mvn:org.jahia.modules/app-shell/4.1.0'
     autoStart: true
     uninstallPreviousVersion: true
   ```

2. Deploy the JAR as any other Jahia module, for example with the module page of the server
   administration, and start it.

Versions 1.0.0 and 2.0.0 of the module have no administration screen, and they start with an older
`app-shell`. Version 2.0.1 is the first one that needs `app-shell` 4.1.0. Install it before you upgrade.

## Build

Build the module with a Java 11 JDK:

```bash
JAVA_HOME=/path/to/jdk-11 mvn clean install
```

The build writes the JAR in `target/`, for example `target/security-event-log-2.0.2-SNAPSHOT.jar`. The build
also builds the administration screen with Vite, and runs its unit tests with Vitest. The build
fails when the manifest of the JAR names a folder of the build machine. It
also writes `target/java-bom.cdx.json`, the software bill of materials (SBOM) in the CycloneDX format.
The workflow `.github/workflows/on-merge.yml` sends this SBOM to OWASP Dependency-Track on each push
to `main`.

## An example of a line

Each event is one line of JSON. This example shows one event on several lines to make it readable.

```json
{
  "timestamp": "2026-12-23T20:45:38.412Z",
  "schemaVersion": "2.0",
  "eventId": "786d496c-285b-4c5c-b91b-06a14170a4df",
  "eventType": "ACL_ENTRY_ADDED",
  "category": "access-control",
  "outcome": "success",
  "actor": "root",
  "target": "alice",
  "site": "digitall",
  "path": "/sites/digitall",
  "sourceIp": "198.51.100.5",
  "node": "dx-56c0cf32-d815-47ab-8e6f-0379027c36ce",
  "source": "jcr",
  "context": "request",
  "detail": {"entry": "GRANT_u_alice", "aceType": "GRANT", "principalType": "user", "roles": ["editor"]}
}
```

## The fields of a line

The fields always come in the order of this table. A field that has no value is absent.

| Field | Content |
| -- | -- |
| `timestamp` | The time of the event in UTC, in the ISO 8601 format with milliseconds. |
| `schemaVersion` | The version of this format, `2.0`. [The versions of the format](#the-versions-of-the-format) lists the changes. |
| `eventId` | A random UUID, which identifies the line. |
| `eventType` | The type of the event, in capital letters, as in [The events](#the-events). |
| `category` | The group of the event type, for example `authentication` or `access-control`. |
| `outcome` | `success`, `failure`, `denied` or `unknown`. Only an event of another module can have the value `unknown`. |
| `actor` | The name of the user who did the action. A guest has no `actor`. |
| `effectiveUser` | The user whose rights the actor used, when the actor was elevated to another user. |
| `target` | The object of the action: for example a user name, a group name, a role name, a module name or a configuration PID. |
| `site` | The key of the site, when the path of the event is in a site. |
| `path` | The path of the JCR node, or the path of the HTTP request. The query string is never included. |
| `sourceIp` | The address of the client, as [The source address](#the-source-address) describes. |
| `node` | The identifier of the Jahia node, from the system property `cluster.node.serverId`. |
| `source` | The collector that produced the event, as the next table shows. |
| `context` | `request` when the event occurred in an HTTP request, `background` in other cases. |
| `reason` | A short code that explains a failure or a refusal. |
| `sessionRef` | The SHA-256 hash of the HTTP session identifier, in hexadecimal. |
| `detail` | An object of fields that are specific to the event type. A field is a text or a list of texts. |
| `truncated` | The list of the fields that the module cut, for example `["target", "detail.member"]`. The line has this field only when the module cut a value. |

The `sessionRef` value is the same hash that Jahia writes in `jahia_access.log`, so you can join the
two files. The session identifier itself is never written.

The `source` field has one of these values:

| Value | Origin of the event |
| -- | -- |
| `core` | An OSGi event on the login topic or the logout topic of the Jahia core. |
| `valve` | The valve that the module adds to the authentication pipeline of Jahia. |
| `jcr` | A change in the JCR repository. |
| `osgi` | A change of a bundle or of an OSGi configuration. |
| `settings` | The comparison of the settings of Jahia with the ones of the last start. |
| `request` | An HTTP request that the configuration key `watchedRequests` lists. |
| `eventadmin` | An event that another bundle posted, as [Events from another module](#events-from-another-module) describes. |
| `security-event-log` | The module itself. |

Each line contains only printable ASCII characters. The module writes every other character as a
`\uXXXX` escape. A strict JSON parser refuses half of a surrogate pair that has no other half. The
module writes `\ufffd` in place of such a half.

The module cuts a text at 512 characters, or earlier when the text takes more than 1024 characters in
the line. A `\uXXXX` escape takes six characters, so a text in Chinese is cut after 170 characters.
The module writes a list of the `detail` object as a JSON array, so an item can contain a comma. A
list has at most 64 items, which take at most 2048 characters in the line.

A line is always shorter than 64 KiB. Set the limit of your log collector to 64 KiB or more, so that
the collector does not cut a line.

When the module cuts a text or a list, the `truncated` field names the field. The module adds no mark
to a value that it cut, because a client could write the same mark in a value of its own.

### The versions of the format

Version `2.0` is the format of module version 2.0.0. It changed these parts of version `1.0`:

- A list of the `detail` object is a JSON array. In version `1.0`, it was one text with commas.
  The lists are `roles`, `properties`, `externalPermissions` and `ignoredProperties`.
- A value that the module cut no longer ends with `(+N)`. The `truncated` field names it.
- The `outcome` field can have the value `unknown`.
- A `LOGIN_FAILURE` event of an `Authorization` header can have the reason `not_authenticated`,
  and a `target` field.
- A `detail` object can have the fields `derived`, `replaced`, `outcomeRaw`, `nameMismatch`,
  `memberNode`, `principalVerified`, `insideUserNode` and `roleVerified`.
- The fields of a member of a group and of an access control entry come from the properties of
  the node. In version `1.0`, they came from the name of the node.
- The event type `GROUP_MEMBER_CHANGED` is new.
- One request can give two authentication events.

Module version 2.0.1 adds optional fields and one event type, so the format keeps version `2.0`:

- A `detail` object can have the fields `unusualPlace`, `placeVerified`, `changedConditions` and
  `invalidKeys`.
- In `detail.old.watchedRequests` and `detail.new.watchedRequests`, a rule with a condition ends
  with the name of the parameter, without the value.
- The event of a save writes an empty list as `[]`.
- The event type `AUDIT_LOG_FILES_DELETED` is new.
- The limits of a text and of a list count each escape with its six characters.
- A line that records the removal of a member or of an access control entry has
  `detail.principalVerified` set to `false`.

The first module version after 2.0.1 adds two event types, `JAHIA_SETTINGS_CHANGED` and
`JAHIA_SETTINGS_REFERENCE_CREATED`, and the value `settings` of the `source` field. The format keeps
version `2.0`.

## The events

The last column gives the control of ISO/IEC 27001:2022 Annex A that the event supports most
directly. Every event also supports controls 8.15 (Logging) and 8.16 (Monitoring activities).

### Authentication

| Event type | When the module records it | Control |
| -- | -- | -- |
| `LOGIN_SUCCESS` | Jahia authenticated a user and opened a session. | 8.5 Secure authentication |
| `LOGIN_FAILURE` | Jahia rejected a login form, or a request with an `Authorization` header did not get the user of the header. | 8.5 Secure authentication |
| `LOGOUT` | A user used the logout URL of Jahia. | 8.5 Secure authentication |

A `LOGIN_FAILURE` event of a login form has one of these `reason` values: `bad_password`,
`unknown_user`, `account_locked` or `logged_in_users_limit_reached`. Its `target` field is the user
name that the client sent, and nothing proves that this account exists.

A `LOGIN_FAILURE` event of an `Authorization` header has one of two `reason` values:

- `credentials_rejected`: the header starts with `Basic` and a space, and the request did not end
  as the user of the header. The Basic valve of Jahia 8.2.3 reads such a header. The
  `detail.method` field is `basic`, and the `target` field is the user name of the header. A
  session or a login form can give the request another user. The module records the event in that
  case too, and `actor` is the user of the request. The module compares the two names without the
  case of the letters, because a user directory can accept a name in another case.
- `not_authenticated`: the header is another one, and the request ended with no user. The module
  does not know whether a part of Jahia read the header. The line therefore does not say that
  Jahia rejected a credential. The `detail.method` field is the name of the scheme when the scheme
  is `basic`, `bearer`, `digest`, `negotiate`, `ntlm` or `apitoken`. For every other header, the
  field is `other`.

One request can carry a login form and an `Authorization` header, and the valves of Jahia read the
two. The module then records the two results. Such a request can give two `LOGIN_FAILURE` events,
or one `LOGIN_SUCCESS` event and one `LOGIN_FAILURE` event.

The module decodes a `Basic` header only to read its user name. It never keeps or writes the
password, and it writes no other part of a header. [Limits](#limits) lists the rejected credentials
that give no event.

### Users, groups and API tokens

| Event type | When the module records it | Control |
| -- | -- | -- |
| `USER_CREATED`, `USER_DELETED` | A user node was added or removed. | 5.16 Identity management |
| `USER_UPDATED` | A property of a user changed. The field `detail.properties` lists the names of the properties. | 5.16 Identity management |
| `USER_PASSWORD_CHANGED` | The password of an existing user changed. | 5.17 Authentication information |
| `USER_LOCK_CHANGED` | An account was locked or unlocked. The field `detail.locked` gives the new state. | 5.18 Access rights |
| `GROUP_CREATED`, `GROUP_DELETED`, `GROUP_UPDATED` | A group was added, removed or changed. | 5.18 Access rights |
| `GROUP_MEMBER_ADDED`, `GROUP_MEMBER_REMOVED`, `GROUP_MEMBER_CHANGED` | A member joined or left a group, or a member node got the reference of another user or group. The field `detail.member` gives the path of the member. | 5.18 Access rights |
| `API_TOKEN_CREATED`, `API_TOKEN_DELETED`, `API_TOKEN_UPDATED` | A personal API token of a user was added, removed or changed. The field `detail.tokenName` gives its name. | 5.17 Authentication information |

One save can remove a node and add a node at the same path. The new node can hold other content,
so the event has `detail.replaced` set to `true`. For a user, the module then records
`USER_PASSWORD_CHANGED`, `USER_LOCK_CHANGED` and `USER_UPDATED`. For a member of a group, it
records `GROUP_MEMBER_ADDED`.

The module also records a node whose type extends one of the types of these tables, for example a
role type that a module defines.

A change that only gives a node a new place among the nodes of its parent gives no event.

#### The name of a node and its properties

Jahia reads the member of a group from the reference of the member node. It reads the user or the
group of an access control entry, and the type of the entry, from the properties of the entry.
Jahia never reads them from the name of the node, and a user who can write such a node can give it
any name. The module therefore reads the same properties:

- For a member node that exists, `detail.member` is the path of the user or of the group that the
  reference names. Jahia puts a member node at the path of its member. When the node is at
  another path, the event has `detail.nameMismatch` set to `true`, and `detail.memberNode` gives
  the path that the node has.
- For an entry that exists, `target`, `detail.principalType` and `detail.aceType` come from the
  properties. When the name of the entry says another thing, the event has `detail.nameMismatch`
  set to `true`. The field `detail.entry` always gives the name of the node.
- When the module cannot read the properties of a node that exists, the line gives what the name
  says. The line then has `detail.principalVerified` set to `false`.
- For a node that the save removed, the module can read only the name. The line of the removal
  therefore gives what the name says, and it has `detail.principalVerified` set to `false`. Compare its `detail.member` with the `detail.memberNode` of
  an earlier line, or its `detail.entry` with the `detail.entry` of an earlier line.

Jahia gives the members of a path to the group before the first `j:members` folder of the path.
The module names the same group. A group can itself have the name `j:members`. The `target` of the
lines of its members is then the name of the folder of that group, as Jahia reads the path.

#### A node below the node of a user

Each user can write below their own node. A user can therefore create there a node with the type
of a group, of a user or of a role. The user chooses its name, for example `administrators`. Jahia
does not use such a node as a group, a user or a role.

The module records the change, and the event has `detail.insideUserNode` set to `true`. The `path`
and `actor` fields show where the node is and who wrote it. An alert rule on a group name must
ignore a line with this field, or must test `path`.

The module reads each parent folder of the node to find a user node. When the session of the user
cannot read a folder, the module asks a system session for the type of this folder. When nothing can
tell the type of a folder below `/users`, the event has `detail.placeVerified` set to `false`.

#### A node at an unusual place

Jahia reads the users below `/users` and the groups below `/groups`, and the same two folders of
each site. It reads the roles below `/roles`, and an access control entry in the `j:acl` list of a
node. A user who can write in another folder, for example in the contents of a site, can create a
node of these types there. Jahia does not use it as a user, a group, a role or an entry.

The module records the change, and the event has `detail.unusualPlace` set to `true`. The `path`
field gives the place. For an entry that is in no list, `path` is the path of the entry itself.

#### The owner of an API token

The `target` of an API token event is the nearest parent node that is a user. When the folder that
holds the API token is not directly below that user, the event has `detail.unusualPlace` set to
`true`. When no parent node is a user, the event has no `target`. When the module cannot read the
type of a parent node, `detail.placeVerified` is `false`. If it then found no user, `target` is the
name that the path gives.

#### The properties that Jahia writes at a login

Three properties of the user node belong to the sign-in: `j:rememberMeTokens`, `j:cookieToken` and
`j:invalidateSessionTime`. Jahia keeps the "remember me" option and the end of the sessions there. It
writes them with a system session, and such a change gives no event. When the session of a person writes one of
them, the module records `USER_UPDATED`, and `detail.properties` names the property.

### Roles and access rights

| Event type | When the module records it | Control |
| -- | -- | -- |
| `ACL_ENTRY_ADDED`, `ACL_ENTRY_REMOVED`, `ACL_ENTRY_CHANGED` | A role was granted to, or denied to, or removed from a user or a group on a node. | 5.18 Access rights |
| `ACL_INHERITANCE_CHANGED` | A node started or stopped to inherit the access rights of its parent. | 8.3 Information access restriction |
| `ACL_REMOVED` | The whole access control list of a node was removed. | 8.3 Information access restriction |
| `ROLE_CREATED`, `ROLE_DELETED`, `ROLE_UPDATED` | The definition of a role was added, removed or changed. A change of the external permissions of a role is a `ROLE_UPDATED` event, and the field `detail.externalPermissions` gives their names. | 8.2 Privileged access rights |

For an access control entry, `path` is the node that the entry protects and `target` is the user or
the group. The `detail` object gives the type of the entry (`GRANT` or `DENY`), and the list
`detail.roles` gives its roles.

Jahia makes some entries from the real ones, to apply the external permissions of a role. The
module records a change of such an entry too, with `detail.derived` set to `true`. One grant of a
role with external permissions therefore gives more than one line. The line of such an entry that
a save removed has no `target`, because only its properties name the user or the group.

The field `detail.derived` is the node type of the entry, and it does not prove that Jahia made
the entry. A user who can change the access rights of a node can write an entry of that type, so
do not filter these lines out.

The module records `ROLE_UPDATED` for a change of external permissions only when the node above
them is a role. When the module cannot check that node, it records the event with
`detail.roleVerified` set to `false`. The repository gives the same answer for a node that does
not exist and for a node that the session cannot read.

### Modules, configurations and administration endpoints

| Event type | When the module records it | Control |
| -- | -- | -- |
| `MODULE_INSTALLED`, `MODULE_UPDATED`, `MODULE_UNINSTALLED` | A bundle was installed, updated or uninstalled after the start of Jahia. | 8.19 Installation of software on operational systems |
| `MODULE_STARTED`, `MODULE_STOPPED` | A bundle was started or stopped after the start of Jahia. | 8.32 Change management |
| `OSGI_CONFIG_UPDATED`, `OSGI_CONFIG_DELETED` | An OSGi configuration was created, changed or deleted. The `target` field is its PID. | 8.9 Configuration management |
| `JAHIA_SETTINGS_CHANGED` | At the start, a setting of Jahia is not the same as at the last start. [The settings of Jahia](#the-settings-of-jahia) gives the details. | 8.9 Configuration management |
| `JAHIA_SETTINGS_REFERENCE_CREATED` | At the start, the module had no settings to compare with, or it could not save the current ones as the reference. | 8.9 Configuration management |
| `PROVISIONING_API_CALL` | A client sent a `POST` request to the provisioning API. | 8.18 Use of privileged utility programs |
| `GROOVY_CONSOLE_EXECUTION` | A client asked the Groovy console of the tools to run a script, with any HTTP method. | 8.18 Use of privileged utility programs |

The two request events come from the configuration key `watchedRequests`, and you can add other
endpoints to that key. The `outcome` of a request event comes from the HTTP status:

- `denied` for a status of 401 or 403, and for a redirect that Jahia sent before its session filter
  ran. Only such a redirect has a `reason`: `not_authenticated` or `not_authorized`.
- `failure` for another status of 400 or more, and for a request that ended with an exception.
- `success` in other cases.

An asynchronous request goes on after the servlet returned. The module records such a request when
the container ends it, with the status of that moment.

The module records that a call occurred, and who made it. The module does not record the body of
the request, so the script of a Groovy console call is not in the log.

### The settings of Jahia

Jahia reads `jahia.properties`, `jahia.node.properties` and its other settings when it starts. The
module then compares them with the settings of the last start. When at least one setting is not the
same, the module records one `JAHIA_SETTINGS_CHANGED` event. When nothing changed, there is no event.

The event gives the names of the settings, and never their values. The lists `detail.added`,
`detail.changed` and `detail.removed` hold the names. The fields `detail.addedCount`,
`detail.changedCount` and `detail.removedCount` give their numbers. When one line cannot hold all the
names, the module records several events. Each event then has the fields `detail.part` and
`detail.parts`, and gives the numbers of the whole change.

The module saves the new settings only when the events are in the log file. If Jahia stops before that,
or if the disk is full, the next start reports the same changes again.

The module compares the settings that Jahia uses, and not the text of the files. This has three effects:

- A setting that comes from an environment variable or from another properties file is included. The
  event does not tell which file a setting comes from.
- A new comment, or another order of the lines, gives no event.
- An update of Jahia can change its default values, and the event then lists these settings too.

To compare the settings, the module keeps a reference: the name of each setting and a keyed hash of
its value. The reference is the file `security-event-log/jahia-settings-<node>.properties` in the data
folder of Jahia (`digital-factory-data`). Each node of a cluster has its own file, and the `node` field
of the event names the node. An update of the module keeps the file.

The `reason` field of the event `JAHIA_SETTINGS_REFERENCE_CREATED` has one of these values:

| Reason | Meaning |
| -- | -- |
| `no_reference` | There was no file. This is normal at the first start of the module. At a later start, someone removed the file, or the node has a new identifier. The data folder can also be new, as in a new Docker container with no volume. The module could not compare the settings. |
| `unreadable_reference` | The file was there, but the module could not read it. The module could not compare the settings. |
| `reference_not_saved` | The module could not write the file, and the `outcome` is `failure`. The next start then compares with an older start, or finds no file. |

Treat a `JAHIA_SETTINGS_REFERENCE_CREATED` event that you do not expect as a possible change of the
settings.

### The log itself

| Event type | When the module records it | Control |
| -- | -- | -- |
| `AUDIT_LOG_STARTED`, `AUDIT_LOG_STOPPED` | The module started or stopped. | 8.15 Logging |
| `AUDIT_LOG_SETTINGS_CHANGED` | The configuration of the module changed. | 8.15 Logging |
| `AUDIT_LOG_SETTINGS_SAVED` | A user saved the settings with [the administration screen](#the-administration-screen) or with its API. | 8.15 Logging |
| `AUDIT_EVENTS_LOST` | The module lost events. The field `detail.count` gives their number. | 8.15 Logging |
| `AUDIT_LOG_FILES_DELETED` | The module deleted rotated files, because of their age or of their total size. | 8.15 Logging |

The event `AUDIT_LOG_FILES_DELETED` comes after the first line of the new file. The field
`detail.count` gives the number of files. The fields `detail.byAge` and `detail.bySize` give the
number for `retentionDays` and for `maxTotalSizeMb`. The fields `detail.oldestDay` and
`detail.newestDay` give the first day and the last day that the files held.

The module records an `AUDIT_LOG_SETTINGS_SAVED` event before it writes the configuration. The
`actor` field is the user who saved. The field `detail.changedKeys` lists the keys that changed.
For each of these keys, `detail.old.<key>` is the value before the save and `detail.new.<key>` is
the value after it. An empty list is written as `[]`.

A rule of `watchedRequests` with a condition is written without the value of the condition, such as
`TOOL_CALL:GET:/modules/tools/x.jsp?mode`. The field `detail.changedConditions` lists each rule that
is in the old list and in the new list with other values of its condition.

The field `detail.invalidKeys` lists the keys whose value in the configuration is not valid, or is
valid only in part. The event of a start, of a change of the configuration and of a save can have this
field. The module ignores a rule that is not valid, so `detail.old.watchedRequests` does not show it.

The `outcome` of this event is `success`. If the write then fails, the module records a second
event with the outcome `failure`. A save that changes no value gives no event.

Jahia applies the saved configuration a moment later, and the module then records
`AUDIT_LOG_SETTINGS_CHANGED`. A change of the file in `karaf/etc` gives this second event only,
because the module does not know who changed the file. The `OSGI_CONFIG_UPDATED` event of the same
change has the user, when the change came in an HTTP request.

While the key `enabled` is `false`, the module keeps the events of this table in memory, 16 at most.
It writes them when the log is on again, with the time and the user of the moment when they
occurred. The file therefore says who turned the log on again.

When more than 16 events wait, the module keeps the newest ones and counts the others in
`AUDIT_EVENTS_LOST`. When the module stops while events wait, these events are lost. The module then
writes an error with their number in the log of Jahia.

## The data that the module never writes

The module does not write a password, a token, a session identifier, a cookie or the value of an
`Authorization` header. These rules apply to each collector:

- The module reads the names of the changed JCR properties, and it does not read their values. The
  exceptions are the roles of an access control entry, the inheritance flag and the lock flag.
- The module reads the PID of an OSGi configuration, and it does not read the properties of the
  configuration.
- The module reads the values of the settings of Jahia at its start, to compute their keyed hashes. It
  writes no value, neither in the log nor in [the reference file](#the-settings-of-jahia).
- The module reads the method, the path and the status of an HTTP request. It never writes the
  body of a request. It reads a parameter or a header of a request only in these five cases:
  - The `username` parameter of a login form that Jahia rejected. The value goes to the `target`
    field.
  - The parameter that a rule of `watchedRequests` names. The module compares its value with the
    value of the rule, and does not write it.
  - The header that `clientIpHeader` names, when the connection comes from a trusted proxy.
  - The first word of the `Authorization` header, to find the name of the scheme. The module
    writes that word only when it is in a fixed list of schemes.
  - The user name of an `Authorization` header that starts with `Basic`. The module compares the
    name with the user of the request. The name goes to the `target` field of a failed login. The
    module clears the decoded header from memory, and the password never becomes a text.
- The module cuts the user name of a failed login at 100 characters.
- For an event of another module, the module drops a `detail` field whose name can be the name of
  a secret. [Names of secrets](#names-of-secrets) gives the rule.

The module cannot prove that a free text field of another module contains no secret. The module
that posts an event is responsible for the values of `target` and `reason`.

Set `logFailedLoginName` to `false` if your users sometimes type a password in the user name field
of the login form.

### Names of secrets

The module reads only the name of a property of another module to decide if the value can be a
secret. The rule has two steps:

1. The module cuts the name in words. A word ends at each character that is not a letter, and
   where a capital letter follows a small letter.
2. The module drops the property in each of these three cases:
   - The name contains a text of list 1.
   - One word of the name is in list 2, or the whole name is in list 2.
   - The whole name is in list 3.

The module ignores the case of the letters. For list 1 and for the whole name, the module also
ignores the characters `_`, `-` and `.`. The name `recovery_code` therefore contains
`recoverycode`.

List 1 contains texts:

```text
password       passwd            passphrase      passcode          passkey
pwd            pincode           secret          credential        userpass
newpass        oldpass           adminpass       userpin           recoverycode
backupcode     verificationcode  securitycode    onetimecode       authcode
otpcode        userotp           smsotp          mfacode           smscode
logincode      resetcode         activationcode  confirmationcode  scratchcode
authorization  authheader        bearer          jwt               token
cookie         jsessionid        sessionid       sessid            samlresponse
assertion      csrf              xsrf            signature         digest
apikey         accesskey         privatekey      signingkey        encryptionkey
masterkey      sharedkey         sessionkey      sshkey            hmackey
clientkey      aeskey            authkey
```

List 2 contains the words `otp`, `otps`, `totp`, `hotp`, `pin`, `nonce`, `pass`, `pw`, `sid` and
`cvv`.

List 3 contains the whole names `session`, `auth` and `key`.

These examples show the effect of the words:

- The module drops `otpCode`, `user_pin`, `OTP`, `userPass` and `new-pass`. The words `otp`, `pin`
  and `pass` are words of these names.
- The module keeps `notPublished`, `opinion`, `bypass` and `compass`. These names contain the
  letters of `otp`, of `pin` and of `pass`, but not as a word.
- The module drops `userpass`, `otpcode` and `SESSIONKEY`. Each of these names is one word, and
  list 1 contains the texts `userpass`, `otpcode` and `sessionkey`.
- The module keeps a name of one word that no list contains, such as `MYPIN`.
- Capital letters that come before a capital letter and a small letter are a word. The name
  `OTPValue` has the words `OTP` and `Value`.

The module prefers to drop a harmless property rather than to write a secret:

- It drops `tokenizer` and `signatureAlgorithm`, because they contain `token` and `signature`.
- It keeps `keyword`, `monkey`, `siteKey` and `sessionRef`, because `key` and `session` count only
  as a whole name.
- It keeps `statusCode`, `errorCode` and `countryCode`, because no list contains `code`.
- It keeps `tokenName`, which is a field of its own events.

A list of names can never be complete. The module keeps a name that means a secret only in some
modules. Examples are `code`, `seed`, `ticket`, `resetLink`, `licenseKey` and `deviceKey`. The
module that posts an event is responsible for its properties: it must not post a secret, under any
name.

The field `detail.ignoredProperties` lists each property that the module dropped. If the module
drops a property that you need, give the property another name. The class `FieldCleaner` holds the
lists.

## Configuration

The module installs the file `org.jahia.community.securityeventlog.cfg` in the `karaf/etc` folder
of Jahia. Jahia applies a change of this file without a restart. Each key is optional. A value that
is not valid takes its default, and the log of Jahia holds a warning.

| Key | Default | Effect |
| -- | -- | -- |
| `enabled` | `true` | The value `false` stops the record of every event. |
| `directory` | empty | The folder of the log file. An empty value means the log folder of Jahia. |
| `fileName` | `security-events.log` | The name of the active log file. |
| `maxFileSizeMb` | `50` | The module rotates the file when it reaches this size, and when the UTC day changes. |
| `retentionDays` | `0` | The number of days that the module keeps a rotated file. The value `0` sets no limit of age. |
| `maxTotalSizeMb` | `2048` | The largest total size of the rotated files. The value `0` sets no limit of size. |
| `filePermissions` | `rw-------` | The POSIX permissions of each log file. |
| `queueSize` | `10000` | The number of events that can wait for the disk. |
| `clientIpHeader` | empty | The header in which a reverse proxy gives the address of the client. |
| `trustedProxies` | empty | The addresses or CIDR ranges of the reverse proxies, separated by commas. |
| `watchedRequests` | see below | The HTTP requests to record, as a list of `EVENT_TYPE:METHOD:/path` items. |
| `logFailedLoginName` | `true` | The value `false` removes the user name from a `LOGIN_FAILURE` event. |

The default value of `watchedRequests` is
`PROVISIONING_API_CALL:POST:/modules/api/provisioning, GROOVY_CONSOLE_EXECUTION:*:/modules/tools/groovyConsole.jsp?runScript=true`.
The method `*` matches every method. A path matches the same path and every path below it. To
record no request, keep the key and give it an empty value.

You can write a character of the path as a UTF-8 escape, such as `%20` for a space. The module
compares the decoded path with the path of the request. The sign `+` is a plus sign, not a space.

The module ignores a rule whose event type is one that it records itself, such as `LOGIN_SUCCESS` or
a type that starts with `AUDIT_`. The two types of the default rules are the exception. The module
also ignores a rule whose path no request can have: a path with `//`, `/./`, `/../`, a `;` or a
control character. The warning in the log of Jahia and the field `detail.invalidKeys` of the event
`AUDIT_LOG_STARTED` name the key.

Before you upgrade from version 2.0.0, compare your rules with these limits.

The module accepts these values:

- `maxFileSizeMb`: 1 to 10240.
- `retentionDays`: 0 to 36500.
- `maxTotalSizeMb`: 0 to 1048576.
- `queueSize`: 100 to 1000000.
- `filePermissions`: `rw-`, then `r` or `-` for the group and for the others, such as `rw-r-----`.

A rule can end with `?name=value`. The rule then records only the requests in which the parameter
`name` has this value. The default rule of the Groovy console uses `?runScript=true`. The
console runs a script when a `GET` request or a `POST` request has this parameter.

## The administration screen

The server administration of Jahia has an entry **Security event log**, below **Configuration**.
The screen shows the settings of the module and saves a change of them. Its address is
`/jahia/administration/securityEventLog`.

A user needs the permission `securityEventLogAdmin` to see the entry and to use the screen. The
module installs the role `security-event-log-administrator`, which has this permission and the
access to the administration. Give the role to a user on the server, in **Users and Roles**. The
user `root` needs no role.

A user who has this permission can turn the log off. Give the role to as few users as you can.

The screen changes these keys: `enabled`, `logFailedLoginName`, `maxFileSizeMb`, `retentionDays`,
`maxTotalSizeMb`, `queueSize`, `clientIpHeader`, `trustedProxies` and `watchedRequests`. It shows
the path of the active file and the permissions of the files, and it cannot change them. To change
`directory`, `fileName` or `filePermissions`, change the file in `karaf/etc`. A web request that
could choose the folder and the name of a file that Jahia writes would be a risk for the server.

When you save, the server checks each value again:

- A number must be in the range that [Configuration](#configuration) gives.
- `clientIpHeader` has 64 characters at most, with letters, digits and hyphens only.
- `maxTotalSizeMb` is 0, or it is not lower than `maxFileSizeMb`.
- A list has 64 entries at most and 2048 characters at most. An entry has 512 characters at most,
  and it cannot contain a comma. These are the limits of a list in a line of the log, so the event
  of a save always shows the whole list.
- An entry of `trustedProxies` is an address or a CIDR range. The prefix of a range is 8 or more
  for IPv4, and 16 or more for IPv6.
- An entry of `watchedRequests` is a rule `EVENT_TYPE:METHOD:/path`. The method is `*` or 1 to 16
  letters. The path holds letters, digits and the signs `.`, `_`, `~`, `/`, `%` and `-` only, and
  each `%` starts a valid escape. The event type is not one that the module records itself. The
  parameter of a condition does not have the name of a secret, such as `token`.

The configuration file accepts more than the screen does. For example, Jahia replaces `${...}` in
the file by a system property or an environment variable, and the screen refuses these characters.

The screen sends only the values that you changed. A change that another administrator saved
while your screen was open therefore stays, unless you changed the same value. When the
configuration changes during the save itself, the server reads it again before it writes. After three
such changes in a row, the server saves nothing and the screen shows an error.

If one value is not valid, the server saves no part of the change, and the screen shows the error
below the field. For a list, the error names each entry that is not valid. The screen asks you to
confirm a save that turns the log off, and a save that lets the module delete log files.

The module writes the saved values to the file `org.jahia.community.securityeventlog.cfg`, and it
keeps the other lines of the file. Each save gives an `AUDIT_LOG_SETTINGS_SAVED` event, which
[The log itself](#the-log-itself) describes.

The texts of the screen are in English only.

### The GraphQL API

The screen uses a GraphQL API, which another client can use too. Each field needs the permission
`securityEventLogAdmin`.

```graphql
query {
    securityEventLog {
        settings {
            enabled logFile filePermissions maxFileSizeMb retentionDays maxTotalSizeMb queueSize
            clientIpHeader trustedProxies watchedRequests logFailedLoginName invalidKeys
            limits { key min max }
        }
    }
}

mutation {
    securityEventLog {
        saveSettings(retentionDays: 90, trustedProxies: ["10.0.0.0/8"]) {
            saved
            changedKeys
            errors { key item }
        }
    }
}
```

`saveSettings` changes only the keys that the call gives. The field `invalidKeys` of `settings`
lists the keys whose stored value is not valid. The field `errors` of the answer lists the keys
that the server refused, and `item` is the entry of a list that is not valid.

## The log files

The module creates the active file with read and write access for the user of Jahia only. If the
collector of your SIEM runs as another user of the same group, set `filePermissions` to
`rw-r-----`. The module refuses to write to a symbolic link.

The module renames the active file to `security-events-<date>.<number>.log` when the UTC day
changes, and when the file reaches `maxFileSizeMb`. Do not rotate the file with another tool, such
as `logrotate`.

Each failed login adds a line, and a client needs no account to fail a login. For that reason, the
rotated files have a total size limit, `maxTotalSizeMb`. When the rotated files are larger than the
limit, the module deletes the oldest ones. It then writes a warning in the log of Jahia and an
`AUDIT_LOG_FILES_DELETED` event in the file. It always keeps the newest rotated file, also when this
file alone is larger than the limit. Collect the file continuously, so that the SIEM has each event
before the module deletes its file.

The module does not send events over the network. Use the file collector of your SIEM to read the
active file, for example Filebeat, the Datadog Agent or the `imfile` module of rsyslog. Configure
the collector to parse each line as JSON and to use `timestamp` as the time of the event.

In a cluster, each Jahia node writes its own file, so collect the file of every node. Synchronise
the clocks of the nodes, as control 8.17 (Clock synchronisation) asks.

## The source address

The `sourceIp` field is the address that the servlet container gives for the connection. The
official Jahia Docker image configures the `RemoteIpValve` of Tomcat. With this valve, Tomcat
replaces the address of the connection with the `X-Forwarded-For` header when the connection comes
from a private address.

In the lab test, a client on the Docker network sent a false `X-Forwarded-For` header, and the
event contained the false address. Make sure that only your reverse proxy can reach the HTTP port
of Jahia.

When Tomcat has no `RemoteIpValve`, set `clientIpHeader` and `trustedProxies`. The module then
reads the header only when the connection comes from an address of `trustedProxies`.

## Events from another module

A module adds an event to the log when it posts an OSGi Event Admin event to a topic that starts
with `org/jahia/community/security/audit/`. The last part of the topic is the event type. The
module that posts the event needs no dependency on Security Event Log. If Security Event Log is not
installed, the Event Admin service drops the event and reports no error.

```java
@Reference
private EventAdmin eventAdmin;

void recordFactorReset(String administrator, String user, String clientAddress) {
    Map<String, Object> properties = new HashMap<>();
    properties.put("actor", administrator);
    properties.put("target", user);
    properties.put("outcome", "success");
    properties.put("sourceIp", clientAddress);
    properties.put("category", "mfa");
    properties.put("factor", "totp");
    eventAdmin.postEvent(new Event("org/jahia/community/security/audit/MFA_FACTOR_RESET", properties));
}
```

The contract of the topic is version 1.1, and it has these rules:

- The event type has 3 to 64 characters: capital letters, digits and underscores, and it starts
  with a letter. The module refuses a type that starts with `AUDIT_`. It counts each event of a
  refused type as lost. The log of Jahia names each of the first 100 refused types once.
- These properties become the fields of the same name: `actor`, `effectiveUser`, `target`, `site`,
  `path`, `sourceIp`, `outcome`, `reason`, `sessionRef`, `timestamp` and `category`.
- The `outcome` value is `success`, `failure` or `denied`. An event with no `outcome` has the
  outcome `success`. For every other value, the line has the outcome `unknown`, and
  `detail.ignoredProperties` lists `outcome`. When that value is a text, `detail.outcomeRaw` gives
  its first 64 characters. The module does not test that text for a secret, so never put a secret in
  `outcome`.
- The `timestamp` value is an ISO 8601 instant, such as `2026-12-23T09:00:00Z`. The default is the
  time at which Security Event Log received the event. When the event gives a `timestamp`, the field
  `detail.receivedAt` gives the time of reception. The module ignores a `timestamp` that is not
  valid, or that is before the year 1970 or after the year 9999. It also ignores a number, and does
  not list it, because the Event Admin service of Jahia adds one to each event with no `timestamp`.
- The `sessionRef` value is the SHA-256 hash of the session identifier, as 64 lowercase hexadecimal
  characters. The module ignores another value.
- The module removes from `path` the query string and everything after a `;` or a `#` character.
- Every other property becomes a field of `detail`. The module accepts 20 such fields for one
  event.
- The name of such a field has 1 to 64 characters: ASCII letters, digits, `_`, `-` and `.`. The
  module ignores a property with another name, and does not list it. It also ignores each name that
  starts with `event.`, `service.` or `bundle.`.
- A property value is a `String`, a `Number` or a `Boolean`. The module ignores a value of another
  type, and it never calls `toString()` on an object.
- The names `receivedAt`, `ignoredProperties` and `outcomeRaw` belong to the module. The module
  ignores a property that has one of these names.
- The module ignores a property whose name can be the name of a secret, as
  [Names of secrets](#names-of-secrets) describes.
- The list `detail.ignoredProperties` gives the names of the properties that the module ignored
  for one of these reasons.

Use `postEvent`, which is asynchronous, so that the log never slows the module that posts. The
Event Admin service delivers the event on another thread than the thread of the HTTP request. For
that reason, the module that posts must give `actor` and `sourceIp` itself.

Do not post a secret, and do not post a request or a session object.

Every bundle of the Jahia server can post to this topic, also with the type of an event of the
Jahia core, such as `LOGIN_SUCCESS`. The value `eventadmin` in the `source` field shows that an
event came from the topic and not from a collector of this module. Use the `source` field in the
detection rules of your SIEM.

The `source` field does not prove the origin of a line. A bundle can also post to the login topic
and to the logout topic of the Jahia core. The module cannot tell such an event from an event of
the core, so the line has the source `core`. A bundle that runs in the Jahia server has all the
rights of the server, and the module cannot stop it. A login through the login form of Jahia has a
`sourceIp` field and a `sessionRef` field. A `LOGIN_SUCCESS` line with neither field is a login
that the module could not link to an HTTP request: examine it.

### Modules that post events

These community modules post their events to the topic. Install one of them next to Security Event
Log, and its events are in the log. There is nothing to configure. The README of each module gives
the fields of its events and the cases in which it posts nothing.

| Module | Category | Event types | First version |
|--------|----------|-------------|---------------|
| [Session Manager](https://github.com/Jahia/jahia-session-manager) | `external` | `SESSION_TERMINATED`, `USER_SESSIONS_TERMINATED` | 1.0.0 |
| [Brute Force Login Protection](https://github.com/Jahia/brute-force-login-protection) | `brute-force` | `IP_BANNED`, `IP_UNBANNED`, `IP_BANS_CLEARED`, `IP_BLOCKED` | The first version after 3.1.4 |
| [MFA factors](https://github.com/Jahia/mfa-community-parent) | `mfa` | `MFA_CHECK_SUCCESS`, `MFA_CHECK_FAILURE`, `MFA_CHECK_REFUSED`, `MFA_ENROLLMENT_REQUIRED`, `MFA_FACTOR_ENROLLED`, `MFA_FACTOR_REMOVED`, `MFA_FACTOR_RESET`, `MFA_BACKUP_CODES_CHANGED`, `MFA_SITE_SETTINGS_CHANGED` | The first version after 0.5.0 |
| [Sudo](https://github.com/Jahia/jahia-sudo) | `sudo` | `SUDO_ELEVATION_STARTED`, `SUDO_ELEVATION_REFUSED`, `SUDO_ELEVATION_ENDED`, `SUDO_ELEVATIONS_REVOKED`, `SUDO_SESSION_INVALIDATED`, `SUDO_SETTINGS_CHANGED`, `SUDO_SETTINGS_REFUSED`, `ROOT_LOGIN_REFUSED` | The first version after 1.0.0 |
| [ClamAV Filter](https://github.com/Jahia/clamav-filter) | `malware` | `UPLOAD_REFUSED` | The first version after 1.1.1 |

A module that posts a new event follows the same rules for the names:

- The type names a fact that happened, in the past tense where it can, such as `IP_BANNED`.
- The field `actor` is the user who did the action, and `target` is the user, the address or the
  object that the action changed. An action of the module itself has no `actor`.
- The outcome `denied` is a request that the module refused, and `failure` is an action or a check
  that failed.
- A module that lets a client repeat an event at will puts a limit on it. Without a limit, the queue
  can become full, and the log then loses the events of the other modules too.

## Limits

- **Delivery.** The module writes events from a queue in memory. If Jahia stops abruptly, the
  events that wait in the queue are lost. If the queue is full, the module drops new events and
  counts them. The module records an `AUDIT_EVENTS_LOST` event as soon as the writer thread is
  free. While events still wait in the queue, the module records at most one such event every
  5 seconds. The count includes an event that the module cannot write as a line. A Java error can
  stop the write of one line, or the wait for the next line. The module then counts the line that
  it did not write and writes the error in the log of Jahia. The writer thread waits 200
  milliseconds and continues. If the writer thread ends while the log is active, the module writes
  an error in the log of Jahia. From then on, it counts each event as lost, until the module
  starts again or its configuration changes. The count of lost events is then incomplete. It does
  not include the lines that waited, and the file gets no report of the later losses.
- **Lost events.** A collector that cannot read or build an event counts it as lost, and the
  `AUDIT_EVENTS_LOST` event includes it. The count also includes an event on the login topic that
  names no Jahia user. The count can be higher than the number of lost events. For example, a stop can
  interrupt a slow write whose line is already in the file.
  When the module cannot read the changes of one save of the repository, it counts each change of
  the save. When the configuration changes, the old writer has 5 seconds to write the lines that
  wait. The new writer reports the lines that still waited after that time. One write can still go on
  one second later. If it fails, the next loss report includes its event. If the disk never answers,
  no loss report includes this event, and the log of Jahia has an error about it.
- **Authorization headers.** Three rejected credentials give no `LOGIN_FAILURE` event. The first
  is a wrong `Basic` password for the user that the session of the request already has: the
  request ends as that user. The module compares the two names without the case of the letters,
  so this case includes an account whose name differs only by the case. The second is a header of another scheme, for example a personal API
  token, on a request that ends with a user. The third is a `Basic` header that names a user with
  the text ` impersonator `, on a request that ends with a user. The module expects that the Basic
  valve of Jahia is active, as it is by default.
- **Basic header of a proxy.** Some front proxies ask for a `Basic` credential of their own and
  send the header on to Jahia. Jahia rejects that credential, because the account is not a Jahia
  user. Each request of a user with a session then gives a `LOGIN_FAILURE` event. Configure the
  proxy so that it removes its `Authorization` header before it sends the request to Jahia.
- **Writer start.** A change of the configuration creates a new writer thread. If the thread cannot
  start, for example because the system cannot create a thread, the module accepts events that
  nobody writes. These events are lost. The module counts them at the next change of the
  configuration, and the new writer reports them. Until that change, the module writes no error of
  its own.
- **Names of secrets.** The rule of [Names of secrets](#names-of-secrets) uses lists, and a list can
  never be complete. Some names of one word and some synonyms still pass, for example
  `currentpass`, `pswd`, `creds` and `privKey`. The module that posts an event stays responsible:
  it must not send a secret.
- **Session expiry.** The module records a `LOGOUT` event only when a user uses the logout URL. A
  session that expires produces no event.
- **Login events.** The `LOGIN_SUCCESS` and `LOGOUT` events depend on the Jahia properties
  `fireLoginEvent` and `fireLogoutEvent`, which are `true` by default.
- **Settings of Jahia.** The module compares the settings only at a start, so it does not see a change
  of a file before Jahia restarts. The event has the time of the start, and not the time of the change.
  It has no `actor`, because the module cannot know who changed the file. While `enabled` is `false`,
  the module compares nothing and keeps the reference. The next start with `enabled` set to `true`
  reports the changes.
- **Names of the settings.** A line that is wrong in a properties file can give a wrong name. For
  example, a value on two lines needs a `\` at the end of the first line. Without it, Jahia reads the
  second line as another setting, and the start of that line is in the log as a name.
- **Reference of the settings.** The reference file holds the key of its hashes. A person who reads the
  file can try to guess a short password, so protect the file and its backups as you protect
  `jahia.properties`. On Linux and macOS, only the user of Jahia can read the file. On Windows, the file
  has the permissions of its folder. A person who can write to the data
  folder can also replace the reference. The event does not replace a file integrity tool, such as AIDE
  or Tripwire.
- **System sessions.** Jahia makes some changes with a system session, for example the removal of
  a user. The event then has `detail.jcrSession` set to `system`. Its `actor` is the user that the
  session names. When the session names no user, `actor` is the user of the HTTP request, or
  `system` when the change did not occur in a request.
- **Workspace.** The module observes the `default` workspace of the JCR repository.
- **Cluster.** A Jahia node records the changes that it made itself. The node does not record a
  change that another node made, because the other node records that change in its own file. Each
  node writes its own file, so a collector must read the file of each node. Jahia copies a save of
  the settings to the other nodes, in about one second on the test cluster. Only the node that
  served the save records `AUDIT_LOG_SETTINGS_SAVED`, with the user. Each other node records
  `AUDIT_LOG_SETTINGS_CHANGED` and `OSGI_CONFIG_UPDATED`, with no user.
- **Replacement of the module.** A request that stops or replaces the module is not recorded as a
  watched request. An example is a call to the provisioning API that installs a new version of the
  module. The old version cannot write the line, because its log is already closed. The file then
  contains `AUDIT_LOG_STOPPED` and `AUDIT_LOG_STARTED` events. In the test on a cluster, these
  events named no user. The log of Jahia can contain a warning with the method and the path of the
  request. The module does not write this warning in each case.
- **Requests inside the server.** The module compares `watchedRequests` with the request that the
  client sent. When a servlet forwards the request to another path, or includes another path, the
  module does not compare that second path. Write the rule for the path that the client uses.
- **Condition of a rule.** The condition `?name=value` reads the parameters of the request: the
  query string, and the body of a form. A servlet can read the body itself, as a stream. The
  container then gives no parameter of that body, and the condition does not see it. For such a
  servlet, write a rule with no condition.
- **Asynchronous requests.** Only unit tests cover the record of an asynchronous request.
- **Early refusals.** A request that Jahia refuses before its session filter is recorded only when
  `watchedRequests` lists its path.
- **Elevated users.** With the `jahia-sudo` module, the module reads the real user from two request
  attributes of `jahia-sudo`. Outside a request, an event has no real user. The module does not
  read the logging key `sudo`, because a user name can contain the separator of that key. No test
  covers this case with `jahia-sudo` installed.
- **Deployment.** Jahia changes its authentication pipeline when this module starts or stops. A
  request that Jahia authenticates at that moment can run one authentication valve twice.
- **Administration screen.** The module does not start on a server whose `app-shell` is older than
  4.1.0, and it then records no event. The events that wait while the log is off are lost if the
  module or Jahia stops before the log is on again.
- **Other tools.** The default rules watch the provisioning API and the Groovy console. The other
  pages of the Jahia tools are recorded only if you add a rule for them to `watchedRequests`.

## Tests

The unit tests run with `mvn test`, with a Java 11 JDK. They are 409 tests, and JaCoCo reports a
line coverage of 97.2 %. The same command runs the 67 tests of the administration screen with
Vitest, which reports a line coverage of 99.6 %.

The folder `tests` contains an end-to-end suite of 52 Cypress tests, which uses the `@jahia/cypress`
harness and Docker. Each test does an action on a running Jahia, then reads the log file and looks
for the event. Eleven of the tests use the administration screen in a browser. Five specs act as a
user who is not `root`. [`tests/README.md`](tests/README.md) gives the commands.

The folder `tests/lab` contains a scenario for a Jahia lab of Cortex. The scenario creates two test
users, changes their rights, calls the administration endpoints and removes the users. The script
`verify.py` then checks that the log contains 32 expected events. It also checks that no line
contains a secret of the scenario. `tests/lab/run.sh` gives the command.

The same folder contains a scenario for a cluster. The script `tests/lab/cluster-run.sh` needs a
Cortex lab of the configuration `jahia/cluster`. The script `cluster_check.py` then makes 36 checks
on two nodes and on the load balancer:

- Each node gives the same settings and serves the files of the screen.
- A save on one node reaches the other node, and the configuration file of each node has the value.
- Only the node that served the save records `AUDIT_LOG_SETTINGS_SAVED`.
- When a save on one node turns the log off, the other node stops its records of failed logins.
  The other node records them again when a save turns the log on.

The folder `tests/screen-reader` contains a test with a screen reader. The script `run.sh` starts
a container with a virtual display, the Orca screen reader and Chromium. A scenario then uses the
screen with the keyboard only:

- It reads the headings and the facts about the files.
- It goes through the nine fields and the two buttons.
- It types a value that is not valid, then a value that needs a confirmation.
- It gives each of the two answers to the question, and saves a change.

The scenario reads each phrase that Orca speaks, and makes 19 checks on these phrases. For each
field, Orca must say the label, the role, the state and the help text. Orca must also say the
error of a field, each status message, and the question with its two answers.

The Cypress suite passed on Jahia 8.2.3.12 with `app-shell` 4.1.0, on a standalone node. The
cluster scenario passed on the same versions, with one processing node, one browsing node and a
load balancer. The screen reader test passed on that cluster, with Orca 43.1 and Chromium 156. The
first lab scenario passed on an earlier build of 1.0.0, and nobody ran it on a later version.

The screen reader test has limits. It uses one screen reader and one browser, on Linux: nobody
tested the screen with NVDA, JAWS or VoiceOver. The test reads the phrases in the debug file of
Orca, so nobody listened to the speech, and the braille output is off. The loading message stays on
the screen for less than one second, and Orca does not say it on each run.

No test covers a single sign-on login, or the rotation of the file on a real server. No test uses
the screen with `app-shell` 5. Only unit tests cover a change of the external permissions of a
role: no test changes them on a running Jahia.

## Security and license

[`SECURITY.md`](SECURITY.md) tells how to report a vulnerability. The module has the MIT license, as
[`LICENSE.txt`](LICENSE.txt) states.

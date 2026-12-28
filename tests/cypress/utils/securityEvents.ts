/**
 * Access to the security event log from a spec.
 *
 * The module has no HTTP API, and its file is in the container of Jahia. A Groovy script, which the
 * provisioning API runs, reads the file. Each read is itself a PROVISIONING_API_CALL event, so a
 * spec looks for an event after a line number, and never for "the last event".
 */

export interface SecurityEvent {
    eventType: string;
    detail?: Record<string, unknown>;
    [field: string]: unknown;
}

export interface LogSnapshot {
    file: string;
    total: number;
    permissions: string;
    lines: string[];
}

/** The expected value of each field. A dot reads a field of "detail". Null expects no such field. */
export type ExpectedFields = Record<string, string | null>;

const READ_SCRIPT = 'groovy/readSecurityEvents.groovy';
const NO_LINE = 1_000_000_000;
const POLL_ATTEMPTS = 20;
const POLL_INTERVAL_MS = 500;
const SECRET_LENGTH = 24;
const BASE_36 = 36;

/** A value that no other text of the log can contain, for a password or for a canary. */
export const randomSecret = (): string =>
    'Cy' + Cypress._.times(SECRET_LENGTH, () => Cypress._.random(BASE_36 - 1).toString(BASE_36)).join('');

/** The lines of the log from the line `fromLine`, which counts from 0. */
export const readLog = (fromLine = 0): Cypress.Chainable<LogSnapshot> =>
    cy.executeGroovy(READ_SCRIPT, {FROM_LINE: String(fromLine)})
        .then((result: string) => JSON.parse(result) as LogSnapshot);

/** The number of lines in the log now. A spec reads it before the action that it tests. */
export const currentLine = (): Cypress.Chainable<number> => readLog(NO_LINE).then(snapshot => snapshot.total);

export const parseEvents = (snapshot: LogSnapshot): SecurityEvent[] =>
    snapshot.lines.map(line => JSON.parse(line) as SecurityEvent);

const DETAIL_PREFIX = 'detail.';

/** A key of the detail object can hold a dot, such as "old.queueSize": the name after "detail." is one key. */
const fieldOf = (event: SecurityEvent, name: string): unknown => {
    if (name.startsWith(DETAIL_PREFIX)) {
        const detail = (event as unknown as {detail?: Record<string, unknown>}).detail;
        return detail ? detail[name.slice(DETAIL_PREFIX.length)] : undefined;
    }

    return (event as unknown as Record<string, unknown>)[name];
};

export const matches = (event: SecurityEvent, expected: ExpectedFields): boolean =>
    Object.keys(expected).every(name => {
        const actual = fieldOf(event, name);
        return expected[name] === null ? actual === undefined : String(actual) === expected[name];
    });

export const eventsLike = (events: SecurityEvent[], expected: ExpectedFields): SecurityEvent[] =>
    events.filter(event => matches(event, expected));

/**
 * Waits for an event with the expected fields after the line `fromLine`. The module writes its file
 * from another thread, so the line can come a moment after the action.
 */
export const findEvent = (
    fromLine: number,
    expected: ExpectedFields,
    attempts = POLL_ATTEMPTS
): Cypress.Chainable<SecurityEvent> =>
    readLog(fromLine).then(snapshot => {
        const events = parseEvents(snapshot);
        const found = eventsLike(events, expected)[0];
        if (found || attempts <= 1) {
            const seen = events.map(event => `${event.eventType}/${event.outcome}`).join(', ');
            expect(found, `event ${JSON.stringify(expected)} among [${seen}]`).to.not.equal(undefined);
            return cy.wrap(found, {log: false});
        }

        // The spec polls a file that another thread writes: there is no request or element to wait for.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        return cy.wait(POLL_INTERVAL_MS, {log: false}).then(() => findEvent(fromLine, expected, attempts - 1));
    });

/** Fails when a line of the whole log contains one of the values. */
export const expectAbsentFromLog = (values: Record<string, string>): void => {
    readLog().then(snapshot => {
        const text = snapshot.lines.join('\n');
        Object.keys(values).forEach(name => {
            expect(text.includes(values[name]), `the log contains ${name}`).to.equal(false);
        });
    });
};

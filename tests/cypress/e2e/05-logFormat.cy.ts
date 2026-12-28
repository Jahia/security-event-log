import {eventsLike, parseEvents, readLog} from '../utils/securityEvents';

// This spec runs last: it reads every line that the other specs made the module write.
describe('Format of the log file', () => {
    const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
    const UTC_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
    const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
    const EVENT_TYPE = /^[A-Z][A-Z0-9_]{2,63}$/;
    const OUTCOMES = ['success', 'failure', 'denied', 'unknown'];
    const CONTEXTS = ['request', 'background'];
    const SOURCES = ['core', 'valve', 'jcr', 'osgi', 'settings', 'request', 'eventadmin', 'security-event-log'];

    const isText = (value: unknown): boolean => typeof value === 'string' && value !== '';

    /** The fields of one line that break the format. One assertion for each line would take minutes. */
    const problemsOf = (line: string): string[] => {
        if (!PRINTABLE_ASCII.test(line)) {
            return ['a character that is not printable ASCII'];
        }

        const event = JSON.parse(line);
        const checks: Record<string, boolean> = {
            timestamp: UTC_INSTANT.test(event.timestamp),
            schemaVersion: event.schemaVersion === '2.0',
            eventId: UUID.test(event.eventId),
            eventType: EVENT_TYPE.test(event.eventType),
            category: isText(event.category),
            outcome: OUTCOMES.includes(event.outcome),
            context: CONTEXTS.includes(event.context),
            source: SOURCES.includes(event.source),
            node: isText(event.node),
            // The field is absent, or it is the last field and it lists names of fields.
            truncated: event.truncated === undefined ||
                (Array.isArray(event.truncated) && event.truncated.length > 0 && event.truncated.every(isText) &&
                    Object.keys(event).pop() === 'truncated')
        };
        return Object.keys(checks).filter(field => !checks[field]);
    };

    it('writes each event as one line of JSON, in printable ASCII, with the required fields', () => {
        readLog().then(snapshot => {
            expect(snapshot.total, 'number of lines').to.be.greaterThan(0);

            const problems = snapshot.lines
                .map((line, index) => ({line: index + 1, fields: problemsOf(line)}))
                .filter(result => result.fields.length > 0);

            expect(problems, 'lines that break the format').to.deep.equal([]);
        });
    });

    it('gives each event its own identifier', () => {
        readLog().then(snapshot => {
            const identifiers = parseEvents(snapshot).map(event => event.eventId);

            expect(new Set(identifiers).size).to.equal(identifiers.length);
        });
    });

    it('lets only the user of Jahia read the file', () => {
        readLog().its('permissions').should('eq', 'rw-------');
    });

    it('says in the file when the log started', () => {
        readLog().then(snapshot => {
            const starts = eventsLike(parseEvents(snapshot), {eventType: 'AUDIT_LOG_STARTED', source: 'security-event-log'});

            expect(starts).to.not.have.length(0);
        });
    });
});

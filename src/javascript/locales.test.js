import {describe, expect, it} from 'vitest';
import texts from '../main/resources/javascript/locales/en.json';

/** @returns each group of texts of the file that holds a plural key, with the base name of the key */
const pluralKeys = (group, found = []) => {
    Object.keys(group).forEach(key => {
        if (typeof group[key] === 'object') {
            pluralKeys(group[key], found);
        } else if (key.endsWith('_one')) {
            found.push({group, name: key.slice(0, -'_one'.length)});
        }
    });
    return found;
};

describe('the texts of the screen', () => {
    it('give each plural text in the form of app-shell 4 and in the form of app-shell 5', () => {
        const plurals = pluralKeys(texts);

        expect(plurals.length).toBeGreaterThan(0);
        plurals.forEach(({group, name}) => {
            // The i18next of app-shell 4 reads "key" and "key_plural". The one of app-shell 5 reads "key_one" and "key_other".
            expect(group[name], name).toBe(group[`${name}_one`]);
            expect(group[`${name}_plural`], `${name}_plural`).toBe(group[`${name}_other`]);
            expect(group[`${name}_other`], `${name}_other`).toBeTruthy();
        });
    });
});

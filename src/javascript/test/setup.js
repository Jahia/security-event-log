import {afterEach} from 'vitest';
import {cleanup} from '@testing-library/react';
import i18next from 'i18next';
import {initReactI18next} from 'react-i18next';
import en from '../../main/resources/javascript/locales/en.json';

// The tests use the real texts, so a key that the locale file does not hold fails a test.
export const missingKeys = [];

i18next.use(initReactI18next).init({
    lng: 'en',
    fallbackLng: 'en',
    ns: ['security-event-log'],
    defaultNS: 'security-event-log',
    resources: {en: {'security-event-log': en}},
    interpolation: {escapeValue: false},
    saveMissing: true,
    missingKeyHandler: (languages, namespace, key) => missingKeys.push(key)
});

afterEach(() => {
    cleanup();
});

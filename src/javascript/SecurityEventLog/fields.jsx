import React from 'react';
import styles from './SettingsScreen.module.css';

const NAMESPACE = 'sel';

/** @returns the identifier of the control of a field, which the tests and the labels use */
export const fieldId = name => `${NAMESPACE}-${name}`;

const describedBy = (name, hasError) => `${fieldId(name)}-hint${hasError ? ` ${fieldId(name)}-error` : ''}`;

/** The text of an error, in a region that a screen reader announces when the text changes. */
const FieldError = ({name, error}) => (
    <p id={`${fieldId(name)}-error`} className={styles.sel_fieldError} aria-live="polite" aria-atomic="true">
        {error || ''}
    </p>
);

/** A check box with its label and its hint. */
export const CheckboxField = React.forwardRef(({name, label, hint, checked, onChange}, ref) => (
    <div className={styles.sel_field}>
        <label className={styles.sel_checkbox} htmlFor={fieldId(name)}>
            <input
                ref={ref}
                type="checkbox"
                id={fieldId(name)}
                checked={checked}
                aria-describedby={`${fieldId(name)}-hint`}
                onChange={event => onChange(name, event.target.checked)}
            />
            <span>{label}</span>
        </label>
        <p id={`${fieldId(name)}-hint`} className={styles.sel_hint}>{hint}</p>
    </div>
));
CheckboxField.displayName = 'CheckboxField';

/** A text field on one line. A number uses it too: inputMode shows the keys of the digits. */
export const TextField = React.forwardRef(({name, label, hint, value, error, inputMode, onChange}, ref) => (
    <div className={styles.sel_field}>
        <label className={styles.sel_label} htmlFor={fieldId(name)}>{label}</label>
        <p id={`${fieldId(name)}-hint`} className={styles.sel_hint}>{hint}</p>
        <input
            ref={ref}
            type="text"
            id={fieldId(name)}
            className={inputMode === 'numeric' ? `${styles.sel_input} ${styles['sel_input--number']}` : styles.sel_input}
            inputMode={inputMode}
            autoComplete="off"
            spellCheck="false"
            value={value}
            aria-invalid={error ? 'true' : undefined}
            aria-describedby={describedBy(name, Boolean(error))}
            onChange={event => onChange(name, event.target.value)}
        />
        <FieldError name={name} error={error}/>
    </div>
));
TextField.displayName = 'TextField';

/** A list, with one entry on each line. */
export const ListField = React.forwardRef(({name, label, hint, value, error, onChange}, ref) => (
    <div className={styles.sel_field}>
        <label className={styles.sel_label} htmlFor={fieldId(name)}>{label}</label>
        <p id={`${fieldId(name)}-hint`} className={styles.sel_hint}>{hint}</p>
        <textarea
            ref={ref}
            id={fieldId(name)}
            className={styles.sel_textarea}
            rows={5}
            autoComplete="off"
            spellCheck="false"
            value={value}
            aria-invalid={error ? 'true' : undefined}
            aria-describedby={describedBy(name, Boolean(error))}
            onChange={event => onChange(name, event.target.value)}
        />
        <FieldError name={name} error={error}/>
    </div>
));
ListField.displayName = 'ListField';

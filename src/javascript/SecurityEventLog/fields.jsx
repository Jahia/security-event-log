import React from 'react';
import PropTypes from 'prop-types';
import styles from './SettingsScreen.module.css';

const NAMESPACE = 'sel';

/** @returns the identifier of the control of a field, which the tests and the labels use */
export const fieldId = name => `${NAMESPACE}-${name}`;

// A screen reader reads the error before the hint, which is longer.
const describedBy = (name, hasError) => {
    const hint = `${fieldId(name)}-hint`;
    return hasError ? `${fieldId(name)}-error ${hint}` : hint;
};

/**
 * The text of an error. It is no live region: the form moves the focus to the first field that is
 * not valid, and a screen reader then reads the error as the description of the field.
 */
const FieldError = ({name, error}) => (error ? (
    <p id={`${fieldId(name)}-error`} className={styles.sel_fieldError}>{error}</p>
) : null);
FieldError.propTypes = {
    name: PropTypes.string.isRequired,
    error: PropTypes.string
};

// What each field takes.
const FIELD_PROPS = {
    name: PropTypes.string.isRequired,
    label: PropTypes.string.isRequired,
    hint: PropTypes.string.isRequired,
    onChange: PropTypes.func.isRequired
};

/** A check box with its label and its hint. */
export const CheckboxField = React.forwardRef(({name, label, hint, isChecked, onChange}, ref) => (
    <div className={styles.sel_field}>
        <label className={styles.sel_checkbox} htmlFor={fieldId(name)}>
            <input
                ref={ref}
                type="checkbox"
                id={fieldId(name)}
                checked={isChecked}
                aria-describedby={`${fieldId(name)}-hint`}
                onChange={event => onChange(name, event.target.checked)}
            />
            <span>{label}</span>
        </label>
        <p id={`${fieldId(name)}-hint`} className={styles.sel_hint}>{hint}</p>
    </div>
));
CheckboxField.displayName = 'CheckboxField';
CheckboxField.propTypes = {
    ...FIELD_PROPS,
    isChecked: PropTypes.bool.isRequired
};

/** A text field on one line. A number uses it too: inputMode shows the keys of the digits. */
export const TextField = React.forwardRef(({name, label, hint, value, error, inputMode, isRequired, onChange}, ref) => (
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
            aria-required={isRequired ? 'true' : undefined}
            aria-invalid={error ? 'true' : undefined}
            aria-describedby={describedBy(name, Boolean(error))}
            onChange={event => onChange(name, event.target.value)}
        />
        <FieldError name={name} error={error}/>
    </div>
));
TextField.displayName = 'TextField';
TextField.propTypes = {
    ...FIELD_PROPS,
    value: PropTypes.string.isRequired,
    error: PropTypes.string,
    inputMode: PropTypes.string,
    isRequired: PropTypes.bool
};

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
ListField.propTypes = {
    ...FIELD_PROPS,
    value: PropTypes.string.isRequired,
    error: PropTypes.string
};

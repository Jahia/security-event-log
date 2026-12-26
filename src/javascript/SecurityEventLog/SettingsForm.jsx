import React, {useEffect, useMemo, useRef, useState} from 'react';
import PropTypes from 'prop-types';
import {useMutation} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {SAVE_SETTINGS} from './settings.gql';
import {ConfirmQuestion} from './ConfirmQuestion';
import {SettingsFields} from './SettingsFields';
import {settingsShape} from './shapes';
import {
    FIELD_ORDER,
    firstInvalidField,
    isDirty,
    limitsByKey,
    rebase,
    riskyChanges,
    serverErrors,
    storedForm,
    toForm,
    toVariables,
    validate
} from './form';

const NAMESPACE = 'security-event-log';
const STATUS_CLASS = {
    saving: 'sel_alert--info',
    saved: 'sel_alert--success',
    unchanged: 'sel_alert--info',
    reverted: 'sel_alert--info',
    notSaved: 'sel_alert--info',
    invalid: 'sel_alert--error',
    saveError: 'sel_alert--error'
};
const SAVE_BUTTON = 'save';

/**
 * The form of the settings. The server checks each value again and records each change.
 *
 * @param settings the stored settings
 * @param onSaved  loads the stored settings again; the form calls it after each save that succeeded
 */
export const SettingsForm = ({settings, onSaved}) => {
    const {t} = useTranslation(NAMESPACE);
    const loaded = useMemo(() => toForm(settings), [settings]);
    const limits = useMemo(() => limitsByKey(settings.limits), [settings]);
    // The values of the form, and the ones that it compares them with: the stored settings as the form knows them.
    const [{baseline, form}, setValues] = useState({baseline: loaded, form: loaded});
    const [errors, setErrors] = useState({});
    // The number changes at each message, so the same message twice in a row is announced twice.
    const [status, setStatus] = useState({name: null, number: 0});
    const [risks, setRisks] = useState([]);
    // The control that takes the focus after the next render: a field with an error, or a button.
    const [focusRequest, setFocusRequest] = useState({target: null, number: 0});
    const controls = useRef({});
    const [saveSettings, {loading: saving}] = useMutation(SAVE_SETTINGS);
    const isConfirming = risks.length > 0;
    const canReset = !saving && isDirty(baseline, form);

    // New stored values replace the old ones. A field that the user changed in the meantime keeps its value.
    useEffect(() => {
        setValues(previous => (previous.baseline === loaded ?
            previous :
            {baseline: loaded, form: rebase(previous.baseline, previous.form, loaded)}));
    }, [loaded]);

    // The focus moves after the render, when the field already has its error and its state.
    useEffect(() => {
        if (focusRequest.target) {
            controls.current[focusRequest.target]?.focus();
        }
    }, [focusRequest]);

    const refOf = name => element => {
        controls.current[name] = element;
    };

    const say = name => setStatus(previous => ({name, number: previous.number + 1}));
    const moveFocusTo = target => setFocusRequest(previous => ({target, number: previous.number + 1}));

    const handleChange = (name, value) => {
        setValues(previous => ({...previous, form: {...previous.form, [name]: value}}));
        // The error of a field goes away when the user changes its value.
        setErrors(previous => Object.fromEntries(Object.entries(previous).filter(([field]) => field !== name)));
        say(null);
        setRisks([]);
    };

    const showErrors = found => {
        setErrors(found);
        setStatus(previous => ({name: 'invalid', number: previous.number + 1, count: Object.keys(found).length}));
        moveFocusTo(firstInvalidField(found));
    };

    const save = async () => {
        say('saving');
        const sent = form;
        // The server logs the cause of a failure. The screen says only that nothing is saved.
        const result = await saveSettings({variables: toVariables(baseline, sent, settings.invalidKeys)}).catch(() => null);
        if (result === null) {
            say('saveError');
            return;
        }

        const answer = result.data?.securityEventLog?.saveSettings;

        if (answer?.saved) {
            setErrors({});
            // The saved values are the ones to compare with from now on, also when the reload fails.
            const stored = storedForm(sent);
            setValues(previous => ({baseline: stored, form: rebase(sent, previous.form, stored)}));
            say(answer.changedKeys.length > 0 ? 'saved' : 'unchanged');
            // A reload that fails must not hide that the save succeeded: the form keeps its values.
            await Promise.resolve(onSaved()).catch(() => undefined);
        } else if (answer?.errors?.length > 0) {
            showErrors(serverErrors(answer.errors, limits));
        } else {
            say('saveError');
        }
    };

    const handleSubmit = event => {
        event.preventDefault();
        if (saving || isConfirming) {
            return;
        }

        const found = validate(form, limits);
        if (Object.keys(found).length > 0) {
            showErrors(found);
            return;
        }

        setErrors({});
        const risky = riskyChanges(baseline, form);
        if (risky.length > 0) {
            say(null);
            setRisks(risky);
            // The question takes the focus, on the answer that changes nothing.
            moveFocusTo('confirm-cancel');
            return;
        }

        save();
    };

    // The question goes away with the button that has the focus: the save button takes the focus.
    const closeQuestion = () => {
        setRisks([]);
        moveFocusTo(SAVE_BUTTON);
    };

    const handleCancel = () => {
        closeQuestion();
        say('notSaved');
    };

    const handleConfirm = () => {
        closeQuestion();
        save();
    };

    const handleReset = () => {
        if (!canReset) {
            return;
        }

        setValues(previous => ({...previous, form: previous.baseline}));
        setErrors({});
        setRisks([]);
        say('reverted');
    };

    // The warning names a key as the screen names it, and keeps the key of the file beside it.
    const nameOf = key => {
        if (!FIELD_ORDER.includes(key)) {
            return key;
        }

        const label = t(`field.${key}.label`);
        return `${label} (${key})`;
    };

    return (
        <form noValidate className={styles.sel_form} onSubmit={handleSubmit}>
            {settings.invalidKeys.length > 0 && (
                <p className={`${styles.sel_alert} ${styles['sel_alert--warning']}`} data-sel-role="invalid-keys">
                    {t('warning.invalidKeys', {keys: settings.invalidKeys.map(nameOf).join(', ')})}
                </p>
            )}

            <SettingsFields
                settings={settings}
                form={form}
                limits={limits}
                errors={errors}
                refOf={refOf}
                onChange={handleChange}
            />

            <div className={styles.sel_footer}>
                {/* An output element is a status region: a screen reader announces the text that it receives. */}
                <output className={styles.sel_status} data-sel-role="status">
                    {status.name && (
                        <span key={status.number} className={`${styles.sel_alert} ${styles[STATUS_CLASS[status.name]]}`}>
                            {t(`status.${status.name}`, {count: status.count})}
                        </span>
                    )}
                </output>
                {isConfirming && (
                    <ConfirmQuestion
                        risks={risks}
                        cancelRef={refOf('confirm-cancel')}
                        onCancel={handleCancel}
                        onConfirm={handleConfirm}
                    />
                )}
                {/* The two buttons stay in the page and keep the focus: aria-disabled says when one does nothing. */}
                <div className={styles.sel_actions} hidden={isConfirming}>
                    <button
                        ref={refOf(SAVE_BUTTON)}
                        type="submit"
                        className={`${styles.sel_button} ${styles['sel_button--primary']}`}
                        aria-disabled={saving ? 'true' : undefined}
                        data-sel-role="save"
                    >
                        {t('label.save')}
                    </button>
                    <button
                        type="button"
                        className={styles.sel_button}
                        aria-disabled={canReset ? undefined : 'true'}
                        data-sel-role="reset"
                        onClick={handleReset}
                    >
                        {t('label.reset')}
                    </button>
                </div>
            </div>
        </form>
    );
};

SettingsForm.propTypes = {
    settings: settingsShape.isRequired,
    onSaved: PropTypes.func.isRequired
};

export default SettingsForm;

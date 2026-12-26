import React, {useEffect, useMemo, useRef, useState} from 'react';
import {useMutation} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {SAVE_SETTINGS} from './settings.gql';
import {CheckboxField, ListField, TextField} from './fields';
import {
    firstInvalidField,
    isDirty,
    isStopping,
    limitsByKey,
    NUMBER_KEYS,
    serverErrors,
    toForm,
    toVariables,
    validate
} from './form';

const NAMESPACE = 'security-event-log';
const STATUS_CLASS = {
    saved: 'sel_alert--success',
    unchanged: 'sel_alert--info',
    invalid: 'sel_alert--error',
    saveError: 'sel_alert--error'
};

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
    const [form, setForm] = useState(loaded);
    const [errors, setErrors] = useState({});
    const [status, setStatus] = useState(null);
    const [isConfirming, setIsConfirming] = useState(false);
    const fieldRefs = useRef({});
    const cancelRef = useRef(null);
    const [saveSettings, {loading: saving}] = useMutation(SAVE_SETTINGS);

    // The form shows the stored values again after each save.
    useEffect(() => {
        setForm(loaded);
    }, [loaded]);

    // The question takes the focus when it appears, on the answer that changes nothing.
    useEffect(() => {
        if (isConfirming) {
            cancelRef.current?.focus();
        }
    }, [isConfirming]);

    const refOf = name => element => {
        fieldRefs.current[name] = element;
    };

    const handleChange = (name, value) => {
        setForm(previous => ({...previous, [name]: value}));
        setStatus(null);
        setIsConfirming(false);
    };

    const showErrors = found => {
        setErrors(found);
        setStatus('invalid');
        fieldRefs.current[firstInvalidField(found)]?.focus();
    };

    const save = async () => {
        setIsConfirming(false);
        let answer;
        try {
            const result = await saveSettings({variables: toVariables(form)});
            answer = result.data?.securityEventLog?.saveSettings;
        } catch (_) {
            // The server logs the cause. The screen says only that nothing is saved.
            setStatus('saveError');
            return;
        }

        if (answer?.saved) {
            setErrors({});
            setStatus(answer.changedKeys.length > 0 ? 'saved' : 'unchanged');
            // A reload that fails must not hide that the save succeeded: the form keeps its values.
            await Promise.resolve(onSaved()).catch(() => undefined);
        } else if (answer?.errors?.length > 0) {
            showErrors(serverErrors(answer.errors, limits));
        } else {
            setStatus('saveError');
        }
    };

    const handleSubmit = event => {
        event.preventDefault();
        const found = validate(form, limits);
        if (Object.keys(found).length > 0) {
            showErrors(found);
            return;
        }

        setErrors({});
        setStatus(null);
        if (isStopping(loaded, form)) {
            setIsConfirming(true);
            return;
        }

        save();
    };

    const handleReset = () => {
        setForm(loaded);
        setErrors({});
        setStatus(null);
        setIsConfirming(false);
    };

    const errorOf = name => (errors[name] ? t(errors[name].message, errors[name].values) : '');
    const textOf = (name, part) => t(`field.${name}.${part}`, limits[name] || {});

    return (
        <form noValidate className={styles.sel_form} onSubmit={handleSubmit}>
            {settings.invalidKeys.length > 0 && (
                <div role="status" className={`${styles.sel_alert} ${styles['sel_alert--warning']}`}>
                    {t('warning.invalidKeys', {keys: settings.invalidKeys.join(', ')})}
                </div>
            )}

            <section aria-labelledby="sel-section-recording" className={styles.sel_section}>
                <h3 id="sel-section-recording">{t('section.recording')}</h3>
                <CheckboxField
                    ref={refOf('enabled')}
                    name="enabled"
                    label={textOf('enabled', 'label')}
                    hint={textOf('enabled', 'hint')}
                    checked={form.enabled}
                    onChange={handleChange}
                />
                <CheckboxField
                    ref={refOf('logFailedLoginName')}
                    name="logFailedLoginName"
                    label={textOf('logFailedLoginName', 'label')}
                    hint={textOf('logFailedLoginName', 'hint')}
                    checked={form.logFailedLoginName}
                    onChange={handleChange}
                />
            </section>

            <section aria-labelledby="sel-section-files" className={styles.sel_section}>
                <h3 id="sel-section-files">{t('section.files')}</h3>
                <dl className={styles.sel_facts}>
                    <dt>{t('file.path')}</dt>
                    <dd data-sel-role="log-file">{settings.logFile || t('file.unknown')}</dd>
                    <dt>{t('file.permissions')}</dt>
                    <dd data-sel-role="file-permissions">{settings.filePermissions}</dd>
                </dl>
                <p className={styles.sel_hint}>{t('file.note')}</p>
                {NUMBER_KEYS.map(name => (
                    <TextField
                        key={name}
                        ref={refOf(name)}
                        name={name}
                        label={textOf(name, 'label')}
                        hint={textOf(name, 'hint')}
                        value={form[name]}
                        error={errorOf(name)}
                        inputMode="numeric"
                        onChange={handleChange}
                    />
                ))}
            </section>

            <section aria-labelledby="sel-section-source" className={styles.sel_section}>
                <h3 id="sel-section-source">{t('section.source')}</h3>
                <TextField
                    ref={refOf('clientIpHeader')}
                    name="clientIpHeader"
                    label={textOf('clientIpHeader', 'label')}
                    hint={textOf('clientIpHeader', 'hint')}
                    value={form.clientIpHeader}
                    error={errorOf('clientIpHeader')}
                    onChange={handleChange}
                />
                <ListField
                    ref={refOf('trustedProxies')}
                    name="trustedProxies"
                    label={textOf('trustedProxies', 'label')}
                    hint={textOf('trustedProxies', 'hint')}
                    value={form.trustedProxies}
                    error={errorOf('trustedProxies')}
                    onChange={handleChange}
                />
            </section>

            <section aria-labelledby="sel-section-requests" className={styles.sel_section}>
                <h3 id="sel-section-requests">{t('section.requests')}</h3>
                <ListField
                    ref={refOf('watchedRequests')}
                    name="watchedRequests"
                    label={textOf('watchedRequests', 'label')}
                    hint={textOf('watchedRequests', 'hint')}
                    value={form.watchedRequests}
                    error={errorOf('watchedRequests')}
                    onChange={handleChange}
                />
            </section>

            <div className={styles.sel_footer}>
                <div role="status" aria-live="polite" aria-atomic="true" data-sel-role="status">
                    {status && (
                        <div className={`${styles.sel_alert} ${styles[STATUS_CLASS[status]]}`}>
                            {t(`status.${status}`)}
                        </div>
                    )}
                </div>
                {isConfirming ? (
                    <div
                        role="group"
                        aria-labelledby="sel-confirm-title"
                        aria-describedby="sel-confirm-text"
                        className={`${styles.sel_alert} ${styles['sel_alert--warning']}`}
                        data-sel-role="confirm"
                    >
                        <p id="sel-confirm-title" className={styles.sel_confirmTitle}>{t('confirm.title')}</p>
                        <p id="sel-confirm-text">{t('confirm.text')}</p>
                        <div className={styles.sel_actions}>
                            <button
                                ref={cancelRef}
                                type="button"
                                className={styles.sel_button}
                                data-sel-role="confirm-cancel"
                                onClick={() => setIsConfirming(false)}
                            >
                                {t('confirm.cancel')}
                            </button>
                            <button
                                type="button"
                                className={`${styles.sel_button} ${styles['sel_button--danger']}`}
                                data-sel-role="confirm-stop"
                                onClick={save}
                            >
                                {t('confirm.confirm')}
                            </button>
                        </div>
                    </div>
                ) : (
                    <div className={styles.sel_actions}>
                        <button
                            type="submit"
                            className={`${styles.sel_button} ${styles['sel_button--primary']}`}
                            disabled={saving}
                            data-sel-role="save"
                        >
                            {saving ? t('label.saving') : t('label.save')}
                        </button>
                        <button
                            type="button"
                            className={styles.sel_button}
                            disabled={saving || !isDirty(loaded, form)}
                            data-sel-role="reset"
                            onClick={handleReset}
                        >
                            {t('label.reset')}
                        </button>
                    </div>
                )}
            </div>
        </form>
    );
};

export default SettingsForm;

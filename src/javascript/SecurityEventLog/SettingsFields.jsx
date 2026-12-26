import React from 'react';
import PropTypes from 'prop-types';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {CheckboxField, ListField, TextField} from './fields';
import {NUMBER_KEYS, permissionAccess} from './form';
import {errorsShape, formShape, limitsShape, settingsShape} from './shapes';

const NAMESPACE = 'security-event-log';

/**
 * The four sections of the settings form: the record, the files, the address of the client and the
 * requests to record.
 *
 * @param settings the stored settings, for the facts that the form cannot change
 * @param form     the values of the fields
 * @param limits   the limits of the numbers, as limitsByKey gives them
 * @param errors   the errors as {field: {message, values}}
 * @param refOf    gives the ref of a field, so that the form can move the focus to it
 * @param onChange receives the name of a field and its new value
 */
export const SettingsFields = ({settings, form, limits, errors, refOf, onChange}) => {
    const {t} = useTranslation(NAMESPACE);
    const errorOf = name => (errors[name] ? t(errors[name].message, errors[name].values) : '');
    const textOf = (name, part) => t(`field.${name}.${part}`, limits[name] || {});
    const access = permissionAccess(settings.filePermissions);

    return (
        <>
            <section aria-labelledby="sel-section-recording" className={styles.sel_section}>
                <h3 id="sel-section-recording">{t('section.recording')}</h3>
                <CheckboxField
                    ref={refOf('enabled')}
                    name="enabled"
                    label={textOf('enabled', 'label')}
                    hint={textOf('enabled', 'hint')}
                    isChecked={form.enabled}
                    onChange={onChange}
                />
                <CheckboxField
                    ref={refOf('logFailedLoginName')}
                    name="logFailedLoginName"
                    label={textOf('logFailedLoginName', 'label')}
                    hint={textOf('logFailedLoginName', 'hint')}
                    isChecked={form.logFailedLoginName}
                    onChange={onChange}
                />
            </section>

            <section aria-labelledby="sel-section-files" className={styles.sel_section}>
                <h3 id="sel-section-files">{t('section.files')}</h3>
                <dl className={styles.sel_facts}>
                    <dt>{t('file.path')}</dt>
                    <dd data-sel-role="log-file">{settings.logFile || t('file.unknown')}</dd>
                    <dt>{t('file.permissions')}</dt>
                    <dd>
                        <span data-sel-role="file-permissions">{settings.filePermissions}</span>
                        {' '}
                        {access && <span className={styles.sel_factNote} data-sel-role="file-access">{t(`file.access.${access}`)}</span>}
                    </dd>
                </dl>
                <p className={styles.sel_hint}>{t('file.note')}</p>
                {NUMBER_KEYS.map(name => (
                    <TextField
                        key={name}
                        ref={refOf(name)}
                        isRequired
                        name={name}
                        label={textOf(name, 'label')}
                        hint={textOf(name, 'hint')}
                        value={form[name]}
                        error={errorOf(name)}
                        inputMode="numeric"
                        onChange={onChange}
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
                    onChange={onChange}
                />
                <ListField
                    ref={refOf('trustedProxies')}
                    name="trustedProxies"
                    label={textOf('trustedProxies', 'label')}
                    hint={textOf('trustedProxies', 'hint')}
                    value={form.trustedProxies}
                    error={errorOf('trustedProxies')}
                    onChange={onChange}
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
                    onChange={onChange}
                />
            </section>
        </>
    );
};

SettingsFields.propTypes = {
    settings: settingsShape.isRequired,
    form: formShape.isRequired,
    limits: limitsShape.isRequired,
    errors: errorsShape.isRequired,
    refOf: PropTypes.func.isRequired,
    onChange: PropTypes.func.isRequired
};

export default SettingsFields;

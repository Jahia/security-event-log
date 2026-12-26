import React, {useEffect} from 'react';
import {useQuery} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {GET_SETTINGS} from './settings.gql';
import {SettingsForm} from './SettingsForm';

const NAMESPACE = 'security-event-log';
/** The texts of the screen exist in English only: a screen reader must read them as English. */
const LANGUAGE = 'en';

/** The administration screen of the module: it loads the stored settings, then shows the form. */
export const SettingsScreen = () => {
    const {t} = useTranslation(NAMESPACE);
    const {data, loading, refetch} = useQuery(GET_SETTINGS, {fetchPolicy: 'network-only'});
    const settings = data?.securityEventLog?.settings;
    const isLoading = loading && !settings;

    useEffect(() => {
        const previous = document.title;
        document.title = `${t('label.title')} - Jahia`;
        return () => {
            document.title = previous;
        };
    }, [t]);

    return (
        <section className={styles.sel_container} lang={LANGUAGE} aria-labelledby="sel-title">
            <h2 id="sel-title" className={styles.sel_title}>{t('label.title')}</h2>
            <p className={styles.sel_description}>{t('label.description')}</p>
            {/* The region is there before its text, so a screen reader announces the text. */}
            <output className={styles.sel_status} data-sel-role="loading">
                {isLoading && <span className={styles.sel_loading}>{t('label.loading')}</span>}
            </output>
            {!isLoading && !settings && (
                <div role="alert" className={`${styles.sel_alert} ${styles['sel_alert--error']}`}>
                    {t('status.loadError')}
                </div>
            )}
            {settings && <SettingsForm settings={settings} onSaved={refetch}/>}
        </section>
    );
};

export default SettingsScreen;

import React, {useEffect} from 'react';
import {useQuery} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {GET_SETTINGS} from './settings.gql';
import {SettingsForm} from './SettingsForm';

const NAMESPACE = 'security-event-log';

/** The administration screen of the module: it loads the stored settings, then shows the form. */
export const SettingsScreen = () => {
    const {t} = useTranslation(NAMESPACE);
    const {data, loading, refetch} = useQuery(GET_SETTINGS, {fetchPolicy: 'network-only'});
    const settings = data?.securityEventLog?.settings;

    useEffect(() => {
        const previous = document.title;
        document.title = `${t('label.title')} - Jahia Administration`;
        return () => {
            document.title = previous;
        };
    }, [t]);

    return (
        <main className={styles.sel_container}>
            <h2 className={styles.sel_title}>{t('label.title')}</h2>
            <p className={styles.sel_description}>{t('label.description')}</p>
            {loading && !settings && (
                <p className={styles.sel_loading} role="status">{t('label.loading')}</p>
            )}
            {!loading && !settings && (
                <div role="alert" className={`${styles.sel_alert} ${styles['sel_alert--error']}`}>
                    {t('status.loadError')}
                </div>
            )}
            {settings && <SettingsForm settings={settings} onSaved={refetch}/>}
        </main>
    );
};

export default SettingsScreen;

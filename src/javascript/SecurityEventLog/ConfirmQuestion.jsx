import React from 'react';
import PropTypes from 'prop-types';
import {useTranslation} from 'react-i18next';
import styles from './SettingsScreen.module.css';
import {refShape} from './shapes';

const NAMESPACE = 'security-event-log';

/**
 * The question before a save that stops the record or that lets the module delete log files.
 *
 * @param risks     the reasons of the question: 'stop', 'delete' or both
 * @param cancelRef the ref of the answer that changes nothing: the form gives it the focus
 * @param onCancel  the user goes back without a save
 * @param onConfirm the user saves the change
 */
export const ConfirmQuestion = ({risks, cancelRef, onCancel, onConfirm}) => {
    const {t} = useTranslation(NAMESPACE);

    return (
        <fieldset
            aria-labelledby="sel-confirm-title"
            className={`${styles.sel_alert} ${styles['sel_alert--warning']} ${styles.sel_confirm}`}
            data-sel-role="confirm"
        >
            <p id="sel-confirm-title" className={styles.sel_confirmTitle}>{t('confirm.title')}</p>
            <div id="sel-confirm-text">
                {risks.map(risk => <p key={risk} data-sel-role={`confirm-${risk}`}>{t(`confirm.${risk}`)}</p>)}
            </div>
            <div className={styles.sel_actions}>
                <button
                    ref={cancelRef}
                    type="button"
                    className={styles.sel_button}
                    aria-describedby="sel-confirm-title sel-confirm-text"
                    data-sel-role="confirm-cancel"
                    onClick={onCancel}
                >
                    {t('confirm.cancel')}
                </button>
                <button
                    type="button"
                    className={`${styles.sel_button} ${styles['sel_button--danger']}`}
                    aria-describedby="sel-confirm-text"
                    data-sel-role="confirm-save"
                    onClick={onConfirm}
                >
                    {t('confirm.confirm')}
                </button>
            </div>
        </fieldset>
    );
};

ConfirmQuestion.propTypes = {
    risks: PropTypes.arrayOf(PropTypes.oneOf(['stop', 'delete'])).isRequired,
    cancelRef: refShape.isRequired,
    onCancel: PropTypes.func.isRequired,
    onConfirm: PropTypes.func.isRequired
};

export default ConfirmQuestion;

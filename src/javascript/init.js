import {registry} from '@jahia/ui-extender';
import i18next from 'i18next';
import register from './SecurityEventLog/register';

// The entry point that the app-shell calls. The screen is added when its texts are loaded.
export default function init() {
    registry.add('callback', 'security-event-log', {
        targets: ['jahiaApp-init:50'],
        callback: async () => {
            await i18next.loadNamespaces('security-event-log');
            register();
        }
    });
}

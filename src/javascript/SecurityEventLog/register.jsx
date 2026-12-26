import React from 'react';
import {registry} from '@jahia/ui-extender';
import {SettingsScreen} from './SettingsScreen';

/** The permission that the GraphQL fields of the module check on the server. */
export const ADMIN_PERMISSION = 'securityEventLogAdmin';

// Adds the screen to the server administration of Jahia.
const register = () => {
    registry.add('adminRoute', 'securityEventLog', {
        targets: ['administration-server-configuration:10'],
        requiredPermission: ADMIN_PERMISSION,
        label: 'security-event-log:label.menu_entry',
        isSelectable: true,
        render: () => <SettingsScreen/>
    });
};

export default register;

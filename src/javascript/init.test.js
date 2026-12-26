import {beforeEach, describe, expect, it, vi} from 'vitest';
import i18next from 'i18next';
import {registry} from '@jahia/ui-extender';
import init from './init';

vi.mock('@jahia/ui-extender', () => ({registry: {add: vi.fn()}}));
vi.mock('./SecurityEventLog/SettingsScreen', () => ({SettingsScreen: () => 'the screen'}));

describe('the entry point of the module', () => {
    beforeEach(() => {
        registry.add.mockClear();
    });

    it('adds a callback that the app-shell runs at its start, before the security menu', () => {
        init();

        expect(registry.add).toHaveBeenCalledTimes(1);
        const [type, key, callback] = registry.add.mock.calls[0];
        expect(type).toBe('callback');
        expect(key).toBe('security-event-log');
        expect(callback.targets).toEqual(['jahiaApp-init:50']);
    });

    it('loads the texts, then adds the screen to the server administration', async () => {
        const loadNamespaces = vi.spyOn(i18next, 'loadNamespaces').mockResolvedValue(undefined);
        init();
        const callback = registry.add.mock.calls[0][2].callback;
        registry.add.mockClear();

        await callback();

        expect(loadNamespaces).toHaveBeenCalledWith('security-event-log');
        expect(registry.add).toHaveBeenCalledTimes(1);
        const [type, key, route] = registry.add.mock.calls[0];
        expect(type).toBe('adminRoute');
        expect(key).toBe('securityEventLog');
        expect(route.targets).toEqual(['administration-server-configuration:10']);
        expect(route.requiredPermission).toBe('securityEventLogAdmin');
        expect(route.label).toBe('security-event-log:label.menu_entry');
        expect(route.isSelectable).toBe(true);
        expect(route.render().type()).toBe('the screen');
    });
});

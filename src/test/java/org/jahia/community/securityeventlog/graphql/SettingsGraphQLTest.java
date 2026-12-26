package org.jahia.community.securityeventlog.graphql;

import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.admin.AdminPermission;
import org.jahia.community.securityeventlog.admin.SettingsService;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.security.GraphQLRequiresPermission;
import org.jahia.osgi.BundleUtils;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.content.JCRSessionWrapper;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.osgi.service.cm.Configuration;
import org.osgi.service.cm.ConfigurationAdmin;

import javax.jcr.RepositoryException;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.Dictionary;
import java.util.Hashtable;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The GraphQL fields with the real settings service, a mock of the OSGi services and a mock of the JCR session. */
public class SettingsGraphQLTest {

    private final ConfigurationAdmin configurationAdmin = mock(ConfigurationAdmin.class);
    private final Configuration configuration = mock(Configuration.class);
    private final SecurityEventLog eventLog = mock(SecurityEventLog.class);
    private final JCRNodeWrapper root = mock(JCRNodeWrapper.class);
    private MockedStatic<BundleUtils> bundleUtils;
    private MockedStatic<JCRSessionFactory> sessionFactory;

    @Before
    public void setUp() throws IOException, RepositoryException {
        when(configurationAdmin.getConfiguration(Settings.PID, "?")).thenReturn(configuration);
        Dictionary<String, Object> stored = new Hashtable<>();
        stored.put("directory", "/data/audit");
        stored.put("maxFileSizeMb", "5");
        stored.put("queueSize", "many");
        stored.put("trustedProxies", "10.0.0.0/8");
        when(configuration.getProperties()).thenReturn(stored);

        SettingsService service = new SettingsService();
        service.setConfigurationAdmin(configurationAdmin);
        service.setEventLog(eventLog);
        bundleUtils = mockStatic(BundleUtils.class);
        bundleUtils.when(() -> BundleUtils.getOsgiService(SettingsService.class, null)).thenReturn(service);

        JCRSessionFactory factory = mock(JCRSessionFactory.class);
        JCRSessionWrapper session = mock(JCRSessionWrapper.class);
        when(factory.getCurrentUserSession()).thenReturn(session);
        when(session.getRootNode()).thenReturn(root);
        when(root.hasPermission(AdminPermission.NAME)).thenReturn(true);
        sessionFactory = mockStatic(JCRSessionFactory.class);
        sessionFactory.when(JCRSessionFactory::getInstance).thenReturn(factory);
    }

    @After
    public void tearDown() {
        bundleUtils.close();
        sessionFactory.close();
    }

    @Test
    public void givesTheStoredSettings() {
        GqlSettings settings = SecurityEventLogQueryExtension.securityEventLog().getSettings();

        assertTrue(settings.getEnabled());
        assertEquals("/data/audit", settings.getDirectory());
        assertEquals("security-events.log", settings.getFileName());
        assertEquals("rw-------", settings.getFilePermissions());
        assertEquals("/data/audit/security-events.log", settings.getLogFile());
        assertEquals(Integer.valueOf(5), settings.getMaxFileSizeMb());
        assertEquals(Integer.valueOf(0), settings.getRetentionDays());
        assertEquals(Integer.valueOf(2048), settings.getMaxTotalSizeMb());
        assertEquals(Integer.valueOf(10_000), settings.getQueueSize());
        assertEquals("", settings.getClientIpHeader());
        assertEquals(Collections.singletonList("10.0.0.0/8"), settings.getTrustedProxies());
        assertEquals(2, settings.getWatchedRequests().size());
        assertTrue(settings.getLogFailedLoginName());
        assertEquals(Collections.singletonList("queueSize"), settings.getInvalidKeys());
    }

    @Test
    public void givesTheLimitsOfTheNumbers() {
        GqlNumberLimit first = SecurityEventLogQueryExtension.securityEventLog().getSettings().getLimits().get(0);

        assertEquals("maxFileSizeMb", first.getKey());
        assertEquals(Integer.valueOf(1), first.getMin());
        assertEquals(Integer.valueOf(10_240), first.getMax());
        assertEquals(4, SecurityEventLogQueryExtension.securityEventLog().getSettings().getLimits().size());
    }

    @Test
    public void savesTheArgumentsOfTheMutation() throws IOException {
        GqlSaveResult result = SecurityEventLogMutationExtension.securityEventLog().saveSettings(false, 10, 90, 4096, 500,
                "X-Forwarded-For", Arrays.asList("10.0.0.0/8", "::1"), Collections.emptyList(), false);

        assertTrue(result.getSaved());
        assertEquals(Arrays.asList("enabled", "maxFileSizeMb", "retentionDays", "maxTotalSizeMb", "queueSize",
                "clientIpHeader", "trustedProxies", "watchedRequests", "logFailedLoginName"), result.getChangedKeys());
        assertTrue(result.getErrors().isEmpty());
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Dictionary<String, Object>> written = ArgumentCaptor.forClass(Dictionary.class);
        verify(configuration).update(written.capture());
        // Each argument goes to its own key: three of them are numbers that a swap would not show.
        assertEquals("false", written.getValue().get("enabled"));
        assertEquals("10", written.getValue().get("maxFileSizeMb"));
        assertEquals("90", written.getValue().get("retentionDays"));
        assertEquals("4096", written.getValue().get("maxTotalSizeMb"));
        assertEquals("500", written.getValue().get("queueSize"));
        assertEquals("X-Forwarded-For", written.getValue().get("clientIpHeader"));
        assertEquals("10.0.0.0/8, ::1", written.getValue().get("trustedProxies"));
        assertEquals("", written.getValue().get("watchedRequests"));
        assertEquals("false", written.getValue().get("logFailedLoginName"));
        assertEquals("/data/audit", written.getValue().get("directory"));
        verify(eventLog).recordEvent(any(SecurityEvent.class));
    }

    @Test
    public void keepsTheStoredValueOfAnArgumentThatIsAbsent() throws IOException {
        GqlSaveResult result = SecurityEventLogMutationExtension.securityEventLog()
                .saveSettings(null, null, 7, null, null, null, null, null, null);

        assertEquals(Collections.singletonList("retentionDays"), result.getChangedKeys());
    }

    @Test
    public void givesTheValuesThatTheModuleRefuses() throws IOException {
        GqlSaveResult result = SecurityEventLogMutationExtension.securityEventLog()
                .saveSettings(null, 0, null, null, null, null, Collections.singletonList("proxy.local"), null, null);

        assertFalse(result.getSaved());
        assertEquals(2, result.getErrors().size());
        assertEquals("maxFileSizeMb", result.getErrors().get(0).getKey());
        assertNull(result.getErrors().get(0).getItem());
        assertEquals("trustedProxies", result.getErrors().get(1).getKey());
        assertEquals("proxy.local", result.getErrors().get(1).getItem());
        verify(configuration, never()).update(any());
    }

    @Test
    public void refusesAUserWithoutThePermissionAlsoWhenTheSchemaLetsTheCallPass() throws RepositoryException, IOException {
        when(root.hasPermission(AdminPermission.NAME)).thenReturn(false);

        assertDenied(() -> SecurityEventLogQueryExtension.securityEventLog().getSettings());
        assertDenied(() -> SecurityEventLogMutationExtension.securityEventLog()
                .saveSettings(false, null, null, null, null, null, null, null, null));
        verify(configuration, never()).update(any());
    }

    @Test
    public void refusesWhenThePermissionCannotBeChecked() {
        when(root.hasPermission(AdminPermission.NAME)).thenThrow(new IllegalStateException("down"));
        assertFalse(AdminPermission.currentUserHasIt());

        sessionFactory.when(JCRSessionFactory::getInstance).thenThrow(new IllegalStateException("not started"));
        assertFalse(AdminPermission.currentUserHasIt());
    }

    @Test
    public void givesAnErrorWithoutDetailWhenTheStoreFails() throws IOException {
        when(configurationAdmin.getConfiguration(Settings.PID, "?")).thenThrow(new IOException("/secret/path"));

        try {
            SecurityEventLogQueryExtension.securityEventLog().getSettings();
            fail("The query must fail");
        } catch (DataFetchingException e) {
            assertFalse(e.getMessage().contains("/secret/path"));
        }
    }

    @Test
    public void givesAnErrorWhenTheServiceIsAbsent() {
        bundleUtils.when(() -> BundleUtils.getOsgiService(SettingsService.class, null)).thenReturn(null);

        try {
            SecurityEventLogQueryExtension.securityEventLog().getSettings();
            fail("The query must fail");
        } catch (DataFetchingException e) {
            assertNotNull(e.getMessage());
        }
    }

    @Test
    public void everyFieldOfTheApiAsksForThePermission() throws NoSuchMethodException {
        Method settings = SecurityEventLogQuery.class.getMethod("getSettings");
        Method save = SecurityEventLogMutation.class.getMethod("saveSettings", Boolean.class, Integer.class, Integer.class,
                Integer.class, Integer.class, String.class, java.util.List.class, java.util.List.class, Boolean.class);

        assertEquals("securityEventLogAdmin", settings.getAnnotation(GraphQLRequiresPermission.class).value());
        assertEquals("securityEventLogAdmin", save.getAnnotation(GraphQLRequiresPermission.class).value());
        assertEquals(1, fieldsOf(SecurityEventLogQuery.class));
        assertEquals(1, fieldsOf(SecurityEventLogMutation.class));
    }

    private static int fieldsOf(Class<?> type) {
        int fields = 0;
        for (Method method : type.getDeclaredMethods()) {
            if (method.isAnnotationPresent(graphql.annotations.annotationTypes.GraphQLField.class)) {
                fields++;
            }
        }
        return fields;
    }

    private static void assertDenied(Runnable call) {
        try {
            call.run();
            fail("The call must be refused");
        } catch (DataFetchingException e) {
            assertEquals("Permission denied", e.getMessage());
        }
    }
}

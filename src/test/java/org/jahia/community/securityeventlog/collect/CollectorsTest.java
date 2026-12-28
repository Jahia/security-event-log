package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.RecordingLog;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.params.valves.AuthValveContext;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.Before;
import org.junit.Test;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.BundleEvent;
import org.osgi.framework.Version;
import org.osgi.service.cm.ConfigurationEvent;
import org.osgi.service.event.Event;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.time.Instant;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class CollectorsTest {

    private static final String EXTERNAL_TOPIC = "org/jahia/community/security/audit/";
    private static final String SESSION_HASH = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private RecordingLog log;

    @Before
    public void setUp() {
        log = new RecordingLog();
    }

    private static HttpServletRequest request(String remoteAddr) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(remoteAddr);
        return request;
    }

    private ExternalEventHandler externalHandler() {
        ExternalEventHandler handler = new ExternalEventHandler();
        handler.setEventLog(log);
        return handler;
    }

    private LoginEventHandler loginHandler() {
        LoginEventHandler handler = new LoginEventHandler();
        handler.setEventLog(log);
        handler.setCurrentUser(() -> "alice");
        return handler;
    }

    // --- events of other modules ---

    @Test
    public void recordsAnEventThatAnotherModulePosts() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("actor", "admin");
        properties.put("target", "bob");
        properties.put("site", "acme");
        properties.put("path", "/sites/acme");
        properties.put("sourceIp", "203.0.113.9");
        properties.put("outcome", "denied");
        properties.put("reason", "limit");
        properties.put("sessionRef", SESSION_HASH);
        properties.put("effectiveUser", "root");
        properties.put("timestamp", "2026-12-23T09:00:00Z");
        properties.put("category", "session");
        properties.put("count", 3);
        properties.put("forced", Boolean.TRUE);

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "USER_SESSIONS_TERMINATED", properties));

        SecurityEvent event = log.single();
        assertEquals("USER_SESSIONS_TERMINATED", event.getEventType());
        assertEquals("session", event.getCategory());
        assertEquals("eventadmin", event.getSource());
        assertEquals("admin", event.getActor());
        assertEquals("root", event.getEffectiveUser());
        assertEquals("bob", event.getTarget());
        assertEquals("acme", event.getSite());
        assertEquals("/sites/acme", event.getPath());
        assertEquals("203.0.113.9", event.getSourceIp());
        assertEquals(Outcome.DENIED, event.getOutcome());
        assertEquals("limit", event.getReason());
        assertEquals(SESSION_HASH, event.getSessionRef());
        assertTrue(event.getDetail().containsKey(ExternalEventHandler.DETAIL_RECEIVED_AT));
        assertEquals(Instant.parse("2026-12-23T09:00:00Z"), event.getTimestamp());
        assertEquals("3", event.getDetail().get("count"));
        assertEquals("true", event.getDetail().get("forced"));
    }

    @Test
    public void givesDefaultsToAnExternalEventWithNoProperty() {
        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", new HashMap<String, Object>()));

        SecurityEvent event = log.single();
        assertEquals("external", event.getCategory());
        assertEquals(Outcome.SUCCESS, event.getOutcome());
        assertNull(event.getTimestamp());
        assertTrue(event.getDetail().isEmpty());
    }

    @Test
    public void leavesOutAPropertyThatMayHoldASecretAndNamesIt() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("password", "hunter2");
        properties.put("accessToken", "abc");
        properties.put("factor", "totp");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_FAILED", properties));

        SecurityEvent event = log.single();
        assertEquals("totp", event.getDetail().get("factor"));
        assertFalse(event.getDetail().containsKey("password"));
        assertFalse(event.getDetail().containsValue("hunter2"));
        assertFalse(event.getDetail().containsValue("abc"));
        List<String> ignored = event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED);
        assertTrue(ignored.toString(), ignored.contains("password") && ignored.contains("accessToken"));
        assertFalse(event.getDetail().containsKey(ExternalEventHandler.DETAIL_IGNORED));
    }

    @Test
    public void keepsItsOwnTimeOfReceptionWhenAProducerSendsOne() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("timestamp", "2020-01-01T00:00:00Z");
        properties.put("receivedAt", "2020-01-01T00:00:01.000Z");
        properties.put("ignoredProperties", "nothing");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

        SecurityEvent event = log.single();
        String receivedAt = event.getDetail().get(ExternalEventHandler.DETAIL_RECEIVED_AT);
        assertTrue(receivedAt, Instant.parse(receivedAt).isAfter(Instant.parse("2026-01-01T00:00:00Z")));
        List<String> ignored = event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED);
        assertTrue(ignored.toString(), ignored.contains("receivedAt") && ignored.contains("ignoredProperties"));
        assertFalse(ignored.toString(), ignored.contains("nothing"));
    }

    @Test
    public void refusesATimeOfAProducerThatNoLogLineCanHold() {
        for (String extreme : new String[] {"+1000000000-12-31T23:59:59Z", "+10000-01-01T00:00:00Z", "1969-12-31T23:59:59Z",
            "-0044-03-15T00:00:00Z"}) {
            log.events().clear();
            Map<String, Object> properties = new HashMap<>();
            properties.put("timestamp", extreme);

            externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

            SecurityEvent event = log.single();
            assertNull(extreme, event.getTimestamp());
            assertEquals(extreme, List.of("timestamp"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
            assertFalse(extreme, event.getDetail().containsKey(ExternalEventHandler.DETAIL_RECEIVED_AT));
        }
    }

    @Test
    public void acceptsTheFirstAndTheLastTimeThatALogLineCanHold() {
        for (String limit : new String[] {"1970-01-01T00:00:00Z", "9999-12-31T23:59:59.999Z"}) {
            log.events().clear();
            Map<String, Object> properties = new HashMap<>();
            properties.put("timestamp", limit);

            externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

            assertEquals(Instant.parse(limit), log.single().getTimestamp());
        }
    }

    @Test
    public void timestampThatTheEventAdminAddsIsNotAnIgnoredProperty() {
        // The Event Admin service of Jahia adds the time in milliseconds to each event that has none.
        Map<String, Object> properties = new HashMap<>();
        properties.put("actor", "alice");
        properties.put("timestamp", 1_798_466_400_000L);

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_CHECK_SUCCESS", properties));

        SecurityEvent event = log.single();
        assertNull(event.getTimestamp());
        assertNull(event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
        assertNull(event.getDetail().get("timestamp"));
    }

    @Test
    public void neverTurnsAnObjectPropertyIntoText() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("request", request("203.0.113.9"));
        properties.put("actor", new StringBuilder("not a text"));
        properties.put("bad key", "x");
        properties.put("outcome", "unknown");
        properties.put("timestamp", "yesterday");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "SOME_EVENT", properties));

        SecurityEvent event = log.single();
        assertNull(event.getActor());
        assertNull(event.getTimestamp());
        // The producer says itself that it does not know the result: nothing is ignored here.
        assertEquals(Outcome.UNKNOWN, event.getOutcome());
        // A time that is not used is named too: the line then has the time of its arrival.
        assertEquals(List.of("timestamp", "request"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
        assertTrue(event.getDetail().isEmpty());
    }

    @Test
    public void recordsAnOutcomeThatItDoesNotKnowAsUnknownAndNeverAsASuccess() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("outcome", "Refused");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

        SecurityEvent event = log.single();
        assertEquals(Outcome.UNKNOWN, event.getOutcome());
        assertEquals("Refused", event.getDetail().get(ExternalEventHandler.DETAIL_OUTCOME_RAW));
        assertEquals(List.of("outcome"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
    }

    @Test
    public void recordsAnOutcomeThatIsNoTextAsUnknown() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("outcome", new StringBuilder("denied"));

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

        SecurityEvent event = log.single();
        assertEquals(Outcome.UNKNOWN, event.getOutcome());
        assertFalse(event.getDetail().containsKey(ExternalEventHandler.DETAIL_OUTCOME_RAW));
        assertEquals(List.of("outcome"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
    }

    @Test
    public void cutsALongOutcomeThatItDoesNotKnowAndSaysSo() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("outcome", "o".repeat(ExternalEventHandler.MAX_OUTCOME_LENGTH + 1));

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

        SecurityEvent event = log.single();
        assertEquals("o".repeat(ExternalEventHandler.MAX_OUTCOME_LENGTH), event.getDetail().get(ExternalEventHandler.DETAIL_OUTCOME_RAW));
        assertTrue(event.getTruncated().contains("detail." + ExternalEventHandler.DETAIL_OUTCOME_RAW));
    }

    @Test
    public void keepsItsOwnTextOfAnOutcomeWhenAProducerSendsOne() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("outcome", "denied");
        properties.put("outcomeRaw", "success");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", properties));

        SecurityEvent event = log.single();
        assertEquals(Outcome.DENIED, event.getOutcome());
        assertFalse(event.getDetail().containsKey(ExternalEventHandler.DETAIL_OUTCOME_RAW));
        assertEquals(List.of("outcomeRaw"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
    }

    @Test
    public void refusesASessionReferenceThatIsNotAHash() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("sessionRef", "A1B2C3D4E5F60718293A4B5C6D7E8F90");

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "SESSION_TERMINATED", properties));

        SecurityEvent event = log.single();
        assertNull(event.getSessionRef());
        assertEquals(List.of("sessionRef"), event.getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED));
        assertFalse(event.getDetail().containsValue("A1B2C3D4E5F60718293A4B5C6D7E8F90"));
    }

    @Test
    public void cutsThePathOfAnExternalEventBeforeItsQuery() {
        assertEquals("/cms/reset", ExternalEventHandler.withoutQuery("/cms/reset?code=abc"));
        assertEquals("/cms/reset", ExternalEventHandler.withoutQuery("/cms/reset;jsessionid=abc"));
        assertEquals("/cms/reset", ExternalEventHandler.withoutQuery("/cms/reset#abc"));
        assertEquals("/cms/reset", ExternalEventHandler.withoutQuery("/cms/reset"));
        assertNull(ExternalEventHandler.withoutQuery(null));
    }

    @Test
    public void refusesAnExternalEventThatTakesTheNameOfAnEventOfTheLogItself() {
        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "AUDIT_LOG_STOPPED", new HashMap<String, Object>()));

        assertTrue(log.events().isEmpty());
        // The producer gets no answer: the count tells that an event did not reach the file.
        assertEquals(1, log.losses());
    }

    @Test
    public void limitsTheNumberOfDetailFieldsOfAnExternalEvent() {
        Map<String, Object> properties = new HashMap<>();
        for (int i = 0; i < ExternalEventHandler.MAX_DETAIL_FIELDS + 5; i++) {
            properties.put("field" + i, "v");
        }

        externalHandler().handleEvent(new Event(EXTERNAL_TOPIC + "BIG_EVENT", properties));

        assertEquals(ExternalEventHandler.MAX_DETAIL_FIELDS, log.single().getDetail().size());
        // The five other fields are named, and the line keeps no value of them.
        assertEquals(5, log.single().getDetailLists().get(ExternalEventHandler.DETAIL_IGNORED).size());
    }

    @Test
    public void refusesAnExternalEventWhoseTypeIsNotACapitalName() {
        ExternalEventHandler handler = externalHandler();

        handler.handleEvent(new Event(EXTERNAL_TOPIC + "lowercase", new HashMap<String, Object>()));
        handler.handleEvent(new Event(EXTERNAL_TOPIC + "A/NESTED_TYPE", new HashMap<String, Object>()));
        handler.handleEvent(new Event("org/other/TOPIC_NAME", new HashMap<String, Object>()));

        assertTrue(log.events().isEmpty());
        // The topic of another producer is no event of this log: it is not counted.
        assertEquals(2, log.losses());
    }

    // --- login and logout ---

    @Test
    public void recordsALoginWithItsUserItsAddressAndItsSessionReference() {
        HttpServletRequest request = request("198.51.100.5");
        HttpSession session = mock(HttpSession.class);
        when(session.getId()).thenReturn("abc");
        when(request.getSession(false)).thenReturn(session);
        AuthValveContext authContext = mock(AuthValveContext.class);
        when(authContext.getRequest()).thenReturn(request);
        JahiaUser user = mock(JahiaUser.class);
        when(user.getUsername()).thenReturn("bob");
        when(user.getRealm()).thenReturn("acme");
        when(user.getProviderName()).thenReturn("default");
        Map<String, Object> properties = new HashMap<>();
        properties.put("user", user);
        properties.put("authContext", authContext);
        properties.put("source", this);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, properties));

        SecurityEvent event = log.single();
        assertEquals("LOGIN_SUCCESS", event.getEventType());
        assertEquals("authentication", event.getCategory());
        assertEquals("core", event.getSource());
        assertEquals("bob", event.getActor());
        assertEquals("acme", event.getSite());
        assertEquals("198.51.100.5", event.getSourceIp());
        assertEquals("request", event.getContext());
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", event.getSessionRef());
        assertEquals("default", event.getDetail().get("provider"));
        assertEquals("CollectorsTest", event.getDetail().get("via"));
    }

    @Test
    public void recordsALoginThatCarriesNoRequest() {
        JahiaUser user = mock(JahiaUser.class);
        when(user.getUsername()).thenReturn("bob");
        Map<String, Object> properties = new HashMap<>();
        properties.put("user", user);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, properties));

        assertEquals("bob", log.single().getActor());
        assertNull(log.single().getSourceIp());
    }

    @Test
    public void countsALoginThatItCannotRecordAndNeverFailsTheSender() {
        JahiaUser user = mock(JahiaUser.class);
        when(user.getUsername()).thenThrow(new IllegalStateException("test: the user cannot be read"));
        Map<String, Object> properties = new HashMap<>();
        properties.put("user", user);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, properties));

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }

    @Test
    public void recordsALoginWithTheConnectionAddressWhenTheHeaderOfTheProxyCannotBeRead() {
        log.configure(Map.of("clientIpHeader", "X-Forwarded-For", "trustedProxies", "198.51.100.5"));
        HttpServletRequest request = request("198.51.100.5");
        when(request.getHeaders("X-Forwarded-For")).thenThrow(new IllegalStateException("test: the request is recycled"));
        AuthValveContext authContext = mock(AuthValveContext.class);
        when(authContext.getRequest()).thenReturn(request);
        JahiaUser user = mock(JahiaUser.class);
        when(user.getUsername()).thenReturn("bob");
        Map<String, Object> properties = new HashMap<>();
        properties.put("user", user);
        properties.put("authContext", authContext);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, properties));

        assertEquals("bob", log.single().getActor());
        assertEquals("198.51.100.5", log.single().getSourceIp());
        assertEquals(0, log.losses());
    }

    @Test
    public void countsAnEventOfAnotherModuleThatItCannotRecord() {
        Event event = mock(Event.class);
        when(event.getTopic()).thenReturn(EXTERNAL_TOPIC + "MFA_RESET");
        when(event.getProperty(org.mockito.ArgumentMatchers.anyString())).thenThrow(new IllegalStateException("test"));

        externalHandler().handleEvent(event);

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }

    @Test
    public void countsAChangeOfABundleThatItCannotRecord() {
        Bundle bundle = mock(Bundle.class);
        when(bundle.getHeaders()).thenThrow(new IllegalStateException("test: the bundle cannot be read"));

        bundleCollector(true).bundleChanged(new BundleEvent(BundleEvent.STARTED, bundle));

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }

    @Test
    public void countsAChangeOfAConfigurationThatItCannotRecord() {
        ConfigurationCollector collector = new ConfigurationCollector();
        collector.setEventLog(log);
        ConfigurationEvent updated = mock(ConfigurationEvent.class);
        when(updated.getType()).thenReturn(ConfigurationEvent.CM_UPDATED);
        when(updated.getPid()).thenThrow(new IllegalStateException("test"));

        collector.configurationEvent(updated);

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }

    @Test
    public void countsALoginEventWithoutAUserThatItCanName() {
        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, new HashMap<String, Object>()));
        loginHandler().handleEvent(new Event("org/jahia/usersgroups/login/OTHER", new HashMap<String, Object>()));

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }

    /** @return a log whose record fails as it does when a class of the module cannot be loaded */
    private static SecurityEventLog withoutAClass() {
        SecurityEventLog broken = mock(SecurityEventLog.class);
        when(broken.settings()).thenReturn(org.jahia.community.securityeventlog.config.Settings.parse(null));
        doThrow(new NoClassDefFoundError("test")).when(broken).recordEvent(any());
        return broken;
    }

    @Test
    public void countsAnEventOfAnotherModuleThatALinkageErrorStops() {
        SecurityEventLog broken = withoutAClass();
        ExternalEventHandler handler = new ExternalEventHandler();
        handler.setEventLog(broken);

        handler.handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", new HashMap<String, Object>()));

        verify(broken).recordLoss();
    }

    @Test
    public void countsALoginAndALogoutThatALinkageErrorStops() {
        SecurityEventLog broken = withoutAClass();
        LoginEventHandler handler = new LoginEventHandler();
        handler.setEventLog(broken);
        handler.setCurrentUser(() -> "alice");
        Map<String, Object> properties = new HashMap<>();
        properties.put("user", mock(JahiaUser.class));

        handler.handleEvent(new Event(LoginEventHandler.TOPIC_LOGIN, properties));
        handler.handleEvent(new Event(LoginEventHandler.TOPIC_LOGOUT, new HashMap<String, Object>()));

        verify(broken, times(2)).recordLoss();
    }

    @Test
    public void countsAChangeOfABundleThatALinkageErrorStops() {
        SecurityEventLog broken = withoutAClass();
        BundleCollector collector = new BundleCollector();
        collector.setEventLog(broken);
        collector.setFrameworkStarted(() -> true);
        Bundle bundle = mock(Bundle.class);
        when(bundle.getHeaders()).thenReturn(new java.util.Hashtable<>());

        collector.bundleChanged(new BundleEvent(BundleEvent.STARTED, bundle));

        verify(broken).recordLoss();
    }

    @Test
    public void countsAChangeOfAConfigurationThatALinkageErrorStops() {
        SecurityEventLog broken = withoutAClass();
        ConfigurationCollector collector = new ConfigurationCollector();
        collector.setEventLog(broken);
        ConfigurationEvent updated = mock(ConfigurationEvent.class);
        when(updated.getType()).thenReturn(ConfigurationEvent.CM_UPDATED);

        collector.configurationEvent(updated);

        verify(broken).recordLoss();
    }

    @Test
    public void neverFailsTheSenderWhenTheCountOfALossFailsToo() {
        SecurityEventLog broken = withoutAClass();
        doThrow(new NoClassDefFoundError("test")).when(broken).recordLoss();
        ExternalEventHandler handler = new ExternalEventHandler();
        handler.setEventLog(broken);

        handler.handleEvent(new Event(EXTERNAL_TOPIC + "MFA_RESET", new HashMap<String, Object>()));

        verify(broken).recordLoss();
    }

    @Test
    public void recordsALogoutWithTheUserThatTheSessionHolds() {
        HttpServletRequest request = request("198.51.100.5");
        HttpSession session = mock(HttpSession.class);
        JahiaUser user = mock(JahiaUser.class);
        when(user.getUsername()).thenReturn("bob");
        when(session.getId()).thenReturn("abc");
        when(session.getAttribute(CurrentUser.ATTR_USER)).thenReturn(user);
        when(request.getSession(false)).thenReturn(session);
        Map<String, Object> properties = new HashMap<>();
        properties.put("request", request);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGOUT, properties));

        SecurityEvent event = log.single();
        assertEquals("LOGOUT", event.getEventType());
        assertEquals("bob", event.getActor());
        assertEquals("198.51.100.5", event.getSourceIp());
    }

    @Test
    public void recordsALogoutWithTheUserOfTheThreadWhenTheSessionHasNone() {
        HttpServletRequest noSession = request("198.51.100.5");
        HttpServletRequest invalidSession = request("198.51.100.5");
        HttpSession session = mock(HttpSession.class);
        when(session.getAttribute(CurrentUser.ATTR_USER)).thenThrow(new IllegalStateException("invalid"));
        when(invalidSession.getSession(false)).thenReturn(session);
        Map<String, Object> first = new HashMap<>();
        first.put("request", noSession);
        Map<String, Object> second = new HashMap<>();
        second.put("request", invalidSession);

        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGOUT, first));
        loginHandler().handleEvent(new Event(LoginEventHandler.TOPIC_LOGOUT, second));

        assertEquals(2, log.events().size());
        assertEquals("alice", log.events().get(0).getActor());
        assertEquals("alice", log.events().get(1).getActor());
    }

    // --- modules and configurations ---

    private static BundleEvent bundleEvent(int type, boolean module) {
        Bundle bundle = mock(Bundle.class);
        when(bundle.getSymbolicName()).thenReturn("my-module");
        when(bundle.getVersion()).thenReturn(Version.parseVersion("1.2.3"));
        when(bundle.getBundleId()).thenReturn(42L);
        Hashtable<String, String> headers = new Hashtable<>();
        if (module) {
            headers.put("Jahia-Module-Type", "module");
        }
        when(bundle.getHeaders()).thenReturn(headers);
        return new BundleEvent(type, bundle);
    }

    private BundleCollector bundleCollector(boolean frameworkStarted) {
        BundleCollector collector = new BundleCollector();
        collector.setEventLog(log);
        collector.setFrameworkStarted(() -> frameworkStarted);
        return collector;
    }

    @Test
    public void recordsAModuleThatStarts() {
        bundleCollector(true).bundleChanged(bundleEvent(BundleEvent.STARTED, true));

        SecurityEvent event = log.single();
        assertEquals("MODULE_STARTED", event.getEventType());
        assertEquals("module", event.getCategory());
        assertEquals("osgi", event.getSource());
        assertEquals("my-module", event.getTarget());
        assertEquals("1.2.3", event.getDetail().get("version"));
        assertEquals("42", event.getDetail().get("bundleId"));
        assertEquals("true", event.getDetail().get("jahiaModule"));
    }

    @Test
    public void namesEachChangeOfABundle() {
        assertEquals("MODULE_INSTALLED", BundleCollector.eventTypeOf(BundleEvent.INSTALLED));
        assertEquals("MODULE_STOPPED", BundleCollector.eventTypeOf(BundleEvent.STOPPED));
        assertEquals("MODULE_UPDATED", BundleCollector.eventTypeOf(BundleEvent.UPDATED));
        assertEquals("MODULE_UNINSTALLED", BundleCollector.eventTypeOf(BundleEvent.UNINSTALLED));
        assertNull(BundleCollector.eventTypeOf(BundleEvent.RESOLVED));
    }

    @Test
    public void ignoresTheBundlesThatStartWithTheServer() {
        bundleCollector(false).bundleChanged(bundleEvent(BundleEvent.STARTED, true));
        bundleCollector(true).bundleChanged(bundleEvent(BundleEvent.RESOLVED, false));

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void listensToTheBundlesWhileItIsActive() {
        BundleContext context = mock(BundleContext.class);
        BundleCollector collector = bundleCollector(true);

        collector.activate(context);
        collector.deactivate();

        verify(context).addBundleListener(collector);
        verify(context).removeBundleListener(collector);
    }

    @Test
    public void recordsAConfigurationThatChangesWithItsNameOnly() {
        ConfigurationCollector collector = new ConfigurationCollector();
        collector.setEventLog(log);
        ConfigurationEvent updated = mock(ConfigurationEvent.class);
        when(updated.getType()).thenReturn(ConfigurationEvent.CM_UPDATED);
        when(updated.getPid()).thenReturn("org.jahia.modules.mail~1");
        when(updated.getFactoryPid()).thenReturn("org.jahia.modules.mail");

        collector.configurationEvent(updated);

        SecurityEvent event = log.single();
        assertEquals("OSGI_CONFIG_UPDATED", event.getEventType());
        assertEquals("configuration", event.getCategory());
        assertEquals("org.jahia.modules.mail~1", event.getTarget());
        assertEquals("org.jahia.modules.mail", event.getDetail().get("factoryPid"));
        assertEquals(1, event.getDetail().size());
    }

    @Test
    public void recordsADeletedConfigurationAndIgnoresAChangeOfLocation() {
        ConfigurationCollector collector = new ConfigurationCollector();
        collector.setEventLog(log);
        ConfigurationEvent deleted = mock(ConfigurationEvent.class);
        when(deleted.getType()).thenReturn(ConfigurationEvent.CM_DELETED);
        when(deleted.getPid()).thenReturn("a.pid");
        ConfigurationEvent moved = mock(ConfigurationEvent.class);
        when(moved.getType()).thenReturn(ConfigurationEvent.CM_LOCATION_CHANGED);

        collector.configurationEvent(deleted);
        collector.configurationEvent(moved);

        assertEquals("OSGI_CONFIG_DELETED", log.single().getEventType());
    }
}

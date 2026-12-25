package org.jahia.community.securityeventlog.context;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.config.Settings;
import org.junit.After;
import org.junit.Test;
import org.slf4j.MDC;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class ContextTest {

    private static final Instant NOW = Instant.parse("2026-12-23T10:00:00Z");
    /** The logging key that the jahia-sudo module sets on an elevated request. */
    private static final String SUDO_LOGGING_KEY = "sudo";

    @After
    public void clearThread() {
        RequestContext.restore(null);
        MDC.remove(SUDO_LOGGING_KEY);
    }

    private static Settings proxySettings(String header, String proxies) {
        Map<String, String> properties = new HashMap<>();
        properties.put("clientIpHeader", header);
        properties.put("trustedProxies", proxies);
        return Settings.parse(properties);
    }

    private static HttpServletRequest request(String remote, String forwarded) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(remote);
        // One header line for each part that "|" separates.
        when(request.getHeaders("X-Forwarded-For")).thenAnswer(invocation -> forwarded == null
                ? Collections.emptyEnumeration() : Collections.enumeration(Arrays.asList(forwarded.split("\\|"))));
        return request;
    }

    private static SecurityEvent event() {
        return SecurityEvent.builder("E_TYPE", "c", "s").build();
    }

    @Test
    public void readsAddressLiteralsOnly() {
        assertNotNull(IpLiterals.parse("192.0.2.1"));
        assertNotNull(IpLiterals.parse("2001:db8::1"));
        assertNotNull(IpLiterals.parse("::ffff:192.0.2.1"));
        assertNull(IpLiterals.parse("example.org"));
        assertNull(IpLiterals.parse("1.2"));
        assertNull(IpLiterals.parse("fe80::1%eth0"));
        assertNull(IpLiterals.parse("999.1.1.1"));
        assertNull(IpLiterals.parse(""));
        assertNull(IpLiterals.parse(null));
        assertNull(IpLiterals.parse("1".repeat(60)));
    }

    @Test
    public void matchesAnAddressAgainstARange() {
        CidrRange range = CidrRange.parse("10.1.0.0/20");

        assertTrue(range.contains(IpLiterals.parse("10.1.15.255")));
        assertFalse(range.contains(IpLiterals.parse("10.1.16.0")));
        assertFalse(range.contains(IpLiterals.parse("::1")));
        assertFalse(range.contains(null));
        assertEquals("10.1.0.0/20", range.toString());
    }

    @Test
    public void matchesASingleAddressAndAnIpv6Range() {
        assertTrue(CidrRange.parse("192.0.2.9").contains(IpLiterals.parse("192.0.2.9")));
        assertFalse(CidrRange.parse("192.0.2.9").contains(IpLiterals.parse("192.0.2.8")));
        assertTrue(CidrRange.parse("2001:db8::/32").contains(IpLiterals.parse("2001:db8:ffff::1")));
        assertTrue(CidrRange.parse("0.0.0.0/0").contains(IpLiterals.parse("198.51.100.1")));
    }

    @Test
    public void refusesARangeThatIsNotValid() {
        assertNull(CidrRange.parse("10.0.0.0/33"));
        assertNull(CidrRange.parse("10.0.0.0/x"));
        assertNull(CidrRange.parse("proxy.local/8"));
        assertNull(CidrRange.parse(null));
    }

    @Test
    public void usesTheConnectionAddressWhenNoHeaderIsConfigured() {
        String ip = ClientIpResolver.resolve(request("198.51.100.5", "203.0.113.9"), Settings.parse(null));

        assertEquals("198.51.100.5", ip);
    }

    @Test
    public void ignoresTheHeaderOfAConnectionThatIsNotATrustedProxy() {
        String ip = ClientIpResolver.resolve(request("198.51.100.5", "203.0.113.9"), proxySettings("X-Forwarded-For", "10.0.0.0/8"));

        assertEquals("198.51.100.5", ip);
    }

    @Test
    public void readsTheClientAddressFromTheHeaderOfATrustedProxy() {
        String ip = ClientIpResolver.resolve(request("10.0.0.2", "192.0.2.66, 203.0.113.9, 10.0.0.1"),
                proxySettings("X-Forwarded-For", "10.0.0.0/8"));

        assertEquals("203.0.113.9", ip);
    }

    @Test
    public void stopsAtAHeaderEntryThatIsNotAnAddress() {
        String ip = ClientIpResolver.resolve(request("10.0.0.2", "203.0.113.9, unknown, 10.0.0.1"),
                proxySettings("X-Forwarded-For", "10.0.0.0/8"));

        assertEquals("10.0.0.1", ip);
    }

    @Test
    public void fallsBackOnTheConnectionAddressWhenTheHeaderIsAbsentOrEmpty() {
        Settings settings = proxySettings("X-Forwarded-For", "10.0.0.0/8");

        assertEquals("10.0.0.2", ClientIpResolver.resolve(request("10.0.0.2", null), settings));
        assertEquals("10.0.0.2", ClientIpResolver.resolve(request("10.0.0.2", " "), settings));
    }

    @Test
    public void returnsTheLeftmostAddressWhenEveryEntryIsATrustedProxy() {
        String ip = ClientIpResolver.resolve(request("10.0.0.2", "10.0.0.7, 10.0.0.1"), proxySettings("X-Forwarded-For", "10.0.0.0/8"));

        assertEquals("10.0.0.7", ip);
    }

    @Test
    public void readsEveryLineOfTheHeaderSoThatTheLineOfTheClientCannotHideTheLineOfTheProxy() {
        // The client sent the first line, and the proxy added the second one.
        HttpServletRequest request = request("10.0.0.2", "198.51.100.66|203.0.113.9");

        assertEquals("203.0.113.9", ClientIpResolver.resolve(request, proxySettings("X-Forwarded-For", "10.0.0.0/8")));
    }

    @Test
    public void refusesATextWithAColonThatStartsWithADotBeforeAnyLookup() {
        // The JDK takes a text that starts with a dot for a host name, and asks the resolver.
        assertFalse(IpLiterals.looksLikeLiteral(".:a"));
        assertFalse(IpLiterals.looksLikeLiteral(".1:2"));
        assertNull(IpLiterals.parse(".:a"));
        assertTrue(IpLiterals.looksLikeLiteral("::1"));
        assertTrue(IpLiterals.looksLikeLiteral("2001:db8::1"));
        assertTrue(IpLiterals.looksLikeLiteral("::ffff:192.0.2.1"));
    }

    @Test
    public void neverLooksUpATextThatIsNotAnAddress() {
        assertNull(IpLiterals.parse("999.1.1.1"));
        assertNull(IpLiterals.parse("1.2.3.256"));
        assertNull(IpLiterals.parse("1..2.3"));
        assertNull(IpLiterals.parse("1.2.3.4444"));
        assertNull(IpLiterals.parse("1.2.3."));
        assertEquals("1.2.3.255", IpLiterals.parse("1.2.3.255").getHostAddress());
    }

    @Test
    public void neverReadsTheUsersOfAnElevationFromTheLoggingKey() {
        // The key joins two names with " as ", and a name can hold that text: it cannot be read back.
        MDC.put(SUDO_LOGGING_KEY, "alice as root");
        try {
            assertNull(SudoIdentity.of(mock(HttpServletRequest.class)));
            assertNull(SudoIdentity.of(null));
        } finally {
            MDC.remove(SUDO_LOGGING_KEY);
        }
    }

    @Test
    public void restoresThePreviousContextOfTheThread() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        assertNull(RequestContext.open(request, "192.0.2.1", "alice"));
        RequestContext outer = RequestContext.current();

        RequestContext previous = RequestContext.open(request, "192.0.2.2", null);
        RequestContext.restore(previous);

        assertSame(outer, RequestContext.current());
        assertSame(request, outer.getRequest());
    }

    @Test
    public void readsTheRealUserOfAnElevatedRequestFromItsAttributes() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getAttribute(SudoIdentity.ATTR_REAL_USER)).thenReturn("alice");
        when(request.getAttribute(SudoIdentity.ATTR_TARGET_USER)).thenReturn("root");

        SudoIdentity identity = SudoIdentity.of(request);

        assertEquals("alice", identity.getRealUser());
        assertEquals("root", identity.getTargetUser());
    }

    @Test
    public void keepsANameThatHoldsTheSeparatorOfTheLoggingKey() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getAttribute(SudoIdentity.ATTR_REAL_USER)).thenReturn("eve as root");
        when(request.getAttribute(SudoIdentity.ATTR_TARGET_USER)).thenReturn("root");

        SudoIdentity identity = SudoIdentity.of(request);

        assertEquals("eve as root", identity.getRealUser());
        assertEquals("root", identity.getTargetUser());
    }

    @Test
    public void findsNoElevationInARequestThatIsNotElevated() {
        assertNull(SudoIdentity.of(mock(HttpServletRequest.class)));
        assertNull(SudoIdentity.of(null));
    }

    @Test
    public void hashesTheSessionIdentifierAndNeverCreatesASession() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpSession session = mock(HttpSession.class);
        when(session.getId()).thenReturn("abc");
        when(request.getSession(false)).thenReturn(session);

        String ref = SessionRef.of(request);

        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ref);
        assertNull(SessionRef.of(mock(HttpServletRequest.class)));
        assertNull(SessionRef.of(null));
        assertNull(SessionRef.hash(null));
    }

    @Test
    public void givesNoReferenceForASessionThatEnded() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getSession(false)).thenThrow(new IllegalStateException());

        assertNull(SessionRef.of(request));
    }

    @Test
    public void marksAnEventOutsideARequestAsBackground() {
        SecurityEvent enriched = EventEnricher.enrich(event(), null, NOW);

        assertEquals(EventNames.CONTEXT_BACKGROUND, enriched.getContext());
        assertEquals(NOW, enriched.getTimestamp());
        assertNull(enriched.getActor());
        assertNull(enriched.getSourceIp());
    }

    @Test
    public void completesAnEventWithTheUserAndTheAddressOfTheRequest() {
        RequestContext.open(mock(HttpServletRequest.class), "203.0.113.9", "alice");

        SecurityEvent enriched = EventEnricher.enrich(event(), RequestContext.current(), NOW);

        assertEquals(EventNames.CONTEXT_REQUEST, enriched.getContext());
        assertEquals("alice", enriched.getActor());
        assertEquals("203.0.113.9", enriched.getSourceIp());
        assertNull(enriched.getEffectiveUser());
    }

    @Test
    public void keepsWhatTheCollectorAlreadyKnows() {
        RequestContext.open(mock(HttpServletRequest.class), "203.0.113.9", "alice");
        SecurityEvent known = event().toBuilder().actor("carol").sourceIp("192.0.2.1").context("request")
                .timestamp(Instant.EPOCH).build();

        SecurityEvent enriched = EventEnricher.enrich(known, RequestContext.current(), NOW);

        assertEquals("carol", enriched.getActor());
        assertEquals("192.0.2.1", enriched.getSourceIp());
        assertEquals(Instant.EPOCH, enriched.getTimestamp());
    }

    @Test
    public void namesTheRealUserOfAnElevatedRequestAsTheActor() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getAttribute(SudoIdentity.ATTR_REAL_USER)).thenReturn("alice");
        when(request.getAttribute(SudoIdentity.ATTR_TARGET_USER)).thenReturn("root");
        RequestContext.open(request, "203.0.113.9", "root");

        SecurityEvent enriched = EventEnricher.enrich(event(), RequestContext.current(), NOW);

        assertEquals("alice", enriched.getActor());
        assertEquals("root", enriched.getEffectiveUser());
    }

    @Test
    public void keepsAnActorThatIsNotTheAccountOfTheElevation() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getAttribute(SudoIdentity.ATTR_REAL_USER)).thenReturn("alice");
        when(request.getAttribute(SudoIdentity.ATTR_TARGET_USER)).thenReturn("root");
        RequestContext.open(request, "203.0.113.9", "root");

        SecurityEvent enriched = EventEnricher.enrich(event().toBuilder().actor("carol").build(), RequestContext.current(), NOW);

        assertEquals("carol", enriched.getActor());
        assertNull(enriched.getEffectiveUser());
    }
}

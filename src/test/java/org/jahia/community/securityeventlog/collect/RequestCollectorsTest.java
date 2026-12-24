package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.RecordingLog;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.params.valves.AuthValveContext;
import org.jahia.params.valves.LoginEngineAuthValveImpl;
import org.jahia.pipelines.PipelineException;
import org.jahia.pipelines.valves.ValveContext;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class RequestCollectorsTest {

    private RecordingLog log;
    private RequestFilter filter;
    private RequestUserFilter userFilter;
    private LoginFailureValve valve;

    @Before
    public void setUp() {
        log = new RecordingLog();
        filter = new RequestFilter();
        filter.setEventLog(log);
        filter.init((javax.servlet.FilterConfig) null);
        userFilter = new RequestUserFilter();
        userFilter.setCurrentUser(() -> "alice");
        userFilter.init((javax.servlet.FilterConfig) null);
        valve = new LoginFailureValve();
        valve.setEventLog(log);
    }

    @After
    public void clearThread() {
        filter.destroy();
        userFilter.destroy();
        RequestContext.restore(null);
    }

    private static HttpServletRequest request(String method, String servletPath, String pathInfo) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getParameter("runScript")).thenReturn("true");
        when(request.getMethod()).thenReturn(method);
        when(request.getServletPath()).thenReturn(servletPath);
        when(request.getPathInfo()).thenReturn(pathInfo);
        when(request.getRemoteAddr()).thenReturn("198.51.100.5");
        return request;
    }

    private static HttpServletResponse response(int status) {
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(response.getStatus()).thenReturn(status);
        return response;
    }

    /** The rest of the chain when Jahia authenticates the request: the second filter of the module runs. */
    private FilterChain authenticated(FilterChain next) {
        return (req, res) -> userFilter.doFilter(req, res, next);
    }

    // --- the servlet filters ---

    @Test
    public void givesTheContextOfTheRequestToTheRestOfTheChainThenClearsIt() throws IOException, ServletException {
        HttpServletRequest request = request("GET", "/cms", "/render/live/en/sites/acme/home.html");
        AtomicReference<RequestContext> early = new AtomicReference<>();
        AtomicReference<RequestContext> late = new AtomicReference<>();
        FilterChain chain = (req, res) -> {
            early.set(RequestContext.current());
            authenticated((req2, res2) -> late.set(RequestContext.current())).doFilter(req, res);
        };

        filter.doFilter(request, response(200), chain);

        assertNull(early.get().getUser());
        assertFalse(early.get().isIdentified());
        assertEquals("198.51.100.5", early.get().getClientIp());
        assertEquals("alice", late.get().getUser());
        assertTrue(late.get().isIdentified());
        assertEquals("198.51.100.5", late.get().getClientIp());
        assertNull(RequestContext.current());
        assertTrue(log.events().isEmpty());
    }

    @Test
    public void usesTheUserOfTheContainerWhenJahiaKnowsNone() throws IOException, ServletException {
        userFilter.setCurrentUser(() -> null);
        HttpServletRequest request = request("GET", "/modules", "/tools/index.jsp");
        when(request.getRemoteUser()).thenReturn("toolsAdmin");
        AtomicReference<RequestContext> seen = new AtomicReference<>();

        filter.doFilter(request, response(200), authenticated((req, res) -> seen.set(RequestContext.current())));

        assertEquals("toolsAdmin", seen.get().getUser());
    }

    @Test
    public void identifiesNothingOutsideARequestOfTheModule() throws IOException, ServletException {
        FilterChain chain = mock(FilterChain.class);
        HttpServletRequest request = request("GET", "/cms", "/render");

        userFilter.doFilter(request, response(200), chain);
        userFilter.doFilter(mock(ServletRequest.class), mock(ServletResponse.class), chain);

        assertNull(RequestContext.current());
        verify(chain).doFilter(any(HttpServletRequest.class), any());
    }

    @Test
    public void recordsACallToTheProvisioningApi() throws IOException, ServletException {
        filter.doFilter(request("POST", "/modules", "/api/provisioning"), response(200), authenticated(mock(FilterChain.class)));

        SecurityEvent event = log.single();
        assertEquals("PROVISIONING_API_CALL", event.getEventType());
        assertEquals("administration", event.getCategory());
        assertEquals("request", event.getSource());
        assertEquals(Outcome.SUCCESS, event.getOutcome());
        assertEquals("/modules/api/provisioning", event.getPath());
        assertEquals("POST", event.getDetail().get("method"));
        assertEquals("200", event.getDetail().get("status"));
    }

    @Test
    public void recordsARefusedCallAsDenied() throws IOException, ServletException {
        filter.doFilter(request("POST", "/modules/tools/groovyConsole.jsp", null), response(401), mock(FilterChain.class));

        SecurityEvent event = log.single();
        assertEquals("GROOVY_CONSOLE_EXECUTION", event.getEventType());
        assertEquals(Outcome.DENIED, event.getOutcome());
    }

    @Test
    public void recordsAWatchedRequestThatEndsWithAnException() throws IOException, ServletException {
        FilterChain chain = mock(FilterChain.class);
        doThrow(new ServletException("boom")).when(chain).doFilter(any(), any());

        try {
            filter.doFilter(request("POST", "/modules", "/api/provisioning"), response(200), chain);
            fail("The exception must reach the caller");
        } catch (ServletException expected) {
            // expected
        }

        SecurityEvent event = log.single();
        assertEquals(Outcome.FAILURE, event.getOutcome());
        assertFalse(event.getDetail().containsKey("status"));
        assertNull(RequestContext.current());
    }

    @Test
    public void recordsAWatchedRequestThatJahiaSendsToTheLoginPageAsDenied() throws IOException, ServletException {
        // The filter of the core that protects the tools answers, so the second filter never runs.
        filter.doFilter(request("POST", "/modules/tools/groovyConsole.jsp", null), response(302), mock(FilterChain.class));

        SecurityEvent event = log.single();
        assertEquals("GROOVY_CONSOLE_EXECUTION", event.getEventType());
        assertEquals(Outcome.DENIED, event.getOutcome());
        assertEquals(RequestFilter.REASON_NOT_AUTHENTICATED, event.getReason());
        assertEquals("302", event.getDetail().get("status"));
    }

    @Test
    public void namesTheUserThatTheEarlyAccessCheckRefuses() throws IOException, ServletException {
        HttpServletRequest request = request("POST", "/modules/tools/groovyConsole.jsp", null);
        org.jahia.services.usermanager.JahiaUser user = mock(org.jahia.services.usermanager.JahiaUser.class);
        when(user.getUsername()).thenReturn("bob");
        when(request.getAttribute(CurrentUser.ATTR_USER)).thenReturn(user);

        filter.doFilter(request, response(302), mock(FilterChain.class));

        SecurityEvent event = log.single();
        assertEquals(Outcome.DENIED, event.getOutcome());
        assertEquals("bob", event.getActor());
        assertEquals(RequestFilter.REASON_NOT_AUTHORIZED, event.getReason());
    }

    @Test
    public void recordsARedirectAfterTheAuthenticationAsASuccess() throws IOException, ServletException {
        filter.doFilter(request("POST", "/modules/tools/groovyConsole.jsp", null), response(302), authenticated(mock(FilterChain.class)));

        SecurityEvent event = log.single();
        assertEquals(Outcome.SUCCESS, event.getOutcome());
        assertNull(event.getReason());
    }

    @Test
    public void neverFailsARequestWhenTheLogFails() throws IOException, ServletException {
        org.jahia.community.securityeventlog.SecurityEventLog broken = mock(org.jahia.community.securityeventlog.SecurityEventLog.class);
        when(broken.settings()).thenReturn(org.jahia.community.securityeventlog.config.Settings.parse(null));
        doThrow(new IllegalStateException("disk")).when(broken).recordEvent(any());
        filter.setEventLog(broken);
        FilterChain chain = mock(FilterChain.class);
        HttpServletRequest request = request("POST", "/modules", "/api/provisioning");
        HttpServletResponse response = response(200);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        assertNull(RequestContext.current());
    }

    @Test
    public void passesARequestWithTheConnectionAddressWhenTheHeaderOfTheProxyCannotBeRead() throws IOException, ServletException {
        log.configure(java.util.Map.of("clientIpHeader", "X-Forwarded-For", "trustedProxies", "198.51.100.5"));
        HttpServletRequest request = request("GET", "/cms", "/render");
        when(request.getHeaders("X-Forwarded-For")).thenThrow(new IllegalStateException("test: the request is recycled"));
        AtomicReference<RequestContext> seen = new AtomicReference<>();
        HttpServletResponse response = response(200);

        filter.doFilter(request, response, (req, res) -> seen.set(RequestContext.current()));

        assertEquals("198.51.100.5", seen.get().getClientIp());
        assertNull(RequestContext.current());
    }

    @Test
    public void recordsAScriptRunThatAClientSendsWithGetAndNoViewOfTheConsole() throws IOException, ServletException {
        HttpServletRequest run = request("GET", "/modules/tools/groovyConsole.jsp", null);
        HttpServletRequest view = request("GET", "/modules/tools/groovyConsole.jsp", null);
        when(view.getParameter("runScript")).thenReturn(null);

        filter.doFilter(view, response(200), authenticated(mock(FilterChain.class)));
        filter.doFilter(run, response(200), authenticated(mock(FilterChain.class)));

        SecurityEvent event = log.single();
        assertEquals("GROOVY_CONSOLE_EXECUTION", event.getEventType());
        assertEquals("GET", event.getDetail().get("method"));
    }

    @Test
    public void mapsTheStatusOfAResponseToAnOutcome() {
        assertEquals(Outcome.SUCCESS, RequestFilter.outcomeOf(200, false));
        assertEquals(Outcome.SUCCESS, RequestFilter.outcomeOf(302, true));
        assertEquals(Outcome.DENIED, RequestFilter.outcomeOf(302, false));
        assertEquals(Outcome.DENIED, RequestFilter.outcomeOf(403, true));
        assertEquals(Outcome.DENIED, RequestFilter.outcomeOf(401, false));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(500, true));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(404, false));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(-1, true));
    }

    @Test
    public void passesARequestThatIsNotHttpWithoutAContext() throws IOException, ServletException {
        ServletRequest request = mock(ServletRequest.class);
        ServletResponse response = mock(ServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        assertTrue(log.events().isEmpty());
    }

    // --- the valve of the failed logins ---

    private static AuthValveContext authContext(HttpServletRequest request) {
        AuthValveContext context = mock(AuthValveContext.class);
        when(context.getRequest()).thenReturn(request);
        return context;
    }

    @Test
    public void recordsAFormLoginThatFailsWithTheNameThatTheClientSent() throws PipelineException {
        HttpServletRequest request = request("POST", "/cms", "/login");
        when(request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT)).thenReturn(LoginEngineAuthValveImpl.BAD_PASSWORD);
        when(request.getParameter("username")).thenReturn("bob");

        valve.invoke(authContext(request), mock(ValveContext.class));

        SecurityEvent event = log.single();
        assertEquals("LOGIN_FAILURE", event.getEventType());
        assertEquals(Outcome.FAILURE, event.getOutcome());
        assertEquals(LoginEngineAuthValveImpl.BAD_PASSWORD, event.getReason());
        assertEquals("bob", event.getTarget());
        assertNull(event.getActor());
        assertEquals("198.51.100.5", event.getSourceIp());
        assertEquals("valve", event.getSource());
        assertEquals("form", event.getDetail().get("method"));
    }

    @Test
    public void cutsALongNameOfAFailedLogin() throws PipelineException {
        HttpServletRequest request = request("POST", "/cms", "/login");
        when(request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT)).thenReturn(LoginEngineAuthValveImpl.UNKNOWN_USER);
        when(request.getParameter("username")).thenReturn("x".repeat(300));

        valve.invoke(authContext(request), mock(ValveContext.class));

        assertEquals("x".repeat(100) + "(+200)", log.single().getTarget());
    }

    @Test
    public void leavesOutTheNameOfAFailedLoginWhenTheSettingsSaySo() throws PipelineException {
        log.configure(Map.of("logFailedLoginName", "false"));
        HttpServletRequest request = request("POST", "/cms", "/login");
        when(request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT)).thenReturn(LoginEngineAuthValveImpl.UNKNOWN_USER);
        when(request.getParameter("username")).thenReturn("hunter2");

        valve.invoke(authContext(request), mock(ValveContext.class));

        assertNull(log.single().getTarget());
    }

    @Test
    public void recordsNothingForALoginThatSucceedsOrARequestWithoutCredentials() throws PipelineException {
        HttpServletRequest login = request("POST", "/cms", "/login");
        when(login.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT)).thenReturn(LoginEngineAuthValveImpl.OK);

        valve.invoke(authContext(login), mock(ValveContext.class));
        valve.invoke(authContext(request("GET", "/cms", "/render")), mock(ValveContext.class));
        valve.invoke("not an auth context", mock(ValveContext.class));

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void recordsCredentialsInAHeaderThatAreRejectedAndNeverReadsThem() throws PipelineException {
        HttpServletRequest request = request("GET", "/modules", "/graphql");
        when(request.getHeader("Authorization")).thenReturn("Basic Ym9iOmh1bnRlcjI=");

        valve.invoke(authContext(request), mock(ValveContext.class));

        SecurityEvent event = log.single();
        assertEquals("LOGIN_FAILURE", event.getEventType());
        assertEquals(LoginFailureValve.REASON_CREDENTIALS_REJECTED, event.getReason());
        assertEquals("basic", event.getDetail().get("method"));
        assertNull(event.getTarget());
        assertEquals(1, event.getDetail().size());
    }

    @Test
    public void recordsOneFailureWhenJahiaAuthenticatesARequestTwice() throws PipelineException {
        HttpServletRequest request = request("GET", "/modules", "/tools/index.jsp");
        when(request.getHeader("Authorization")).thenReturn("Basic Ym9iOmh1bnRlcjI=");
        java.util.Map<String, Object> attributes = new java.util.HashMap<>();
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
                .when(request).setAttribute(any(), any());
        when(request.getAttribute(any())).thenAnswer(invocation -> attributes.get(invocation.<String>getArgument(0)));

        valve.invoke(authContext(request), mock(ValveContext.class));
        valve.invoke(authContext(request), mock(ValveContext.class));

        assertEquals(1, log.events().size());
    }

    @Test
    public void recordsAFailureEvenWhenTheNextValveThrows() throws PipelineException {
        HttpServletRequest request = request("POST", "/cms", "/login");
        when(request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT)).thenReturn(LoginEngineAuthValveImpl.ACCOUNT_LOCKED);
        ValveContext next = mock(ValveContext.class);
        AuthValveContext context = authContext(request);
        doThrow(new PipelineException("boom")).when(next).invokeNext(context);

        try {
            valve.invoke(context, next);
            fail("The exception must reach the caller");
        } catch (PipelineException expected) {
            // expected
        }

        assertEquals(LoginEngineAuthValveImpl.ACCOUNT_LOCKED, log.single().getReason());
    }

    @Test
    public void neverBreaksAnAuthenticationWhenTheLogFails() throws PipelineException {
        AuthValveContext context = mock(AuthValveContext.class);
        when(context.getRequest()).thenThrow(new IllegalStateException("request recycled"));
        ValveContext next = mock(ValveContext.class);
        doAnswer(invocation -> null).when(next).invokeNext(context);

        valve.invoke(context, next);

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void readsOnlyTheNameOfTheSchemeOfAnAuthorizationHeader() {
        assertEquals("basic", LoginFailureValve.schemeOf("Basic Ym9iOmh1bnRlcjI="));
        assertEquals("apitoken", LoginFailureValve.schemeOf(" APIToken abc.def "));
        assertEquals("other", LoginFailureValve.schemeOf("Ym9iOmh1bnRlcjI="));
        assertEquals("other", LoginFailureValve.schemeOf("x1 y"));
        assertEquals("other", LoginFailureValve.schemeOf("averyveryverylongschemename value"));
    }

    @Test
    public void neverGivesAWordOfAHeaderThatHasNoKnownScheme() {
        // A client forgot the scheme: the first word is a part of the credential.
        assertEquals("other", LoginFailureValve.schemeOf("correct horse battery"));
        assertEquals("other", LoginFailureValve.schemeOf("hunter two"));
        assertEquals("other", LoginFailureValve.schemeOf("Basic"));
        assertEquals("other", LoginFailureValve.schemeOf(""));
    }

    @Test
    public void namesEachSchemeThatItKnows() {
        for (String scheme : new String[] {"Basic", "Bearer", "Digest", "Negotiate", "NTLM", "APIToken"}) {
            assertEquals(scheme.toLowerCase(java.util.Locale.ROOT), LoginFailureValve.schemeOf(scheme + " abc"));
        }
    }

    @Test
    public void comparesAValveWithItself() {
        Object sameValve = valve;
        Object notAValve = "valve";

        assertEquals(sameValve, valve);
        assertEquals(sameValve.hashCode(), valve.hashCode());
        assertNotEquals(valve, notAValve);
    }
}

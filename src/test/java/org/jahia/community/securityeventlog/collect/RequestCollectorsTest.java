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
    private LoginFailureValve valve;

    @Before
    public void setUp() {
        log = new RecordingLog();
        filter = new RequestFilter();
        filter.setEventLog(log);
        filter.setCurrentUser(() -> "alice");
        filter.init((javax.servlet.FilterConfig) null);
        valve = new LoginFailureValve();
        valve.setEventLog(log);
    }

    @After
    public void clearThread() {
        filter.destroy();
        RequestContext.restore(null);
    }

    private static HttpServletRequest request(String method, String servletPath, String pathInfo) {
        HttpServletRequest request = mock(HttpServletRequest.class);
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

    // --- the servlet filter ---

    @Test
    public void givesTheContextOfTheRequestToTheRestOfTheChainThenClearsIt() throws IOException, ServletException {
        HttpServletRequest request = request("GET", "/cms", "/render/live/en/sites/acme/home.html");
        AtomicReference<RequestContext> seen = new AtomicReference<>();
        FilterChain chain = (req, res) -> seen.set(RequestContext.current());

        filter.doFilter(request, response(200), chain);

        assertEquals("alice", seen.get().getUser());
        assertEquals("198.51.100.5", seen.get().getClientIp());
        assertNull(RequestContext.current());
        assertTrue(log.events().isEmpty());
    }

    @Test
    public void usesTheUserOfTheContainerWhenJahiaKnowsNone() throws IOException, ServletException {
        filter.setCurrentUser(() -> null);
        HttpServletRequest request = request("GET", "/modules", "/tools/index.jsp");
        when(request.getRemoteUser()).thenReturn("toolsAdmin");
        AtomicReference<RequestContext> seen = new AtomicReference<>();

        filter.doFilter(request, response(200), (req, res) -> seen.set(RequestContext.current()));

        assertEquals("toolsAdmin", seen.get().getUser());
    }

    @Test
    public void recordsACallToTheProvisioningApi() throws IOException, ServletException {
        filter.doFilter(request("POST", "/modules", "/api/provisioning"), response(200), mock(FilterChain.class));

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
    public void mapsTheStatusOfAResponseToAnOutcome() {
        assertEquals(Outcome.SUCCESS, RequestFilter.outcomeOf(302));
        assertEquals(Outcome.DENIED, RequestFilter.outcomeOf(403));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(500));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(404));
        assertEquals(Outcome.FAILURE, RequestFilter.outcomeOf(-1));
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
    public void comparesAValveWithItself() {
        assertEquals(valve, valve);
        assertEquals(valve.hashCode(), valve.hashCode());
        assertFalse(valve.equals("valve"));
    }
}

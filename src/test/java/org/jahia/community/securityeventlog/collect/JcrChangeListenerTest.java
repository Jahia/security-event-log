package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.RecordingLog;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.services.content.JCREventIterator;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRObservationManager;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRValueWrapper;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.jcr.PathNotFoundException;
import javax.jcr.RepositoryException;
import javax.jcr.observation.Event;
import javax.servlet.http.HttpServletRequest;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class JcrChangeListenerTest {

    private static final String BOB = "/users/ab/cd/bob";

    private RecordingLog log;
    private JcrChangeListener listener;
    private JCRSessionWrapper session;

    @Before
    public void setUp() {
        log = new RecordingLog();
        listener = new JcrChangeListener();
        listener.setEventLog(log);
        session = mock(JCRSessionWrapper.class);
    }

    @After
    public void clearThread() {
        RequestContext.restore(null);
    }

    private static Event event(int type, String path, String userId, String... nodeTypes) throws RepositoryException {
        JCRObservationManager.EventWrapper event = mock(JCRObservationManager.EventWrapper.class);
        when(event.getType()).thenReturn(type);
        when(event.getPath()).thenReturn(path);
        when(event.getUserID()).thenReturn(userId);
        when(event.getNodeTypes()).thenReturn(Arrays.asList(nodeTypes));
        return event;
    }

    private JCREventIterator events(Event... events) {
        Iterator<Event> iterator = List.of(events).iterator();
        JCREventIterator result = mock(JCREventIterator.class);
        when(result.hasNext()).thenAnswer(invocation -> iterator.hasNext());
        when(result.nextEvent()).thenAnswer(invocation -> iterator.next());
        when(result.getSession()).thenReturn(session);
        return result;
    }

    private JCRNodeWrapper node(String path) throws RepositoryException {
        JCRNodeWrapper node = mock(JCRNodeWrapper.class);
        when(session.getNode(path)).thenReturn(node);
        return node;
    }

    private static void openRequestOf(String user) {
        RequestContext.open(mock(HttpServletRequest.class), "198.51.100.5", null);
        RequestContext.identify(user);
    }

    @Test
    public void listensToTheSecurityNodesOfTheDefaultWorkspace() {
        assertEquals("default", listener.getWorkspace());
        assertTrue(Arrays.asList(listener.getNodeTypes()).containsAll(
                List.of("jnt:user", "jnt:group", "jnt:member", "jnt:ace", "jnt:acl", "jnt:role", "jnt:externalPermissions",
                        "patnt:token")));
        assertNotEquals(0, listener.getEventTypes() & Event.NODE_REMOVED);
        assertNotEquals(0, listener.getEventTypes() & Event.PROPERTY_CHANGED);
        assertEquals(0, listener.getEventTypes() & Event.NODE_MOVED);
    }

    @Test
    public void recordsAChangeWithTheUserOfTheJcrSession() throws RepositoryException {
        listener.onEvent(events(event(Event.NODE_ADDED, BOB, "alice", "jnt:user"),
                event(Event.PROPERTY_ADDED, BOB + "/j:password", "alice", "jnt:user")));

        SecurityEvent event = log.single();
        assertEquals("USER_CREATED", event.getEventType());
        assertEquals("alice", event.getActor());
        assertFalse(event.getDetail().containsKey("jcrSession"));
    }

    @Test
    public void namesTheSystemAsTheActorOfASystemSessionOutsideARequest() throws RepositoryException {
        listener.onEvent(events(event(Event.NODE_REMOVED, "/groups/editors", " system ", "jnt:group")));

        SecurityEvent event = log.single();
        assertEquals("GROUP_DELETED", event.getEventType());
        assertEquals("system", event.getActor());
        assertEquals("system", event.getDetail().get("jcrSession"));
    }

    @Test
    public void leavesTheActorOfASystemSessionToTheRequest() throws RepositoryException {
        openRequestOf("alice");

        listener.onEvent(events(event(Event.NODE_REMOVED, BOB, null, "jnt:user")));

        SecurityEvent event = log.single();
        // The log itself adds the user of the request to an event that has no actor.
        assertNull(event.getActor());
        assertEquals("system", event.getDetail().get("jcrSession"));
    }

    @Test
    public void readsTheRolesOfANewEntry() throws RepositoryException {
        String ace = "/sites/acme/j:acl/GRANT_u_bob";
        JCRNodeWrapper node = node(ace);
        JCRPropertyWrapper roles = mock(JCRPropertyWrapper.class);
        JCRValueWrapper editor = mock(JCRValueWrapper.class);
        JCRValueWrapper reviewer = mock(JCRValueWrapper.class);
        when(editor.getString()).thenReturn("editor");
        when(reviewer.getString()).thenReturn("reviewer");
        when(roles.getValues()).thenReturn(new JCRValueWrapper[] {editor, reviewer});
        when(node.hasProperty("j:roles")).thenReturn(true);
        when(node.getProperty("j:roles")).thenReturn(roles);

        listener.onEvent(events(event(Event.NODE_ADDED, ace, "alice", "jnt:ace")));

        assertEquals("editor,reviewer", log.single().getDetail().get("roles"));
    }

    @Test
    public void readsTheNewStateOfALockAndOfAnInheritance() throws RepositoryException {
        JCRNodeWrapper user = node(BOB);
        JCRPropertyWrapper locked = mock(JCRPropertyWrapper.class);
        when(locked.getBoolean()).thenReturn(true);
        when(user.hasProperty("j:accountLocked")).thenReturn(true);
        when(user.getProperty("j:accountLocked")).thenReturn(locked);
        JCRNodeWrapper acl = node("/sites/acme/j:acl");
        JCRPropertyWrapper inherit = mock(JCRPropertyWrapper.class);
        when(inherit.getBoolean()).thenReturn(false);
        when(acl.hasProperty("j:inherit")).thenReturn(true);
        when(acl.getProperty("j:inherit")).thenReturn(inherit);

        listener.onEvent(events(event(Event.PROPERTY_CHANGED, BOB + "/j:accountLocked", "alice", "jnt:user"),
                event(Event.PROPERTY_CHANGED, "/sites/acme/j:acl/j:inherit", "alice", "jnt:acl")));

        assertEquals(2, log.events().size());
        assertEquals("true", log.events().get(0).getDetail().get("locked"));
        assertEquals("false", log.events().get(1).getDetail().get("inherit"));
    }

    @Test
    public void recordsAChangeWithoutItsDetailWhenTheNodeCannotBeRead() throws RepositoryException {
        String ace = "/sites/acme/j:acl/GRANT_u_bob";
        when(session.getNode(ace)).thenThrow(new PathNotFoundException(ace));

        listener.onEvent(events(event(Event.NODE_ADDED, ace, "alice", "jnt:ace")));

        assertEquals("ACL_ENTRY_ADDED", log.single().getEventType());
        assertFalse(log.single().getDetail().containsKey("roles"));
    }

    @Test
    public void neverFailsTheSaveWhenAnEventCannotBeRead() throws RepositoryException {
        Event broken = mock(Event.class);
        when(broken.getType()).thenReturn(Event.NODE_ADDED);
        when(broken.getPath()).thenThrow(new RepositoryException("gone"));

        listener.onEvent(events(broken));

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void stillRecordsTheOtherChangesOfASaveWhenOneRecordFails() throws RepositoryException {
        org.jahia.community.securityeventlog.SecurityEventLog failingOnce = mock(org.jahia.community.securityeventlog.SecurityEventLog.class);
        java.util.List<SecurityEvent> recorded = new java.util.ArrayList<>();
        org.mockito.Mockito.doThrow(new IllegalStateException("first"))
                .doAnswer(invocation -> recorded.add(invocation.getArgument(0)))
                .when(failingOnce).recordEvent(org.mockito.ArgumentMatchers.any());
        listener.setEventLog(failingOnce);

        listener.onEvent(events(event(Event.NODE_ADDED, "/groups/a", "alice", "jnt:group"),
                event(Event.NODE_ADDED, "/groups/b", "alice", "jnt:group")));

        assertEquals(1, recorded.size());
        assertEquals("b", recorded.get(0).getTarget());
    }

    @Test
    public void ignoresAMoveAndAChangeOfAnotherKindOfNode() throws RepositoryException {
        listener.onEvent(events(event(Event.NODE_MOVED, BOB, "alice", "jnt:user"),
                event(Event.NODE_ADDED, "/sites/acme/home", "alice", "jnt:page")));

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void knowsTheNamesOfASystemSession() {
        assertTrue(JcrChangeListener.isSystem(null));
        assertTrue(JcrChangeListener.isSystem(" "));
        assertTrue(JcrChangeListener.isSystem("System"));
        assertFalse(JcrChangeListener.isSystem("root"));
    }
}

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
        // The node type registry of Jahia does not run in a unit test: no type has a supertype here.
        listener.setTypeTest((type, supertype) -> false);
        // A test that needs the answer of a system session gives its own.
        listener.setUserNodeTest(path -> {
            throw new RepositoryException("test: no system session");
        });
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
                List.of("jnt:user", "jnt:group", "jnt:member", "jnt:ace", "jnt:externalAce", "jnt:acl", "jnt:role",
                        "jnt:externalPermissions", "patnt:token")));
        assertNotEquals(0, listener.getEventTypes() & Event.NODE_REMOVED);
        assertNotEquals(0, listener.getEventTypes() & Event.PROPERTY_CHANGED);
        // A move tells a new order of the nodes from a node that a save replaced.
        assertNotEquals(0, listener.getEventTypes() & Event.NODE_MOVED);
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

        assertEquals(List.of("editor", "reviewer"), log.single().getDetailLists().get("roles"));
        assertFalse(log.single().getDetail().containsKey("roles"));
    }

    @Test
    public void keepsARoleWhoseNameHoldsACommaAsOneRole() throws RepositoryException {
        String ace = "/sites/acme/j:acl/GRANT_u_bob";
        JCRNodeWrapper node = node(ace);
        JCRPropertyWrapper roles = mock(JCRPropertyWrapper.class);
        JCRValueWrapper odd = mock(JCRValueWrapper.class);
        when(odd.getString()).thenReturn("editor,owner");
        when(roles.getValues()).thenReturn(new JCRValueWrapper[] {odd});
        when(node.hasProperty("j:roles")).thenReturn(true);
        when(node.getProperty("j:roles")).thenReturn(roles);

        listener.onEvent(events(event(Event.NODE_ADDED, ace, "alice", "jnt:ace")));

        assertEquals(List.of("editor,owner"), log.single().getDetailLists().get("roles"));
    }

    @Test
    public void writesThatALockIsOffWhenTheSaveRemovedItsProperty() throws RepositoryException {
        JCRNodeWrapper user = node(BOB);
        when(user.hasProperty("j:accountLocked")).thenReturn(false);

        listener.onEvent(events(event(Event.PROPERTY_REMOVED, BOB + "/j:accountLocked", "alice", "jnt:user")));

        assertEquals("USER_LOCK_CHANGED", log.single().getEventType());
        assertEquals("false", log.single().getDetail().get("locked"));
    }

    @Test
    public void writesThatAListInheritsWhenTheSaveRemovedItsProperty() throws RepositoryException {
        JCRNodeWrapper acl = node("/sites/acme/j:acl");
        when(acl.hasProperty("j:inherit")).thenReturn(false);

        listener.onEvent(events(event(Event.PROPERTY_REMOVED, "/sites/acme/j:acl/j:inherit", "alice", "jnt:acl")));

        assertEquals("ACL_INHERITANCE_CHANGED", log.single().getEventType());
        assertEquals("true", log.single().getDetail().get("inherit"));
    }

    @Test
    public void recordsARoleWhoseTypeExtendsTheTypeOfARole() throws RepositoryException {
        listener.setTypeTest((type, supertype) -> "acme:role".equals(type) && "jnt:role".equals(supertype));

        listener.onEvent(events(event(Event.NODE_ADDED, "/roles/custom", "alice", "acme:role"),
                event(Event.NODE_ADDED, "/sites/acme/home", "alice", "jnt:page")));

        assertEquals("ROLE_CREATED", log.single().getEventType());
        assertEquals("custom", log.single().getTarget());
    }

    @Test
    public void recordsADerivedEntryWhoseEventNamesOnlyItsOwnType() throws RepositoryException {
        listener.setTypeTest((type, supertype) -> "jnt:externalAce".equals(type) && "jnt:ace".equals(supertype));

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/j:acl/REF_x", "alice", "jnt:externalAce")));

        assertEquals("ACL_ENTRY_ADDED", log.single().getEventType());
        assertEquals("true", log.single().getDetail().get("derived"));
    }

    @Test
    public void recordsNoRoleUpdateForExternalPermissionsWhoseParentIsNotARole() throws RepositoryException {
        JCRNodeWrapper page = node("/sites/acme/home");
        when(page.isNodeType("jnt:role")).thenReturn(false);
        JCRNodeWrapper role = node("/roles/editor");
        when(role.isNodeType("jnt:role")).thenReturn(true);

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/home/extra", "alice", "jnt:externalPermissions"),
                event(Event.NODE_ADDED, "/roles/editor/currentSite-access", "alice", "jnt:externalPermissions")));

        assertEquals("ROLE_UPDATED", log.single().getEventType());
        assertEquals("editor", log.single().getTarget());
        assertEquals(0, log.losses());
    }

    @Test
    public void recordsARoleUpdateThatItCannotCheckAndSaysSo() throws RepositoryException {
        // The repository also says "not found" for a node that the session cannot read.
        when(session.getNode("/roles/hidden")).thenThrow(new PathNotFoundException("/roles/hidden"));
        when(session.getNode("/roles/editor")).thenThrow(new RepositoryException("test: the repository does not answer"));

        listener.onEvent(events(event(Event.NODE_REMOVED, "/roles/hidden/currentSite-access", "alice", "jnt:externalPermissions"),
                event(Event.NODE_ADDED, "/roles/editor/currentSite-access", "alice", "jnt:externalPermissions")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals("ROLE_UPDATED", event.getEventType());
            assertEquals("false", event.getDetail().get("roleVerified"));
        }
    }

    @Test
    public void addsNoMarkToARoleUpdateThatItChecked() throws RepositoryException {
        JCRNodeWrapper role = node("/roles/editor");
        when(role.isNodeType("jnt:role")).thenReturn(true);

        listener.onEvent(events(event(Event.NODE_ADDED, "/roles/editor/currentSite-access", "alice", "jnt:externalPermissions")));

        assertFalse(log.single().getDetail().containsKey("roleVerified"));
    }

    private JCRNodeWrapper memberNode(String path, String principalPath) throws RepositoryException {
        JCRNodeWrapper member = node(path);
        JCRPropertyWrapper reference = mock(JCRPropertyWrapper.class);
        JCRNodeWrapper principal = mock(JCRNodeWrapper.class);
        when(principal.getPath()).thenReturn(principalPath);
        when(reference.getNode()).thenReturn(principal);
        when(member.hasProperty("j:member")).thenReturn(true);
        when(member.getProperty("j:member")).thenReturn(reference);
        return member;
    }

    @Test
    public void readsTheMemberFromTheReferenceOfTheNodeAndNotFromItsName() throws RepositoryException {
        String member = "/groups/editors/j:members/users/ab/cd/bob";
        memberNode(member, "/users/ef/gh/carol");

        listener.onEvent(events(event(Event.NODE_ADDED, member, "alice", "jnt:member")));

        SecurityEvent event = log.single();
        assertEquals("GROUP_MEMBER_ADDED", event.getEventType());
        assertEquals("/users/ef/gh/carol", event.getDetail().get("member"));
        assertEquals("carol", event.getDetail().get("memberName"));
        assertEquals("true", event.getDetail().get("nameMismatch"));
        // The removal of the node can give only the path of the node: this field links the two lines.
        assertEquals("/users/ab/cd/bob", event.getDetail().get("memberNode"));
    }

    @Test
    public void addsNoMarkToAMemberWhoseNodeHasTheNameOfItsPrincipal() throws RepositoryException {
        String member = "/groups/editors/j:members/users/ab/cd/bob";
        memberNode(member, "/users/ab/cd/bob");

        listener.onEvent(events(event(Event.PROPERTY_CHANGED, member + "/j:member", "alice", "jnt:member")));

        SecurityEvent event = log.single();
        assertEquals("GROUP_MEMBER_CHANGED", event.getEventType());
        assertEquals("/users/ab/cd/bob", event.getDetail().get("member"));
        assertFalse(event.getDetail().containsKey("nameMismatch"));
        assertFalse(event.getDetail().containsKey("memberNode"));
    }

    private JCRNodeWrapper entryNode(String path, String principal, String type) throws RepositoryException {
        JCRNodeWrapper entry = node(path);
        JCRPropertyWrapper principalProperty = mock(JCRPropertyWrapper.class);
        when(principalProperty.getString()).thenReturn(principal);
        when(entry.hasProperty("j:principal")).thenReturn(true);
        when(entry.getProperty("j:principal")).thenReturn(principalProperty);
        JCRPropertyWrapper typeProperty = mock(JCRPropertyWrapper.class);
        when(typeProperty.getString()).thenReturn(type);
        when(entry.hasProperty("j:aceType")).thenReturn(true);
        when(entry.getProperty("j:aceType")).thenReturn(typeProperty);
        return entry;
    }

    @Test
    public void readsThePrincipalAndTheTypeOfAnEntryFromItsPropertiesAndNotFromItsName() throws RepositoryException {
        String entry = "/sites/acme/j:acl/DENY_u_bob";
        entryNode(entry, "g:reviewers", "GRANT");

        listener.onEvent(events(event(Event.NODE_ADDED, entry, "alice", "jnt:ace")));

        // Jahia applies the properties of the entry: the line must give them.
        SecurityEvent event = log.single();
        assertEquals("reviewers", event.getTarget());
        assertEquals("group", event.getDetail().get("principalType"));
        assertEquals("GRANT", event.getDetail().get("aceType"));
        assertEquals("true", event.getDetail().get("nameMismatch"));
    }

    @Test
    public void givesThePrincipalOfADerivedEntryAndNoMarkWhenTheNameAgrees() throws RepositoryException {
        entryNode("/sites/acme/j:acl/REF_editor_access_u_bob", "u:bob", "GRANT");
        entryNode("/sites/acme/j:acl/GRANT_u_bob", "u:bob", "GRANT");

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/j:acl/REF_editor_access_u_bob", "alice", "jnt:externalAce"),
                event(Event.NODE_ADDED, "/sites/acme/j:acl/GRANT_u_bob", "alice", "jnt:ace")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals("bob", event.getTarget());
            assertEquals("user", event.getDetail().get("principalType"));
            assertFalse(event.getDetail().containsKey("nameMismatch"));
        }
    }

    @Test
    public void saysThatItCouldNotReadThePrincipalOfAMemberOrOfAnEntry() throws RepositoryException {
        String member = "/groups/editors/j:members/users/ab/cd/bob";
        JCRNodeWrapper memberNode = node(member);
        JCRPropertyWrapper reference = mock(JCRPropertyWrapper.class);
        when(reference.getNode()).thenThrow(new javax.jcr.ItemNotFoundException("test: the reference names no node"));
        when(memberNode.hasProperty("j:member")).thenReturn(true);
        when(memberNode.getProperty("j:member")).thenReturn(reference);
        // An entry with no principal, and an entry that the session cannot read.
        node("/sites/acme/j:acl/GRANT_u_bob");
        when(session.getNode("/sites/acme/j:acl/GRANT_u_carol")).thenThrow(new RepositoryException("test: no answer"));

        listener.onEvent(events(event(Event.NODE_ADDED, member, "alice", "jnt:member"),
                event(Event.NODE_ADDED, "/sites/acme/j:acl/GRANT_u_bob", "alice", "jnt:ace"),
                event(Event.NODE_ADDED, "/sites/acme/j:acl/GRANT_u_carol", "alice", "jnt:ace")));

        // The line gives what the name of the node says, and says that nothing confirms it.
        assertEquals(3, log.events().size());
        assertEquals("/users/ab/cd/bob", log.events().get(0).getDetail().get("member"));
        assertEquals("bob", log.events().get(1).getTarget());
        assertEquals("carol", log.events().get(2).getTarget());
        for (SecurityEvent event : log.events()) {
            assertEquals(event.getEventType(), "false", event.getDetail().get("principalVerified"));
            assertFalse(event.getDetail().containsKey("nameMismatch"));
        }
    }

    @Test
    public void addsNoMarkToAPrincipalThatItRead() throws RepositoryException {
        entryNode("/sites/acme/j:acl/GRANT_u_bob", "u:bob", "GRANT");

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/j:acl/GRANT_u_bob", "alice", "jnt:ace")));

        assertFalse(log.single().getDetail().containsKey("principalVerified"));
    }

    @Test
    public void saysThatNothingConfirmsThePrincipalOfARemovedNode() throws RepositoryException {
        listener.onEvent(events(event(Event.NODE_REMOVED, "/sites/acme/j:acl/GRANT_u_carol", "alice", "jnt:ace"),
                event(Event.NODE_REMOVED, "/groups/editors/j:members/users/ab/cd/bob", "alice", "jnt:member")));

        assertEquals(2, log.events().size());
        assertEquals("carol", log.events().get(0).getTarget());
        assertEquals("bob", log.events().get(1).getDetail().get("memberName"));
        for (SecurityEvent event : log.events()) {
            assertEquals(event.getEventType(), "false", event.getDetail().get("principalVerified"));
        }
    }

    @Test
    public void saysThatItCouldNotReadThePlaceOfANode() throws RepositoryException {
        // The repository gives the same answer for a node that is gone and for one that the session cannot read.
        when(session.getNode(BOB)).thenThrow(new javax.jcr.PathNotFoundException("test"));
        when(session.getNode("/users/ef")).thenThrow(new RepositoryException("test"));

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/administrators", "bob", "jnt:group"),
                event(Event.NODE_REMOVED, "/users/ef/carol", "alice", "jnt:user")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals(event.getEventType(), "false", event.getDetail().get("placeVerified"));
            assertFalse(event.getDetail().containsKey("insideUserNode"));
        }
    }

    @Test
    public void asksASystemSessionForAFolderThatTheUserCannotRead() throws RepositoryException {
        // A user without a role reads their own node, and not the folders above it.
        when(node(BOB).isNodeType("jnt:user")).thenReturn(true);
        node(BOB + "/tokens");
        for (String folder : List.of("/users", "/users/ab", "/users/ab/cd")) {
            when(session.getNode(folder)).thenThrow(new javax.jcr.PathNotFoundException("test"));
        }
        listener.setUserNodeTest(path -> false);

        listener.onEvent(events(event(Event.PROPERTY_CHANGED, BOB + "/j:firstName", "bob", "jnt:user"),
                event(Event.NODE_ADDED, BOB + "/tokens/ci", "bob", "patnt:token")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals("bob", event.getTarget());
            assertFalse(event.getEventType(), event.getDetail().containsKey("placeVerified"));
            assertFalse(event.getEventType(), event.getDetail().containsKey("insideUserNode"));
        }
    }

    @Test
    public void findsAUserNodeThatOnlyASystemSessionCanRead() throws RepositoryException {
        when(session.getNode(BOB)).thenThrow(new javax.jcr.PathNotFoundException("test"));
        listener.setUserNodeTest(BOB::equals);

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/administrators", "carol", "jnt:group")));

        assertEquals("true", log.single().getDetail().get("insideUserNode"));
    }

    @Test
    public void givesTheOwnerOfTheApiTokensThatADeletedUserHad() throws RepositoryException {
        // The whole tree of the user is gone: only the changes of the save tell what it was.
        when(session.getNode(org.mockito.ArgumentMatchers.startsWith(BOB))).thenThrow(new javax.jcr.PathNotFoundException("test"));
        listener.setUserNodeTest(path -> {
            throw new javax.jcr.PathNotFoundException(path);
        });

        listener.onEvent(events(event(Event.NODE_REMOVED, BOB + "/tokens/ci", "alice", "patnt:token"),
                event(Event.NODE_REMOVED, BOB, "alice", "jnt:user")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals("bob", event.getTarget());
            assertFalse(event.getEventType(), event.getDetail().containsKey("placeVerified"));
            assertFalse(event.getEventType(), event.getDetail().containsKey("unusualPlace"));
        }
    }

    @Test
    public void readsThePlaceOnlyWhereAUserCanBe() throws RepositoryException {
        when(session.getNode("/groups/editors/j:members/users/ab/cd")).thenThrow(new javax.jcr.PathNotFoundException("test"));

        listener.onEvent(events(event(Event.NODE_REMOVED, "/groups/editors/j:members/users/ab/cd/bob", "alice", "jnt:member")));

        // No user node is below the groups: the answer of the repository changes nothing here.
        assertFalse(log.single().getDetail().containsKey("placeVerified"));
    }

    /** Makes the parent folders of a user, and the node of the user. */
    private void userNode(String path) throws RepositoryException {
        for (String parent = JcrEventMapper.parentOf(path); parent.length() > 1; parent = JcrEventMapper.parentOf(parent)) {
            node(parent);
        }
        when(node(path).isNodeType("jnt:user")).thenReturn(true);
    }

    @Test
    public void givesTheUserThatHoldsAnApiTokenAsItsOwner() throws RepositoryException {
        userNode(BOB);
        node(BOB + "/tokens");

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/tokens/ci", "bob", "patnt:token")));

        SecurityEvent event = log.single();
        assertEquals("bob", event.getTarget());
        assertFalse(event.getDetail().containsKey("unusualPlace"));
        assertFalse(event.getDetail().containsKey("placeVerified"));
    }

    @Test
    public void givesTheNearestUserAsTheOwnerOfAnApiTokenInAnotherFolder() throws RepositoryException {
        userNode(BOB);
        node(BOB + "/files");
        node(BOB + "/files/root");
        node(BOB + "/files/root/tokens");

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/files/root/tokens/ci", "bob", "patnt:token")));

        // The folder "root" is no user: the user who holds the node is its owner.
        assertEquals("bob", log.single().getTarget());
        assertEquals("true", log.single().getDetail().get("unusualPlace"));
    }

    @Test
    public void marksAnApiTokenOfAUserNodeBelowAnotherUserNode() throws RepositoryException {
        userNode(BOB);
        when(node(BOB + "/root").isNodeType("jnt:user")).thenReturn(true);
        node(BOB + "/root/tokens");

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/root/tokens/ci", "bob", "patnt:token")));

        assertEquals("true", log.single().getDetail().get("insideUserNode"));
    }

    @Test
    public void marksAnApiTokenOfAUserNodeThatIsNotWhereJahiaReadsTheUsers() throws RepositoryException {
        userNode("/sites/acme/contents/root");
        node("/sites/acme/contents/root/tokens");

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/contents/root/tokens/ci", "alice", "patnt:token")));

        assertEquals("root", log.single().getTarget());
        assertEquals("true", log.single().getDetail().get("unusualPlace"));
    }

    @Test
    public void givesNoOwnerToAnApiTokenThatNoUserHolds() throws RepositoryException {
        for (String path : List.of("/sites", "/sites/acme", "/sites/acme/root", "/sites/acme/root/tokens")) {
            node(path);
        }

        listener.onEvent(events(event(Event.NODE_ADDED, "/sites/acme/root/tokens/ci", "alice", "patnt:token")));

        assertNull(log.single().getTarget());
        assertEquals("true", log.single().getDetail().get("unusualPlace"));
    }

    @Test
    public void saysThatItCouldNotReadTheOwnerOfAnApiToken() throws RepositoryException {
        when(session.getNode(BOB)).thenThrow(new javax.jcr.PathNotFoundException("test"));

        listener.onEvent(events(event(Event.NODE_REMOVED, BOB + "/tokens/ci", "alice", "patnt:token")));

        assertEquals("bob", log.single().getTarget());
        assertEquals("false", log.single().getDetail().get("placeVerified"));
    }

    @Test
    public void namesASignInPropertyThatThePersonOfTheSessionWrote() throws RepositoryException {
        listener.onEvent(events(event(Event.PROPERTY_CHANGED, BOB + "/j:invalidateSessionTime", "bob", "jnt:user"),
                event(Event.PROPERTY_ADDED, BOB + "/j:rememberMeTokens", "bob", "jnt:user"),
                event(Event.PROPERTY_ADDED, BOB + "/j:lastPublished", "bob", "jnt:user")));

        SecurityEvent event = log.single();
        assertEquals("USER_UPDATED", event.getEventType());
        assertEquals("bob", event.getActor());
        assertEquals(List.of("j:invalidateSessionTime", "j:rememberMeTokens"), event.getDetailLists().get("properties"));
    }

    @Test
    public void ignoresASignInPropertyThatJahiaWrote() throws RepositoryException {
        listener.onEvent(events(event(Event.PROPERTY_CHANGED, BOB + "/j:invalidateSessionTime", " system ", "jnt:user")));
        // A system session can name the user that signs in.
        when(session.isSystem()).thenReturn(true);
        listener.onEvent(events(event(Event.PROPERTY_CHANGED, BOB + "/j:rememberMeTokens", "bob", "jnt:user")));

        assertTrue(log.events().isEmpty());
        assertEquals(0, log.losses());
    }

    @Test
    public void marksAGroupAUserOrARoleThatIsBelowAUserNode() throws RepositoryException {
        // Each user can write below their own node. A node there is no group, user or role of Jahia.
        JCRNodeWrapper home = node(BOB);
        when(home.isNodeType("jnt:user")).thenReturn(true);

        listener.onEvent(events(event(Event.NODE_ADDED, BOB + "/administrators", "bob", "jnt:group"),
                event(Event.NODE_ADDED, BOB + "/files/root", "bob", "jnt:user"),
                event(Event.NODE_ADDED, BOB + "/roles/owner", "bob", "jnt:role"),
                event(Event.NODE_ADDED, BOB + "/fake/j:members/users/root", "bob", "jnt:member")));

        assertEquals(4, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertEquals(event.getEventType(), "true", event.getDetail().get("insideUserNode"));
        }
    }

    @Test
    public void addsNoMarkToANodeAtItsUsualPlace() throws RepositoryException {
        userNode(BOB);
        node(BOB + "/tokens");

        listener.onEvent(events(event(Event.NODE_ADDED, BOB, "alice", "jnt:user"),
                event(Event.NODE_ADDED, BOB + "/tokens/ci", "bob", "patnt:token")));

        assertEquals(2, log.events().size());
        for (SecurityEvent event : log.events()) {
            assertFalse(event.getEventType(), event.getDetail().containsKey("insideUserNode"));
            assertFalse(event.getEventType(), event.getDetail().containsKey("placeVerified"));
        }
    }

    @Test
    public void namesAUserWhoseNameLooksLikeTheSystemAsThatUser() throws RepositoryException {
        for (String name : new String[] {"System", "SYSTEM", "system", " System "}) {
            log.events().clear();

            listener.onEvent(events(event(Event.NODE_REMOVED, "/groups/editors", name, "jnt:group")));

            SecurityEvent event = log.single();
            assertEquals(name, name, event.getActor());
            assertFalse(name, event.getDetail().containsKey("jcrSession"));
        }
    }

    @Test
    public void saysThatASessionHasSystemRightsAndKeepsTheUserThatItNames() throws RepositoryException {
        when(session.isSystem()).thenReturn(true);

        listener.onEvent(events(event(Event.NODE_REMOVED, "/groups/editors", "alice", "jnt:group")));

        SecurityEvent event = log.single();
        assertEquals("alice", event.getActor());
        assertEquals("system", event.getDetail().get("jcrSession"));
    }

    @Test
    public void recordsNoPasswordChangeForAUserNodeThatOnlyChangesItsPlace() throws RepositoryException {
        Event move = event(Event.NODE_MOVED, BOB, "alice", "jnt:user");
        when(move.getInfo()).thenReturn(java.util.Map.of("srcChildRelPath", "bob", "destChildRelPath", "carol"));

        listener.onEvent(events(event(Event.NODE_REMOVED, BOB, "alice", "jnt:user"),
                event(Event.NODE_ADDED, BOB, "alice", "jnt:user"), move));

        assertTrue(log.events().isEmpty());
        assertEquals(0, log.losses());
    }

    @Test
    public void stillRecordsTheChangesThatItReadWhenTheRepositoryStopsToGiveThem() throws RepositoryException {
        Iterator<Event> iterator = List.of(event(Event.NODE_ADDED, "/groups/a", "alice", "jnt:group")).iterator();
        JCREventIterator broken = mock(JCREventIterator.class);
        when(broken.hasNext()).thenReturn(true);
        when(broken.nextEvent()).thenAnswer(invocation -> {
            if (iterator.hasNext()) {
                return iterator.next();
            }
            throw new IllegalStateException("test: the repository gives no other change");
        });
        when(broken.getSession()).thenReturn(session);

        listener.onEvent(broken);

        assertEquals("a", log.single().getTarget());
        assertEquals(1, log.losses());
    }

    @Test
    public void usesTheConstantOfJahiaForTheIdOfASystemSession() {
        assertEquals(org.apache.jackrabbit.core.security.JahiaLoginModule.SYSTEM, JcrChangeListener.SYSTEM_SESSION_ID);
    }

    @Test
    public void stillRecordsTheOtherChangesOfASaveWhenOneChangeCannotBeRead() throws RepositoryException {
        Event broken = event(Event.NODE_ADDED, "/groups/a", "alice", "jnt:group");
        when(broken.getPath()).thenThrow(new RepositoryException("gone"));

        listener.onEvent(events(broken, event(Event.NODE_ADDED, "/groups/b", "alice", "jnt:group")));

        assertEquals("b", log.single().getTarget());
        assertEquals(1, log.losses());
    }

    @Test
    public void countsAChangeWhoseNodeTypesAreNotKnown() throws RepositoryException {
        Event plain = mock(Event.class);
        when(plain.getType()).thenReturn(Event.NODE_ADDED);
        when(plain.getPath()).thenReturn("/groups/a");

        listener.onEvent(events(plain, event(Event.NODE_ADDED, "/groups/c", "alice")));

        assertTrue(log.events().isEmpty());
        assertEquals(2, log.losses());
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
        assertEquals(1, log.losses());
    }

    @Test
    public void countsAChangeThatALinkageErrorStopsAndNeverFailsTheSave() throws RepositoryException {
        org.jahia.community.securityeventlog.SecurityEventLog broken = mock(org.jahia.community.securityeventlog.SecurityEventLog.class);
        org.mockito.Mockito.doThrow(new NoClassDefFoundError("test")).when(broken).recordEvent(org.mockito.ArgumentMatchers.any());
        listener.setEventLog(broken);

        listener.onEvent(events(event(Event.NODE_ADDED, BOB, "alice", "jnt:user"),
                event(Event.NODE_ADDED, "/groups/editors", "alice", "jnt:group")));

        org.mockito.Mockito.verify(broken, org.mockito.Mockito.times(2)).recordLoss();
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
        org.mockito.Mockito.verify(failingOnce).recordLoss();
    }

    @Test
    public void ignoresAMoveAndAChangeOfAnotherKindOfNode() throws RepositoryException {
        listener.onEvent(events(event(Event.NODE_MOVED, BOB, "alice", "jnt:user"),
                event(Event.NODE_ADDED, "/sites/acme/home", "alice", "jnt:page")));

        assertTrue(log.events().isEmpty());
    }

    @Test
    public void knowsTheIdsOfASystemSession() {
        assertTrue(JcrChangeListener.isSystemId(null));
        assertTrue(JcrChangeListener.isSystemId(""));
        assertTrue(JcrChangeListener.isSystemId(" "));
        assertTrue(JcrChangeListener.isSystemId(" system "));
        assertFalse(JcrChangeListener.isSystemId("System"));
        assertFalse(JcrChangeListener.isSystemId("system"));
        assertFalse(JcrChangeListener.isSystemId("root"));
    }
}

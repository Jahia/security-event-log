package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.SecurityEvent;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class JcrEventMapperTest {

    private static final String BOB = "/users/ab/cd/bob";

    private static ObservedChange added(String path, String... types) {
        return new ObservedChange(ObservedChange.Action.NODE_ADDED, path, Arrays.asList(types));
    }

    private static ObservedChange removed(String path, String... types) {
        return new ObservedChange(ObservedChange.Action.NODE_REMOVED, path, Arrays.asList(types));
    }

    private static ObservedChange property(String path, String... types) {
        return new ObservedChange(ObservedChange.Action.PROPERTY_CHANGED, path, Arrays.asList(types));
    }

    private static List<SecurityEvent> map(ObservedChange... changes) {
        List<SecurityEvent> events = new ArrayList<>();
        for (MappedChange mapped : JcrEventMapper.map(Arrays.asList(changes))) {
            events.add(mapped.getEvent().build());
        }
        return events;
    }

    private static SecurityEvent single(ObservedChange... changes) {
        List<SecurityEvent> events = map(changes);
        assertEquals(1, events.size());
        return events.get(0);
    }

    @Test
    public void reportsANewUserAsOneEvent() {
        SecurityEvent event = single(added(BOB, "jnt:user"), property(BOB + "/j:password", "jnt:user"),
                property(BOB + "/j:firstName", "jnt:user"));

        assertEquals("USER_CREATED", event.getEventType());
        assertEquals("user", event.getCategory());
        assertEquals("bob", event.getTarget());
        assertEquals(BOB, event.getPath());
        assertEquals("jcr", event.getSource());
        assertNull(event.getSite());
        assertTrue(event.getDetail().isEmpty());
    }

    @Test
    public void reportsADeletedUserWithItsSite() {
        SecurityEvent event = single(removed("/sites/acme/users/ab/cd/bob", "jnt:user"));

        assertEquals("USER_DELETED", event.getEventType());
        assertEquals("acme", event.getSite());
        assertEquals("bob", event.getTarget());
    }

    @Test
    public void reportsAPasswordChangeALockChangeAndTheOtherPropertiesApart() {
        List<SecurityEvent> events = map(property(BOB + "/j:password", "jnt:user"), property(BOB + "/j:accountLocked", "jnt:user"),
                property(BOB + "/j:lastName", "jnt:user"), property(BOB + "/j:email", "jnt:user"));

        assertEquals(3, events.size());
        assertEquals("USER_PASSWORD_CHANGED", events.get(0).getEventType());
        assertEquals("USER_LOCK_CHANGED", events.get(1).getEventType());
        assertEquals("USER_UPDATED", events.get(2).getEventType());
        assertEquals("j:email,j:lastName", events.get(2).getDetail().get("properties"));
    }

    @Test
    public void ignoresThePropertiesThatJahiaWritesByItself() {
        List<SecurityEvent> events = map(property(BOB + "/jcr:lastLoginDate", "jnt:user"),
                property(BOB + "/j:rememberMeTokens", "jnt:user"), property(BOB + "/jcr:lastModified", "jnt:user"));

        assertTrue(events.isEmpty());
    }

    @Test
    public void ignoresTheNodesThatAreNotAboutSecurity() {
        List<SecurityEvent> events = map(added("/sites/acme/home/page", "jnt:page"), property("/sites/acme/home/jcr:title", "jnt:page"),
                added(BOB + "/j:addresses", "jnt:addresses"));

        assertTrue(events.isEmpty());
    }

    @Test
    public void reportsTheLifeOfAGroup() {
        String group = "/sites/acme/groups/editors";

        assertEquals("GROUP_CREATED", single(added(group, "jnt:group")).getEventType());
        assertEquals("GROUP_DELETED", single(removed(group, "jnt:group")).getEventType());
        SecurityEvent updated = single(property(group + "/j:hidden", "jnt:group"));
        assertEquals("GROUP_UPDATED", updated.getEventType());
        assertEquals("editors", updated.getTarget());
        assertEquals("group", updated.getCategory());
    }

    @Test
    public void reportsAMemberThatJoinsOrLeavesAGroup() {
        String member = "/sites/acme/groups/editors/j:members/users/ab/cd/bob";

        SecurityEvent joined = single(added(member, "jnt:member"), property(member + "/j:member", "jnt:member"));
        SecurityEvent left = single(removed(member, "jnt:member"));

        assertEquals("GROUP_MEMBER_ADDED", joined.getEventType());
        assertEquals("editors", joined.getTarget());
        assertEquals("/sites/acme/groups/editors", joined.getPath());
        assertEquals("/users/ab/cd/bob", joined.getDetail().get("member"));
        assertEquals("bob", joined.getDetail().get("memberName"));
        assertEquals("acme", joined.getSite());
        assertEquals("GROUP_MEMBER_REMOVED", left.getEventType());
    }

    @Test
    public void ignoresAMemberNodeThatOnlyChanges() {
        assertTrue(map(property("/groups/g/j:members/users/bob/j:member", "jnt:member")).isEmpty());
        assertTrue(map(added("/somewhere/else", "jnt:member")).isEmpty());
    }

    @Test
    public void reportsAnAccessControlEntryWithItsPrincipal() {
        String ace = "/sites/acme/home/j:acl/GRANT_u_bob";

        SecurityEvent granted = single(added(ace, "jnt:ace"), property(ace + "/j:roles", "jnt:ace"));
        SecurityEvent changed = single(property(ace + "/j:roles", "jnt:ace"));
        SecurityEvent revoked = single(removed("/sites/acme/home/j:acl/DENY_g_site-users", "jnt:ace"));

        assertEquals("ACL_ENTRY_ADDED", granted.getEventType());
        assertEquals("access-control", granted.getCategory());
        assertEquals("/sites/acme/home", granted.getPath());
        assertEquals("bob", granted.getTarget());
        assertEquals("GRANT", granted.getDetail().get("aceType"));
        assertEquals("user", granted.getDetail().get("principalType"));
        assertEquals("GRANT_u_bob", granted.getDetail().get("entry"));
        assertEquals("ACL_ENTRY_CHANGED", changed.getEventType());
        assertEquals("ACL_ENTRY_REMOVED", revoked.getEventType());
        assertEquals("site-users", revoked.getTarget());
        assertEquals("group", revoked.getDetail().get("principalType"));
        assertEquals("DENY", revoked.getDetail().get("aceType"));
    }

    @Test
    public void reportsAnEntryWithAnUnusualNameWithoutAPrincipal() {
        SecurityEvent event = single(added("/j:acl/custom", "jnt:ace"));

        assertEquals("/", event.getPath());
        assertNull(event.getTarget());
        assertEquals("custom", event.getDetail().get("entry"));
    }

    @Test
    public void ignoresTheEntriesThatJahiaDerivesFromTheRealOnes() {
        assertTrue(map(added("/sites/acme/j:acl/REF_x", "jnt:externalAce")).isEmpty());
        assertTrue(map(property("/sites/acme/home/j:acl/GRANT_u_bob/jcr:lastModified", "jnt:ace")).isEmpty());
    }

    @Test
    public void reportsAChangeOfInheritanceAndARemovedList() {
        String acl = "/sites/acme/home/j:acl";

        SecurityEvent inherit = single(property(acl + "/j:inherit", "jnt:acl"));
        SecurityEvent removedAcl = single(removed(acl, "jnt:acl"));

        assertEquals("ACL_INHERITANCE_CHANGED", inherit.getEventType());
        assertEquals("/sites/acme/home", inherit.getPath());
        assertEquals("ACL_REMOVED", removedAcl.getEventType());
        assertTrue(map(added(acl, "jnt:acl")).isEmpty());
        assertTrue(map(property(acl + "/other", "jnt:acl")).isEmpty());
    }

    @Test
    public void reportsAnInheritanceThatChangesOnAListThatTheSameSaveCreates() {
        String acl = "/sites/acme/home/j:acl";

        SecurityEvent event = single(added(acl, "jnt:acl"), property(acl + "/j:inherit", "jnt:acl"));

        assertEquals("ACL_INHERITANCE_CHANGED", event.getEventType());
        assertEquals("/sites/acme/home", event.getPath());
    }

    @Test
    public void reportsANodeThatOneSaveRemovesAndAddsAgainAsAChange() {
        String ace = "/sites/acme/home/j:acl/GRANT_u_bob";
        String member = "/groups/editors/j:members/users/ab/cd/bob";

        List<MappedChange> entry = JcrEventMapper.map(Arrays.asList(removed(ace, "jnt:ace"), added(ace, "jnt:ace")));
        SecurityEvent group = single(removed("/groups/editors", "jnt:group"), added("/groups/editors", "jnt:group"));

        assertEquals(1, entry.size());
        assertEquals("ACL_ENTRY_CHANGED", entry.get(0).getEvent().build().getEventType());
        assertTrue(entry.get(0).isNodeExists());
        assertEquals("GROUP_UPDATED", group.getEventType());
        assertTrue(map(removed(member, "jnt:member"), added(member, "jnt:member")).isEmpty());
    }

    @Test
    public void reportsTheLifeOfARole() {
        String role = "/roles/editor";

        assertEquals("ROLE_CREATED", single(added(role, "jnt:role")).getEventType());
        assertEquals("ROLE_DELETED", single(removed(role, "jnt:role")).getEventType());
        SecurityEvent updated = single(property(role + "/j:permissionNames", "jnt:role"));
        assertEquals("ROLE_UPDATED", updated.getEventType());
        assertEquals("editor", updated.getTarget());
        assertEquals("j:permissionNames", updated.getDetail().get("properties"));
    }

    @Test
    public void reportsAPersonalApiTokenWithItsOwnerAndNeverItsValue() {
        String token = BOB + "/tokens/ci-token";

        SecurityEvent created = single(added(token, "patnt:token"), property(token + "/digest", "patnt:token"));
        SecurityEvent deleted = single(removed(token, "patnt:token"));
        SecurityEvent updated = single(property(token + "/active", "patnt:token"));

        assertEquals("API_TOKEN_CREATED", created.getEventType());
        assertEquals("api-token", created.getCategory());
        assertEquals("bob", created.getTarget());
        assertEquals("ci-token", created.getDetail().get("tokenName"));
        assertFalse(created.getDetail().containsKey("properties"));
        assertEquals("API_TOKEN_DELETED", deleted.getEventType());
        assertEquals("API_TOKEN_UPDATED", updated.getEventType());
        assertEquals("active", updated.getDetail().get("properties"));
    }

    private static final String EDITOR = "/roles/editor";
    private static final String EXTERNAL = "jnt:externalPermissions";

    @Test
    public void reportsNewExternalPermissionsAsAnUpdateOfTheirRole() {
        String scope = EDITOR + "/currentSite-access";

        SecurityEvent event = single(added(scope, EXTERNAL), property(scope + "/j:permissionNames", EXTERNAL),
                property(scope + "/j:path", EXTERNAL));

        assertEquals("ROLE_UPDATED", event.getEventType());
        assertEquals("access-control", event.getCategory());
        assertEquals("editor", event.getTarget());
        assertEquals(EDITOR, event.getPath());
        assertEquals("currentSite-access", event.getDetail().get("externalPermissions"));
        assertFalse(event.getDetail().containsKey("properties"));
    }

    @Test
    public void reportsChangedAndRemovedExternalPermissionsAsAnUpdateOfTheirRole() {
        String scope = EDITOR + "/currentSite-access";

        SecurityEvent changed = single(property(scope + "/j:permissionNames", EXTERNAL));
        SecurityEvent removed = single(removed(scope, EXTERNAL));

        assertEquals("ROLE_UPDATED", changed.getEventType());
        assertEquals("editor", changed.getTarget());
        assertEquals("currentSite-access", changed.getDetail().get("externalPermissions"));
        assertEquals("ROLE_UPDATED", removed.getEventType());
        assertEquals(EDITOR, removed.getPath());
        assertEquals("currentSite-access", removed.getDetail().get("externalPermissions"));
    }

    @Test
    public void reportsNoRoleUpdateForATechnicalPropertyOfExternalPermissions() {
        String scope = EDITOR + "/currentSite-access";

        List<SecurityEvent> technicalOnly = map(property(scope + "/jcr:lastModified", EXTERNAL),
                property(scope + "/jcr:lastModifiedBy", EXTERNAL));
        SecurityEvent withARealChange = single(property(scope + "/jcr:lastModified", EXTERNAL),
                property(scope + "/j:permissionNames", EXTERNAL));

        assertTrue(technicalOnly.toString(), technicalOnly.isEmpty());
        assertEquals("ROLE_UPDATED", withARealChange.getEventType());
        assertEquals("currentSite-access", withARealChange.getDetail().get("externalPermissions"));
    }

    @Test
    public void reportsOneUpdateForARoleAndItsExternalPermissionsInOneSave() {
        SecurityEvent event = single(property(EDITOR + "/currentSite-access/j:permissionNames", EXTERNAL),
                property(EDITOR + "/j:permissionNames", "jnt:role"),
                added(EDITOR + "/jcr:system-access", EXTERNAL));

        assertEquals("ROLE_UPDATED", event.getEventType());
        assertEquals("j:permissionNames", event.getDetail().get("properties"));
        assertEquals("currentSite-access,jcr:system-access", event.getDetail().get("externalPermissions"));
    }

    @Test
    public void reportsOneEventForARoleThatIsCreatedOrDeletedWithItsExternalPermissions() {
        String scope = EDITOR + "/currentSite-access";

        SecurityEvent created = single(added(EDITOR, "jnt:role"), added(scope, EXTERNAL),
                property(scope + "/j:permissionNames", EXTERNAL));
        SecurityEvent deleted = single(removed(scope, EXTERNAL), removed(EDITOR, "jnt:role"));

        assertEquals("ROLE_CREATED", created.getEventType());
        assertTrue(created.getDetail().isEmpty());
        assertEquals("ROLE_DELETED", deleted.getEventType());
        assertTrue(deleted.getDetail().isEmpty());
    }

    @Test
    public void reportsTheExternalPermissionsOfASubRoleOnThatSubRole() {
        SecurityEvent event = single(property(EDITOR + "/reviewer/currentSite-access/j:permissionNames", EXTERNAL));

        assertEquals("reviewer", event.getTarget());
        assertEquals(EDITOR + "/reviewer", event.getPath());
    }

    @Test
    public void keepsTheOrderOfTheNodesOfASave() {
        List<SecurityEvent> events = map(added("/groups/a", "jnt:group"), added(BOB, "jnt:user"), property("/groups/a/x", "jnt:group"));

        assertEquals("GROUP_CREATED", events.get(0).getEventType());
        assertEquals("USER_CREATED", events.get(1).getEventType());
    }

    @Test
    public void readsTheSiteOfAPath() {
        assertEquals("acme", JcrEventMapper.siteOf("/sites/acme"));
        assertEquals("acme", JcrEventMapper.siteOf("/sites/acme/users/x"));
        assertNull(JcrEventMapper.siteOf("/sites/"));
        assertNull(JcrEventMapper.siteOf("/users/x"));
    }
}

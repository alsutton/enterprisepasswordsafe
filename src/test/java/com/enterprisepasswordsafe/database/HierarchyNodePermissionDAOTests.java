/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.database;

import com.enterprisepasswordsafe.database.derived.AbstractUserSummary;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.nodes.GroupNodeDefaultPermission;
import com.enterprisepasswordsafe.engine.nodes.UserNodeDefaultPermission;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;

/**
 * Test cases for {@link HierarchyNodePermissionDAO}, covering the default
 * password permission lookups used by the node password-defaults UI and by
 * the permission inheritance walk in {@code ChangePermissionsAction} and
 * {@code PasswordImporter}.
 *
 * <p>
 * The important behaviours pinned here are: the "0" (no permission) default
 * when no row is stored, the bottom-up ancestor walk that keeps the nearest
 * non-NONE permission and never clobbers values already in the caller's maps,
 * and the {@link GeneralSecurityException} thrown for rows with an unknown
 * permission type.
 * </p>
 */
public class HierarchyNodePermissionDAOTests extends EmbeddedDatabaseTestBase {

    private static final String INSERT_PASSWORD_DEFAULT_SQL =
            "INSERT INTO hierarchy_password_defaults(node_id, type, actor_id, permission)"
                    + " VALUES (?, ?, ?, ?)";

    //------------------------
    // getDefaultPermissionForUser

    @Test
    public void testGetDefaultPermissionForUserReturnsStoredPermission()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        AbstractUserSummary summary = getAdminUserSummary();
        HierarchyNode node = createNode("User Default", HierarchyNode.ROOT_NODE_ID);

        Map<String, PasswordPermission> userPerms = new HashMap<>();
        userPerms.put(adminUser.getId(), PasswordPermission.MODIFY);
        new HierarchyNodePermissionDAO().setDefaultPermissionsForNode(
                node.getNodeId(), userPerms, new HashMap<>());

        UserNodeDefaultPermission result = new HierarchyNodePermissionDAO()
                .getDefaultPermissionForUser(summary, node.getNodeId());

        // MODIFY is stored as its string representation "2".
        Assertions.assertEquals("2", result.getPermission());
        Assertions.assertEquals(summary.getId(), result.getUser().getId());
    }

    @Test
    public void testGetDefaultPermissionForUserReturnsZeroWhenNoDefaultStored()
            throws SQLException, GeneralSecurityException {
        getAdminUser();
        AbstractUserSummary summary = getAdminUserSummary();
        HierarchyNode node = createNode("No User Default", HierarchyNode.ROOT_NODE_ID);

        UserNodeDefaultPermission result = new HierarchyNodePermissionDAO()
                .getDefaultPermissionForUser(summary, node.getNodeId());

        Assertions.assertEquals("0", result.getPermission());
        Assertions.assertEquals(summary.getId(), result.getUser().getId());
    }

    //------------------------
    // getDefaultPermissionForGroup

    @Test
    public void testGetDefaultPermissionForGroupReturnsStoredPermission()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        Group testGroup = createTestGroup(adminUser);
        HierarchyNode node = createNode("Group Default", HierarchyNode.ROOT_NODE_ID);

        Map<String, PasswordPermission> groupPerms = new HashMap<>();
        groupPerms.put(testGroup.getId(), PasswordPermission.READ);
        new HierarchyNodePermissionDAO().setDefaultPermissionsForNode(
                node.getNodeId(), new HashMap<>(), groupPerms);

        GroupNodeDefaultPermission result = new HierarchyNodePermissionDAO()
                .getDefaultPermissionForGroup(testGroup, node.getNodeId());

        // READ is stored as its string representation "1".
        Assertions.assertEquals("1", result.getPermission());
        Assertions.assertEquals(testGroup.getId(), result.getGroup().getId());
    }

    @Test
    public void testGetDefaultPermissionForGroupReturnsZeroWhenNoDefaultStored()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        Group testGroup = createTestGroup(adminUser);
        HierarchyNode node = createNode("No Group Default", HierarchyNode.ROOT_NODE_ID);

        GroupNodeDefaultPermission result = new HierarchyNodePermissionDAO()
                .getDefaultPermissionForGroup(testGroup, node.getNodeId());

        Assertions.assertEquals("0", result.getPermission());
        Assertions.assertEquals(testGroup.getId(), result.getGroup().getId());
    }

    //------------------------
    // getDefaultPermissionsForNodeIncludingInherited

    @Test
    public void testGetDefaultPermissionsForNodeIncludingInheritedDoesNothingForNullNode()
            throws SQLException, GeneralSecurityException {
        Map<String, PasswordPermission> userPerms = new HashMap<>();
        Map<String, PasswordPermission> groupPerms = new HashMap<>();

        new HierarchyNodePermissionDAO()
                .getDefaultPermissionsForNodeIncludingInherited(null, userPerms, groupPerms);

        Assertions.assertTrue(userPerms.isEmpty());
        Assertions.assertTrue(groupPerms.isEmpty());
    }

    @Test
    public void testGetDefaultPermissionsForNodeIncludingInheritedKeepsNearestNonNoneValue()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        Group readGroup = createTestGroup(adminUser);
        Group noneGroup = createTestGroup(adminUser);

        // Three-level tree: top > middle > leaf.
        HierarchyNode top = createNode("Inherited Top", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode middle = createNode("Inherited Middle", top.getNodeId());
        HierarchyNode leaf = createNode("Inherited Leaf", middle.getNodeId());

        HierarchyNodePermissionDAO dao = new HierarchyNodePermissionDAO();

        // The top level grants the admin user MODIFY and grants a NONE entry.
        Map<String, PasswordPermission> topUserPerms = new HashMap<>();
        topUserPerms.put(adminUser.getId(), PasswordPermission.MODIFY);
        Map<String, PasswordPermission> topGroupPerms = new HashMap<>();
        topGroupPerms.put(noneGroup.getId(), PasswordPermission.NONE);
        dao.setDefaultPermissionsForNode(top.getNodeId(), topUserPerms, topGroupPerms);

        // The middle level explicitly revokes the admin user's permission
        // with NONE and grants the read-only group READ.
        Map<String, PasswordPermission> middleUserPerms = new HashMap<>();
        middleUserPerms.put(adminUser.getId(), PasswordPermission.NONE);
        Map<String, PasswordPermission> middleGroupPerms = new HashMap<>();
        middleGroupPerms.put(readGroup.getId(), PasswordPermission.READ);
        dao.setDefaultPermissionsForNode(middle.getNodeId(), middleUserPerms, middleGroupPerms);

        // The leaf grants the read-only group MODIFY, overriding the middle
        // level's weaker READ for that group.
        Map<String, PasswordPermission> leafGroupPerms = new HashMap<>();
        leafGroupPerms.put(readGroup.getId(), PasswordPermission.MODIFY);
        dao.setDefaultPermissionsForNode(leaf.getNodeId(), new HashMap<>(), leafGroupPerms);

        Map<String, PasswordPermission> userPerms = new HashMap<>();
        Map<String, PasswordPermission> groupPerms = new HashMap<>();
        dao.getDefaultPermissionsForNodeIncludingInherited(leaf.getNodeId(), userPerms, groupPerms);

        // The middle level's NONE for the admin user is skipped, so the
        // nearest non-NONE value (the top level's MODIFY) is inherited.
        Assertions.assertEquals(PasswordPermission.MODIFY, userPerms.get(adminUser.getId()));
        // The leaf's MODIFY is the nearest value for the group and wins
        // over the middle level's READ.
        Assertions.assertEquals(PasswordPermission.MODIFY, groupPerms.get(readGroup.getId()));
        // NONE entries are never inherited into the maps.
        Assertions.assertFalse(groupPerms.containsKey(noneGroup.getId()));
    }

    @Test
    public void testGetDefaultPermissionsForNodeIncludingInheritedKeepsExistingMapEntries()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();

        HierarchyNode top = createNode("Preserve Top", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode leaf = createNode("Preserve Leaf", top.getNodeId());

        HierarchyNodePermissionDAO dao = new HierarchyNodePermissionDAO();

        Map<String, PasswordPermission> topUserPerms = new HashMap<>();
        topUserPerms.put(adminUser.getId(), PasswordPermission.MODIFY);
        dao.setDefaultPermissionsForNode(top.getNodeId(), topUserPerms, new HashMap<>());

        // The caller already resolved a weaker permission for the admin user
        // (e.g. from an explicit access control rule) and seeded it into the
        // map before asking for inherited defaults.
        Map<String, PasswordPermission> userPerms = new HashMap<>();
        userPerms.put(adminUser.getId(), PasswordPermission.READ);
        Map<String, PasswordPermission> groupPerms = new HashMap<>();

        dao.getDefaultPermissionsForNodeIncludingInherited(leaf.getNodeId(), userPerms, groupPerms);

        // The inherited MODIFY must not clobber the pre-seeded READ.
        Assertions.assertEquals(PasswordPermission.READ, userPerms.get(adminUser.getId()));
    }

    //------------------------
    // Unknown permission types

    @Test
    public void testGetDefaultPermissionsForNodeThrowsOnUnknownPermissionType()
            throws SQLException, GeneralSecurityException {
        HierarchyNode node = createNode("Unknown Type", HierarchyNode.ROOT_NODE_ID);
        insertRawPermissionDefault(node.getNodeId(), "x", "actor-1", "1");

        GeneralSecurityException thrown = Assertions.assertThrows(
                GeneralSecurityException.class,
                () -> new HierarchyNodePermissionDAO().getDefaultPermissionsForNode(
                        node.getNodeId(), new HashMap<>(), new HashMap<>()));
        Assertions.assertEquals("Unknown password permission default x", thrown.getMessage());
    }

    @Test
    public void testGetDefaultPermissionsForNodeIncludingInheritedThrowsOnUnknownPermissionType()
            throws SQLException, GeneralSecurityException {
        HierarchyNode node = createNode("Unknown Type Inherited", HierarchyNode.ROOT_NODE_ID);
        insertRawPermissionDefault(node.getNodeId(), "x", "actor-1", "1");

        GeneralSecurityException thrown = Assertions.assertThrows(
                GeneralSecurityException.class,
                () -> new HierarchyNodePermissionDAO().getDefaultPermissionsForNodeIncludingInherited(
                        node.getNodeId(), new HashMap<>(), new HashMap<>()));
        Assertions.assertEquals("Unknown password permission default x", thrown.getMessage());
    }

    //------------------------
    // getDefaultPermissionsForNode / getCombinedDefaultPermissionsForNode

    @Test
    public void testGetDefaultPermissionsForNodeReturnsStoredPermissions()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        Group testGroup = createTestGroup(adminUser);
        HierarchyNode node = createNode("Stored Defaults", HierarchyNode.ROOT_NODE_ID);

        Map<String, PasswordPermission> storedUserPerms = new HashMap<>();
        storedUserPerms.put(adminUser.getId(), PasswordPermission.READ);
        Map<String, PasswordPermission> storedGroupPerms = new HashMap<>();
        storedGroupPerms.put(testGroup.getId(), PasswordPermission.MODIFY);
        new HierarchyNodePermissionDAO().setDefaultPermissionsForNode(
                node.getNodeId(), storedUserPerms, storedGroupPerms);

        Map<String, PasswordPermission> userPerms = new HashMap<>();
        Map<String, PasswordPermission> groupPerms = new HashMap<>();
        new HierarchyNodePermissionDAO().getDefaultPermissionsForNode(
                node.getNodeId(), userPerms, groupPerms);

        Assertions.assertEquals(PasswordPermission.READ, userPerms.get(adminUser.getId()));
        Assertions.assertEquals(PasswordPermission.MODIFY, groupPerms.get(testGroup.getId()));
    }

    @Test
    public void testGetCombinedDefaultPermissionsForNodeCombinesNodeAndParentDefaults()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        Group testGroup = createTestGroup(adminUser);

        HierarchyNode parent = createNode("Combined Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = createNode("Combined Child", parent.getNodeId());

        HierarchyNodePermissionDAO dao = new HierarchyNodePermissionDAO();

        Map<String, PasswordPermission> parentUserPerms = new HashMap<>();
        parentUserPerms.put(adminUser.getId(), PasswordPermission.READ);
        dao.setDefaultPermissionsForNode(parent.getNodeId(), parentUserPerms, new HashMap<>());

        Map<String, PasswordPermission> childGroupPerms = new HashMap<>();
        childGroupPerms.put(testGroup.getId(), PasswordPermission.MODIFY);
        dao.setDefaultPermissionsForNode(child.getNodeId(), new HashMap<>(), childGroupPerms);

        Map<String, PasswordPermission> userPerms = new HashMap<>();
        Map<String, PasswordPermission> groupPerms = new HashMap<>();
        dao.getCombinedDefaultPermissionsForNode(child.getNodeId(), userPerms, groupPerms);

        // The parent's user default and the child's group default are combined.
        Assertions.assertEquals(PasswordPermission.READ, userPerms.get(adminUser.getId()));
        Assertions.assertEquals(PasswordPermission.MODIFY, groupPerms.get(testGroup.getId()));
    }

    @Test
    public void testGetCombinedDefaultPermissionsForNodeDoesNothingForNullNode()
            throws SQLException, GeneralSecurityException {
        Map<String, PasswordPermission> userPerms = new HashMap<>();
        Map<String, PasswordPermission> groupPerms = new HashMap<>();

        new HierarchyNodePermissionDAO().getCombinedDefaultPermissionsForNode(
                null, userPerms, groupPerms);

        Assertions.assertTrue(userPerms.isEmpty());
        Assertions.assertTrue(groupPerms.isEmpty());
    }

    //------------------------

    private HierarchyNode createNode(final String namePrefix, final String parentId)
            throws SQLException {
        String runId = Long.toString(System.nanoTime());
        HierarchyNode node = new HierarchyNode(namePrefix + " " + runId,
                parentId, HierarchyNode.CONTAINER_NODE);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private Group createTestGroup(final User adminUser)
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        return GroupDAO.getInstance().create(adminUser, "g" + runId);
    }

    private AbstractUserSummary getAdminUserSummary()
            throws SQLException {
        for(AbstractUserSummary summary : UserSummaryDAO.getInstance().getSummaryList()) {
            if("admin".equals(summary.getName())) {
                return summary;
            }
        }

        throw new AssertionError("No summary found for the admin user");
    }

    /**
     * Insert a raw {@code hierarchy_password_defaults} row with an arbitrary
     * type marker, which the DAO cannot produce via its public API. Used to
     * exercise the unknown-type guard.
     */
    private void insertRawPermissionDefault(final String nodeId,
                                            final String type,
                                            final String actorId,
                                            final String permission)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement(INSERT_PASSWORD_DEFAULT_SQL)) {
            ps.setString(1, nodeId);
            ps.setString(2, type);
            ps.setString(3, actorId);
            ps.setString(4, permission);
            ps.executeUpdate();
        }
    }
}
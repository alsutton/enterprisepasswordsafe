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

import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collection;
import java.util.Map;

/**
 * Test cases for {@link HierarchyNodeDAO}, covering the parent-id lookup
 * used by the hierarchy access-rule recursion and by the expiring-password
 * hierarchy walk.
 *
 * <p>
 * The parent lookup must return the parent's ID, not the node's own ID:
 * returning the node's own ID sends hierarchy access rule resolution into
 * infinite recursion and hangs the ultimate-parent walk in
 * {@code ExpiringAccessiblePasswordsAction}.
 * </p>
 *
 * <p>
 * The class also covers node deletion (recursive container deletion with
 * its hierarchy audit trail, and orphaned-password cleanup for object
 * nodes) and the access-filtered container listing driven by the private
 * hasChildrenNodes logic.
 * </p>
 */
public class HierarchyNodeDAOTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testGetParentIdByIdReturnsTheParentNodeId()
            throws SQLException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        HierarchyNode parent = createNode("Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = createNode("Child", parent.getNodeId());

        Assertions.assertEquals(parent.getNodeId(),
                nodeDAO.getParentIdById(child.getNodeId()));
    }

    @Test
    public void testGetParentIdByIdReturnsTheRootIdForATopLevelNode()
            throws SQLException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        HierarchyNode topLevelNode = createNode("Top Level Child",
                HierarchyNode.ROOT_NODE_ID);

        Assertions.assertEquals(HierarchyNode.ROOT_NODE_ID,
                nodeDAO.getParentIdById(topLevelNode.getNodeId()));
    }

    @Test
    public void testGetParentIdByIdReturnsNullForTheRootNode()
            throws SQLException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        Assertions.assertNull(nodeDAO.getParentIdById(HierarchyNode.ROOT_NODE_ID));
    }

    @Test
    public void testGetParentIdByIdReturnsNullForAnUnknownNode()
            throws SQLException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        Assertions.assertNull(nodeDAO.getParentIdById("does-not-exist"));
    }

    @Test
    public void testDeleteNodeRecursivelyDeletesContainerChildrenAndWritesHierarchyAuditEvent()
            throws SQLException, GeneralSecurityException, IOException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        User adminUser = getAdminUser();

        HierarchyNode parent = createNode("Delete Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = createNode("Delete Child", parent.getNodeId());
        HierarchyNode grandchild = createNode("Delete Grandchild", child.getNodeId());

        nodeDAO.deleteNode(parent, adminUser);

        // The whole subtree is gone, not just the top node.
        Assertions.assertNull(nodeDAO.getById(parent.getNodeId()));
        Assertions.assertNull(nodeDAO.getById(child.getNodeId()));
        Assertions.assertNull(nodeDAO.getById(grandchild.getNodeId()));

        // One hierarchy audit event per deleted container node, attributed
        // to the deleting user, with the exact message the DAO writes.
        assertAuditEventWritten("Deleted Node " + parent.getName()
                + " from {node:" + parent.getNodeId() + "}", adminUser.getId());
        assertAuditEventWritten("Deleted Node " + child.getName()
                + " from {node:" + child.getNodeId() + "}", adminUser.getId());
        assertAuditEventWritten("Deleted Node " + grandchild.getName()
                + " from {node:" + grandchild.getNodeId() + "}", adminUser.getId());
    }

    @Test
    public void testDeleteObjectNodeRemovesOrphanedPasswordWhenNoReferringNodeExists()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        HierarchyNode parentNode = createNode("Orphan Password Parent",
                HierarchyNode.ROOT_NODE_ID);
        String passwordId = createPasswordUnder(adminUser, parentNode);

        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        String objectNodeId =
                nodeDAO.getNodeIDForObject(parentNode.getNodeId(), passwordId);
        Assertions.assertNotNull(objectNodeId);
        HierarchyNode objectNode = nodeDAO.getById(objectNodeId);
        Assertions.assertNotNull(objectNode);

        nodeDAO.deleteNode(objectNode, adminUser);

        Assertions.assertNull(HierarchyNodeDAO.getInstance().getById(objectNode.getNodeId()));
        Assertions.assertNull(PasswordDAO.getInstance().getById(adminUser, passwordId),
                "The orphaned password should have been deleted along with its node.");
        Assertions.assertEquals(0,
                count("SELECT COUNT(*) FROM passwords WHERE password_id = ?", passwordId));
    }

    @Test
    public void testDeleteObjectNodeKeepsPasswordWhenReferringNodeExists()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parentNode = createNode("Shared Password Parent",
                HierarchyNode.ROOT_NODE_ID);
        String passwordId = createPasswordUnder(adminUser, parentNode);

        // A second object node for the same password elsewhere in the
        // hierarchy: this is what keeps the password alive when one of the
        // two nodes is deleted.
        HierarchyNode otherParentNode = createNode("Shared Password Other Parent",
                HierarchyNode.ROOT_NODE_ID);
        HierarchyNode secondObjectNode =
                nodeDAO.create(passwordId, otherParentNode.getNodeId(), HierarchyNode.OBJECT_NODE);

        String objectNodeId =
                nodeDAO.getNodeIDForObject(parentNode.getNodeId(), passwordId);
        Assertions.assertNotNull(objectNodeId);
        HierarchyNode objectNode = nodeDAO.getById(objectNodeId);
        Assertions.assertNotNull(objectNode);

        nodeDAO.deleteNode(objectNode, adminUser);

        Assertions.assertNull(nodeDAO.getById(objectNode.getNodeId()));
        Assertions.assertNotNull(nodeDAO.getById(secondObjectNode.getNodeId()));
        Assertions.assertNotNull(PasswordDAO.getInstance().getById(adminUser, passwordId),
                "The password must survive while another node still refers to it.");
        Assertions.assertEquals(1,
                count("SELECT COUNT(*) FROM passwords WHERE password_id = ?", passwordId));
    }

    /**
     * The private {@code hasChildrenNodes} logic is exercised through its
     * public entry point {@link HierarchyNodeDAO#getChildrenContainerNodesForUser}:
     * an empty container holds no data for a regular user, so it is hidden
     * when empty containers are excluded, while administrators still see it.
     */
    @Test
    public void testGetChildrenContainerNodesForUserHidesChildlessContainersFromRegularUsers()
            throws SQLException, GeneralSecurityException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        User adminUser = getAdminUser();

        HierarchyNode parent = createNode("No Children Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode childlessContainer = createNode("Childless Container",
                parent.getNodeId());

        User regularUser = mockUser("regular-no-children");
        seedUser(regularUser.getId());

        Collection<HierarchyNode> visible =
                nodeDAO.getChildrenContainerNodesForUser(parent, regularUser, false, null);
        Assertions.assertTrue(visible.isEmpty(),
                "A container with no children holds no data and must be hidden.");

        // The same container is shown when empty containers are included,
        // because nothing explicitly denies the user access to it.
        Collection<HierarchyNode> allChildren =
                nodeDAO.getChildrenContainerNodesForUser(parent, regularUser, true, null);
        Assertions.assertEquals(1, allChildren.size());
        Assertions.assertEquals(childlessContainer.getNodeId(),
                allChildren.iterator().next().getNodeId());

        // Administrators bypass the emptiness check entirely.
        Collection<HierarchyNode> adminView =
                nodeDAO.getChildrenContainerNodesForUser(parent, adminUser, false, null);
        Assertions.assertEquals(1, adminView.size());
        Assertions.assertEquals(childlessContainer.getNodeId(),
                adminView.iterator().next().getNodeId());
    }

    /**
     * A subadministrator is privileged for {@code hasChildrenNodes} purposes:
     * a container with descendant containers counts as holding data for them
     * even though they hold no object access control on anything below it.
     */
    @Test
    public void testGetChildrenContainerNodesForUserShowsContainerSubtreesToSubAdministrators()
            throws SQLException, GeneralSecurityException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = createNode("Subadmin Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = createNode("Subadmin Child", parent.getNodeId());
        createNode("Subadmin Grandchild", child.getNodeId());

        User subadmin = mockUser("subadmin-user");
        seedUser(subadmin.getId());
        addGroupMembership(subadmin.getId(), Group.SUBADMIN_GROUP_ID);

        Collection<HierarchyNode> visible =
                nodeDAO.getChildrenContainerNodesForUser(parent, subadmin, false, null);
        Assertions.assertEquals(1, visible.size(),
                "A subadministrator must see containers with descendants even without object access.");
        Assertions.assertEquals(child.getNodeId(), visible.iterator().next().getNodeId());
    }

    /**
     * A regular user with no access rules anywhere below a container gets
     * nothing back: the descendant walk finds no user- or group-accessible
     * data, so the whole subtree is filtered out.
     */
    @Test
    public void testGetChildrenContainerNodesForUserHidesInaccessibleSubtreesFromRegularUsers()
            throws SQLException, GeneralSecurityException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = createNode("Inaccessible Parent", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode child = createNode("Inaccessible Child", parent.getNodeId());
        createNode("Inaccessible Grandchild", child.getNodeId());

        User regularUser = mockUser("regular-inaccessible");
        seedUser(regularUser.getId());

        Collection<HierarchyNode> visible =
                nodeDAO.getChildrenContainerNodesForUser(parent, regularUser, false, null);
        Assertions.assertTrue(visible.isEmpty(),
                "Descendants the user cannot access must not make the container visible.");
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

    /**
     * Creates a password under the given parent node, in the same way the
     * UI does, so that the password has an object node in the hierarchy.
     *
     * @return The ID of the created password.
     */
    private String createPasswordUnder(final User adminUser, final HierarchyNode parentNode)
            throws SQLException, GeneralSecurityException, IOException {
        String runId = Long.toString(System.nanoTime());
        Password password = PasswordDAO.getInstance().create(
                adminUser, GroupDAO.getInstance().getAdminGroup(adminUser),
                "u" + runId, "p" + runId, "l" + runId, "n" + runId,
                AuditingLevel.LOG_ONLY, false, Long.MAX_VALUE,
                parentNode.getNodeId(), null, false, 0, 0,
                Password.TYPE_SYSTEM, Map.of());
        return password.getId();
    }

    /**
     * A user that exists only for the queries under test: the code paths
     * exercised here never need anything but the user's ID.
     */
    private static User mockUser(final String userId) {
        User user = Mockito.mock(User.class);
        Mockito.when(user.getId()).thenReturn(userId);
        return user;
    }

    private static void seedUser(final String userId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, full_name) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, userId);
            ps.executeUpdate();
        }
    }

    private static void addGroupMembership(final String userId, final String groupId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO membership (group_id, user_id) VALUES (?, ?)")) {
            ps.setString(1, groupId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private void assertAuditEventWritten(final String expectedMessage, final String userId)
            throws SQLException {
        Assertions.assertEquals(1,
                count("SELECT COUNT(*) FROM event_log WHERE event = ? AND user_id = ?",
                        expectedMessage, userId),
                "Expected exactly one audit event: " + expectedMessage);
    }

    private int count(final String sql, final String... parameters)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                ps.setString(i + 1, parameters[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }
}

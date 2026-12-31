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

package com.enterprisepasswordsafe.engine.hierarchy;

import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.SQLException;

/**
 * Test cases for {@link NodeDeleter}, backed by the embedded Derby database.
 *
 * <p>
 * These tests pin down the behaviour of {@code NodeDeleter.deleteNodes}
 * against a real hierarchy: the object-node authorisation check, the
 * recursive descendant check for container (group) nodes, the resolution of
 * {@code p_<id>} password references relative to the supplied parent, and
 * the validate-before-delete ordering.
 * </p>
 *
 * <p>
 * Object nodes are deletable only when the deleting user has modify access.
 * A container is deletable only when every descendant is deletable; an empty
 * container therefore has no blocked descendants. Validation covers the
 * whole selection before any deletion takes place. Null and empty selections
 * are no-ops.
 * </p>
 */
public class NodeDeleterTests {

    /**
     * The exact message NodeDeleter throws when the validation phase
     * rejects a node.
     */
    private static final String DELETE_FAILURE_MESSAGE =
            "Delete failed, You do not have the permissions needed to delete all the objects specified.";

    @BeforeAll
    public static void initialise() throws Exception {
        // NodeDeleterTests lives outside com.enterprisepasswordsafe.database,
        // so it cannot extend the package-private EmbeddedDatabaseTestBase;
        // boot the embedded Derby database directly instead.
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void deleteNodes_enforcesObjectAuthorizationMatrix()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = createNode("mtx-p-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);

        HierarchyNode noAccessNode = createNode("mtx-na-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        HierarchyNode readOnlyNode = createNode("mtx-ro-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, readOnlyNode.getName(), false);
        HierarchyNode modifyNode = createNode("mtx-mo-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, modifyNode.getName(), true);

        // No access control is not sufficient to delete an object.
        RuntimeException noAccessException = Assertions.assertThrows(RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, parent,
                        new String[] { noAccessNode.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, noAccessException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(noAccessNode.getNodeId()),
                "Node the user has no access control for must not be deleted");

        // Read-only access does not include the modify capability.
        RuntimeException readOnlyException = Assertions.assertThrows(RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, parent,
                        new String[] { readOnlyNode.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, readOnlyException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(readOnlyNode.getNodeId()),
                "Node the user only has read access to must not be deleted");

        // Modify access permits deletion.
        new NodeDeleter().deleteNodes(deletingUser, parent,
                new String[] { modifyNode.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(modifyNode.getNodeId()),
                "Node the user has modify access to must be deleted");
    }

    @Test
    public void deleteNodes_checksAllDescendantsForGroupNodes()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        // A container with an inaccessible descendant must not be deleted.
        HierarchyNode allUnauthorizedParent = createNode("grp-au-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode unauthorizedChild = createNode("grp-c-" + runId,
                allUnauthorizedParent.getNodeId(), HierarchyNode.OBJECT_NODE);

        RuntimeException allUnauthorizedException = Assertions.assertThrows(
                RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, allUnauthorizedParent,
                        new String[] { allUnauthorizedParent.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE,
                allUnauthorizedException.getMessage());
        Assertions.assertNotNull(
                nodeDAO.getById(allUnauthorizedParent.getNodeId()),
                "Group whose descendants are inaccessible must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(unauthorizedChild.getNodeId()),
                "Descendant must not have been deleted");

        // With no descendants, there is no blocked descendant and the empty
        // container is deletable.
        HierarchyNode emptyGroup = createNode("grp-e-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        new NodeDeleter().deleteNodes(deletingUser, emptyGroup,
                new String[] { emptyGroup.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(emptyGroup.getNodeId()),
                "Empty group must be deleted");

        // A container whose only descendant has modify access is deletable.
        HierarchyNode modifiableParent = createNode("grp-mp-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode modifiableChild = createNode("grp-mc-" + runId,
                modifiableParent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, modifiableChild.getName(), true);

        new NodeDeleter().deleteNodes(deletingUser, modifiableParent,
                new String[] { modifiableParent.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(modifiableParent.getNodeId()),
                "Group containing a user-modifiable child must be deleted");
        Assertions.assertNull(nodeDAO.getById(modifiableChild.getNodeId()),
                "The child of the deleted group must be deleted recursively");

        // One modifiable descendant does not make a container deletable if
        // another descendant is read-only.
        HierarchyNode mixedParent = createNode("grp-mx-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode allowedChild = createNode("grp-mxa-" + runId,
                mixedParent.getNodeId(), HierarchyNode.OBJECT_NODE);
        HierarchyNode readOnlyChild = createNode("grp-mxr-" + runId,
                mixedParent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, allowedChild.getName(), true);
        writeUserAccess(deletingUser, readOnlyChild.getName(), false);

        RuntimeException mixedException = Assertions.assertThrows(RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, mixedParent,
                        new String[] { mixedParent.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, mixedException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(mixedParent.getNodeId()),
                "Group with any non-deletable descendant must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(allowedChild.getNodeId()),
                "Modifiable sibling must not be deleted when validation fails");
        Assertions.assertNotNull(nodeDAO.getById(readOnlyChild.getNodeId()),
                "Read-only descendant must not have been deleted");
    }

    @Test
    public void deleteNodes_checksNestedDescendants()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        // Outer > inner > object-with-modify-access: every descendant is
        // deletable, so the complete chain can be removed.
        HierarchyNode outerGroup = createNode("grp-no-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode innerGroup = createNode("grp-ni-" + runId,
                outerGroup.getNodeId(), HierarchyNode.CONTAINER_NODE);
        HierarchyNode nestedObject = createNode("grp-nb-" + runId,
                innerGroup.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, nestedObject.getName(), true);

        new NodeDeleter().deleteNodes(deletingUser, outerGroup,
                new String[] { outerGroup.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(outerGroup.getNodeId()),
                "Nested group chain with modifiable descendant must be deleted");
        Assertions.assertNull(nodeDAO.getById(innerGroup.getNodeId()),
                "Nested inner group must be deleted recursively");
        Assertions.assertNull(nodeDAO.getById(nestedObject.getNodeId()),
                "Nested object node must be deleted recursively");

        // Outer > inner > object-without-access: the blocked descendant must
        // propagate through both container levels and prevent all deletion.
        HierarchyNode outerGroup2 = createNode("grp-n2o-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode innerGroup2 = createNode("grp-n2i-" + runId,
                outerGroup2.getNodeId(), HierarchyNode.CONTAINER_NODE);
        HierarchyNode nestedObject2 = createNode("grp-n2b-" + runId,
                innerGroup2.getNodeId(), HierarchyNode.OBJECT_NODE);

        RuntimeException nestedException = Assertions.assertThrows(
                RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, outerGroup2,
                        new String[] { outerGroup2.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, nestedException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(outerGroup2.getNodeId()),
                "Nested group chain with inaccessible descendant must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(innerGroup2.getNodeId()),
                "Nested inner group must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(nestedObject2.getNodeId()),
                "Nested inaccessible object node must not have been deleted");
    }

    @Test
    public void deleteNodes_resolvesPasswordIDsAndSkipsMissingNodes()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = createNode("rsv-p-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode otherParent = createNode("rsv-op-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode objectNode = createNode("rsv-o-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        HierarchyNode otherObjectNode = createNode("rsv-oo-" + runId,
                otherParent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, objectNode.getName(), true);

        // A p_<id> reference resolves only relative to the supplied parent:
        // otherObjectNode carries a name that exists in the hierarchy, but
        // it is a child of otherParent, so resolving it against parent must
        // come back null and the reference must be skipped silently.
        // The null entry, the unresolvable p_ reference and the id of a node
        // that no longer exist are likewise skipped without error.
        Assertions.assertDoesNotThrow(() -> new NodeDeleter().deleteNodes(deletingUser,
                parent, new String[] {
                        "p_" + otherObjectNode.getName(),
                        null,
                        "p_missing-" + runId,
                        "missing-node-" + runId
                }));
        Assertions.assertNotNull(nodeDAO.getById(otherObjectNode.getNodeId()),
                "Object node outside the supplied parent must not be resolvable via p_ reference");

        // The well-formed p_ reference for a child of parent resolves to
        // that child and deletes it; the other entries are skipped.
        Assertions.assertDoesNotThrow(() -> new NodeDeleter().deleteNodes(deletingUser,
                parent, new String[] {
                        "p_" + objectNode.getName(),
                        null,
                        "p_missing-" + runId,
                        "missing-node-" + runId
                }));
        Assertions.assertNull(nodeDAO.getById(objectNode.getNodeId()),
                "Object node referenced as p_<id> of the supplied parent was deleted");
        Assertions.assertNotNull(nodeDAO.getById(parent.getNodeId()),
                "The parent container itself must not be deleted");
        Assertions.assertNotNull(nodeDAO.getById(otherParent.getNodeId()),
                "The other parent container must not be deleted");
    }

    @Test
    public void deleteNodes_validatesBeforeDeletingAnything()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = createNode("vld-p-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);

        // The first entry is deletable and the second is read-only. The
        // validation phase runs over the whole selection before any deletion
        // happens, so even though the first node would be deleted by a
        // per-node validate-then-delete implementation, nothing may be removed.
        HierarchyNode deletableNode = createNode("vld-ok-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        HierarchyNode blockingNode = createNode("vld-bl-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, deletableNode.getName(), true);
        writeUserAccess(deletingUser, blockingNode.getName(), false);

        RuntimeException exception = Assertions.assertThrows(RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, parent,
                        new String[] { deletableNode.getNodeId(), blockingNode.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, exception.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(deletableNode.getNodeId()),
                "No node may be deleted when validation rejects any selected node");
        Assertions.assertNotNull(nodeDAO.getById(blockingNode.getNodeId()),
                "The rejected node must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(parent.getNodeId()),
                "The parent container must not have been deleted");
    }

    @Test
    public void deleteNodes_handlesNullAndEmptySelections()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        NodeDeleter nodeDeleter = new NodeDeleter();

        HierarchyNode parent = createNode("emp-p-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);

        // Empty and null selections are deliberate no-ops.
        Assertions.assertDoesNotThrow(() -> nodeDeleter.deleteNodes(deletingUser,
                parent, new String[0]));
        Assertions.assertDoesNotThrow(() -> nodeDeleter.deleteNodes(deletingUser,
                parent, null));
        Assertions.assertNotNull(nodeDAO.getById(parent.getNodeId()),
                "An empty or null selection must not delete anything");
    }

    //------------------------

    private User getAdminUser() throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private HierarchyNode createNode(final String name, final String parentId,
            final int type) throws SQLException {
        HierarchyNode node = new HierarchyNode(name, parentId, type);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    /**
     * Write a user access control row for the given item id. With
     * {@code withModifyKey} false the row carries a read key only, modelling
     * read-only access; with it true the row carries both keys, modelling
     * modify access.
     */
    private void writeUserAccess(final User user, final String itemId,
            final boolean withModifyKey) throws GeneralSecurityException, SQLException {
        KeyPair keyPair;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            keyPair = generator.generateKeyPair();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new GeneralSecurityException(e);
        }
        UserAccessControlDAO.getInstance().update(user, new UserAccessControl(
                user.getId(), itemId,
                withModifyKey ? keyPair.getPrivate() : null,
                keyPair.getPublic()));
    }
}

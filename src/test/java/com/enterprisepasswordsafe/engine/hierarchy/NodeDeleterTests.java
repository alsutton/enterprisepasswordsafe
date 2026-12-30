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
 * CHARACTERISATION WARNING: {@code NodeDeleter.isNotDeletableByUser} appears
 * to be inverted relative to its intended policy. As written, the check
 * reports an object node as "not deletable" (and aborts the whole deletion)
 * precisely when the deleting user holds a MODIFY access control for it,
 * while object nodes the user has no access control for — or read-only
 * access to — are silently deletable. The recursive descendant check for
 * container nodes is inverted too: a container is reported deletable only
 * when at least one descendant reports "not deletable", so an empty
 * container always aborts and the verdict flips at every level of nesting.
 * The tests below characterise this actual behaviour; the intended policy is
 * the mirror image (no access or read-only access must block deletion,
 * modify access must permit it, and a container must only be deletable when
 * every descendant is deletable).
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

        // CHARACTERISATION: with no access control at all, the inverted
        // predicate (ac != null && modifyKey != null) reports the node as
        // deletable, so the deletion goes through. The intended policy is
        // the opposite: a user with no access control should NOT be allowed
        // to delete the node.
        new NodeDeleter().deleteNodes(deletingUser, parent,
                new String[] { noAccessNode.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(noAccessNode.getNodeId()),
                "Node the user has no access control for was deleted (inverted predicate)");

        // CHARACTERISATION: read-only access (access control present but no
        // modify key) is also reported as deletable and the node is removed.
        // The intended policy is that read-only access must block deletion.
        new NodeDeleter().deleteNodes(deletingUser, parent,
                new String[] { readOnlyNode.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(readOnlyNode.getNodeId()),
                "Node the user only has read access to was deleted (inverted predicate)");

        // CHARACTERISATION: holding MODIFY access on the object node is the
        // one case that aborts the deletion, with the exact message below.
        // The intended policy is that modify access is what PERMITS
        // deletion.
        RuntimeException exception = Assertions.assertThrows(RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, parent,
                        new String[] { modifyNode.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, exception.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(modifyNode.getNodeId()),
                "Node the user has modify access to must not have been deleted");
    }

    @Test
    public void deleteNodes_checksAllDescendantsForGroupNodes()
            throws SQLException, GeneralSecurityException, IOException {
        User deletingUser = getAdminUser();
        String runId = Long.toString(System.nanoTime(), 36);
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        // CHARACTERISATION: a container whose object children carry no
        // access control for the user aborts the deletion. The recursive
        // check returns "not deletable" for each child (no access control),
        // the loop completes without an early return, and the container
        // itself is then reported as "not deletable". The intended policy
        // is the opposite: a container with no blocked descendants should
        // be deletable.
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
                "Group whose descendants are all inaccessible must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(unauthorizedChild.getNodeId()),
                "Descendant must not have been deleted");

        // CHARACTERISATION: an empty container also aborts the deletion —
        // with no children to iterate, the method falls through to its
        // final "return true" and the container is reported as "not
        // deletable".
        HierarchyNode emptyGroup = createNode("grp-e-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        RuntimeException emptyGroupException = Assertions.assertThrows(
                RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, emptyGroup,
                        new String[] { emptyGroup.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE,
                emptyGroupException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(emptyGroup.getNodeId()),
                "Empty group must not have been deleted");

        // CHARACTERISATION: a container holding a single object child for
        // which the user holds MODIFY access is deleted, because the child
        // reports "not deletable" (inverted predicate) and the parent's
        // early return then flips the container to "deletable". The
        // intended policy is unrelated to the child's modify access; the
        // recursion here is inverted at both levels.
        HierarchyNode modifiableParent = createNode("grp-mp-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode modifiableChild = createNode("grp-mc-" + runId,
                modifiableParent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, modifiableChild.getName(), true);

        new NodeDeleter().deleteNodes(deletingUser, modifiableParent,
                new String[] { modifiableParent.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(modifiableParent.getNodeId()),
                "Group containing a user-modifiable child was deleted (inverted recursion)");
        Assertions.assertNull(nodeDAO.getById(modifiableChild.getNodeId()),
                "The child of the deleted group was deleted recursively");

        // CHARACTERISATION: nested groups flip the verdict at every level.
        // Outer > inner > object-with-modify-access: the inner group sees
        // its "not deletable" child and flips to "deletable", but the outer
        // group then sees that "deletable" verdict and flips back to "not
        // deletable", so the deletion aborts and nothing is removed.
        HierarchyNode outerGroup = createNode("grp-no-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode innerGroup = createNode("grp-ni-" + runId,
                outerGroup.getNodeId(), HierarchyNode.CONTAINER_NODE);
        HierarchyNode nestedObject = createNode("grp-nb-" + runId,
                innerGroup.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, nestedObject.getName(), true);

        RuntimeException nestedException = Assertions.assertThrows(
                RuntimeException.class,
                () -> new NodeDeleter().deleteNodes(deletingUser, outerGroup,
                        new String[] { outerGroup.getNodeId() }));
        Assertions.assertEquals(DELETE_FAILURE_MESSAGE, nestedException.getMessage());
        Assertions.assertNotNull(nodeDAO.getById(outerGroup.getNodeId()),
                "Nested group chain must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(innerGroup.getNodeId()),
                "Nested inner group must not have been deleted");
        Assertions.assertNotNull(nodeDAO.getById(nestedObject.getNodeId()),
                "Nested object node must not have been deleted");

        // CHARACTERISATION: the same nesting with NO access control
        // anywhere flips twice as well — inner group "not deletable" (all
        // children inaccessible), outer group sees that and flips to
        // "deletable" — so this deletion SUCCEEDS and removes the whole
        // chain. Again the mirror of the intended policy.
        HierarchyNode outerGroup2 = createNode("grp-n2o-" + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNode innerGroup2 = createNode("grp-n2i-" + runId,
                outerGroup2.getNodeId(), HierarchyNode.CONTAINER_NODE);
        HierarchyNode nestedObject2 = createNode("grp-n2b-" + runId,
                innerGroup2.getNodeId(), HierarchyNode.OBJECT_NODE);

        new NodeDeleter().deleteNodes(deletingUser, outerGroup2,
                new String[] { outerGroup2.getNodeId() });
        Assertions.assertNull(nodeDAO.getById(outerGroup2.getNodeId()),
                "Nested group chain with no access controls was deleted (inverted recursion)");
        Assertions.assertNull(nodeDAO.getById(innerGroup2.getNodeId()),
                "Nested inner group was deleted recursively");
        Assertions.assertNull(nodeDAO.getById(nestedObject2.getNodeId()),
                "Nested object node was deleted recursively");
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

        // First entry is deletable under the current (inverted) predicate —
        // no access control — and second entry is the one that aborts. The
        // validation phase runs over the whole selection before any
        // deletion happens, so even though the first node would be deleted
        // by a per-node validate-then-delete implementation, nothing at all
        // may be removed here.
        HierarchyNode deletableNode = createNode("vld-ok-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        HierarchyNode blockingNode = createNode("vld-bl-" + runId,
                parent.getNodeId(), HierarchyNode.OBJECT_NODE);
        writeUserAccess(deletingUser, blockingNode.getName(), true);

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

        // An empty selection is a no-op.
        Assertions.assertDoesNotThrow(() -> nodeDeleter.deleteNodes(deletingUser,
                parent, new String[0]));
        Assertions.assertNotNull(nodeDAO.getById(parent.getNodeId()),
                "An empty selection must not delete anything");

        // CHARACTERISATION: a null selection does NOT fail with a clear
        // argument error; the for-each loop over the null array throws an
        // incidental NullPointerException from the validation phase. This
        // test pins the current behaviour so a future change to a proper
        // no-op or IllegalArgumentException is a deliberate, visible one.
        // (See the class Javadoc — the intended contract here is undefined.)
        Assertions.assertThrows(NullPointerException.class,
                () -> nodeDeleter.deleteNodes(deletingUser, parent, null));
        Assertions.assertNotNull(nodeDAO.getById(parent.getNodeId()),
                "A null selection must not delete anything");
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
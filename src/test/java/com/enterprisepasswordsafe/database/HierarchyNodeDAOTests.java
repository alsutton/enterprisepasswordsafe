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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.sql.SQLException;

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

    //------------------------

    private HierarchyNode createNode(final String namePrefix, final String parentId)
            throws SQLException {
        String runId = Long.toString(System.nanoTime());
        HierarchyNode node = new HierarchyNode(namePrefix + " " + runId,
                parentId, HierarchyNode.CONTAINER_NODE);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }
}

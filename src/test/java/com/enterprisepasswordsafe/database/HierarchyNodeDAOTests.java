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
 * Test cases for the HierarchyNodeDAO.
 */
public class HierarchyNodeDAOTests extends EmbeddedDatabaseTestBase {

    /**
     * getParentIdById must return the parent's ID, not the node's own ID:
     * returning the node's own ID sends the hierarchy access rule
     * resolution into infinite recursion and hangs the ultimate-parent
     * walk in ExpiringAccessiblePasswordsAction.
     */
    @Test
    public void testGetParentIdByIdReturnsTheParentNodeId()
            throws SQLException {
        String runId = Long.toString(System.nanoTime());
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode parent = new HierarchyNode("Parent " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(parent);

        HierarchyNode child = new HierarchyNode("Child " + runId,
                parent.getNodeId(), HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(child);

        Assertions.assertEquals(parent.getNodeId(), nodeDAO.getParentIdById(child.getNodeId()));
        Assertions.assertEquals(HierarchyNode.ROOT_NODE_ID, nodeDAO.getParentIdById(parent.getNodeId()));
        Assertions.assertNull(nodeDAO.getParentIdById(HierarchyNode.ROOT_NODE_ID));
        Assertions.assertNull(nodeDAO.getParentIdById("does-not-exist"));
    }
}
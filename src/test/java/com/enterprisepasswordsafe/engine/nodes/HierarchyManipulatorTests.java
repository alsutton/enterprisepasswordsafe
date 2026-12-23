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

package com.enterprisepasswordsafe.engine.nodes;

import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Test cases for {@link HierarchyManipulator.DeepCopyNodeManipulator}.
 */
public class HierarchyManipulatorTests {

    @Test
    public void testDeepCopyPreservesNesting()
            throws Exception {
        // The original hierarchy is three levels deep: A > B > C.
        HierarchyNode nodeA = new HierarchyNode("A", HierarchyNode.ROOT_NODE_ID, 0);
        HierarchyNode nodeB = new HierarchyNode("B", nodeA.getNodeId(), 0);
        HierarchyNode nodeC = new HierarchyNode("C", nodeB.getNodeId(), 0);
        HierarchyNode target = new HierarchyNode("Target", HierarchyNode.ROOT_NODE_ID, 0);

        HierarchyNodeDAO hierarchyNodeDAO = Mockito.mock(HierarchyNodeDAO.class);
        Mockito.when(hierarchyNodeDAO.getAllChildren(nodeA)).thenReturn(List.of(nodeB));
        Mockito.when(hierarchyNodeDAO.getAllChildren(nodeB)).thenReturn(List.of(nodeC));
        Mockito.when(hierarchyNodeDAO.getAllChildren(nodeC)).thenReturn(List.of());

        List<HierarchyNode> storedNodes = new ArrayList<>();
        Mockito.doAnswer(invocation -> {
            storedNodes.add(invocation.getArgument(0));
            return null;
        }).when(hierarchyNodeDAO).store(Mockito.any(HierarchyNode.class));

        new HierarchyManipulator.DeepCopyNodeManipulator(hierarchyNodeDAO)
                .performAction(nodeA, target);

        // Three copies are stored, top down: A, then B, then C.
        assertEquals(3, storedNodes.size());

        HierarchyNode copyA = storedNodes.get(0);
        HierarchyNode copyB = storedNodes.get(1);
        HierarchyNode copyC = storedNodes.get(2);

        assertEquals("A", copyA.getName());
        assertEquals(target.getNodeId(), copyA.getParentId());

        // Regression: each child must be copied beneath the copy of its own
        // parent. The recursion used to pass the top-level newParent through
        // instead of the freshly copied node, flattening the whole subtree
        // into the copy target.
        assertEquals("B", copyB.getName());
        assertEquals(copyA.getNodeId(), copyB.getParentId());

        assertEquals("C", copyC.getName());
        assertEquals(copyB.getNodeId(), copyC.getParentId());
    }
}
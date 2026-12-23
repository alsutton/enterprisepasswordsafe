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

import java.security.GeneralSecurityException;
import java.sql.SQLException;

/**
 * Test cases for hierarchy node access resolution when none of the user's
 * groups has an explicit rule for the node - the situation for every node
 * created since group rules are only ever written by the
 * UpdateGroupHierarchyPermissions admin action.
 *
 * <p>
 * {@code isAllowedViaGroup} returns null in that case ("the groups have no
 * opinion"), which must fall through to the configured
 * {@code hierarchy.default_rule} rather than throwing a NullPointerException
 * or being collapsed to an explicit deny.
 * </p>
 */
public class HierarchyNodeAccessRuleDAONoGroupRuleTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testMissingGroupRuleFallsBackToTheAllowedDefault()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                new HierarchyNodeAccessRuleDAOUserPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                new HierarchyNodeAccessRuleDAOGroupPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
    }

    @Test
    public void testMissingGroupRuleFallsBackToTheDeniedDefault()
            throws SQLException, GeneralSecurityException {
        ConfigurationDAO configDAO = ConfigurationDAO.getInstance();
        configDAO.set(ConfigurationOption.DEFAULT_HIERARCHY_ACCESS_RULE,
                Configuration.HIERARCHY_ACCESS_DENY);
        try {
            User adminUser = getAdminUser();
            HierarchyNode node = createNode();

            Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED,
                    new HierarchyNodeAccessRuleDAOUserPrecedent()
                            .getAccessibilityForUser(node.getNodeId(), adminUser, false));
            Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED,
                    new HierarchyNodeAccessRuleDAOGroupPrecedent()
                            .getAccessibilityForUser(node.getNodeId(), adminUser, false));
        } finally {
            configDAO.set(ConfigurationOption.DEFAULT_HIERARCHY_ACCESS_RULE,
                    Configuration.HIERARCHY_ACCESS_ALLOW);
        }
    }

    @Test
    public void testExplicitGroupDenyStillDenies()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();
        setGroupRule(node, adminUser, HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED,
                new HierarchyNodeAccessRuleDAOUserPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED,
                new HierarchyNodeAccessRuleDAOGroupPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
    }

    @Test
    public void testExplicitGroupAllowStillAllowsWithoutRecursion()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();
        setGroupRule(node, adminUser, HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED);

        // recurse=false keeps this off the parent walk (covered by
        // HierarchyNodeDAOTests); the group allow must still resolve to
        // ALLOWED here.
        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                new HierarchyNodeAccessRuleDAOUserPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                new HierarchyNodeAccessRuleDAOGroupPrecedent()
                        .getAccessibilityForUser(node.getNodeId(), adminUser, false));
    }

    //------------------------

    private HierarchyNode createNode() throws SQLException {
        String runId = Long.toString(System.nanoTime());
        HierarchyNode node = new HierarchyNode("No group rule " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private void setGroupRule(final HierarchyNode node, final User adminUser,
            final byte accessibility)
            throws SQLException, GeneralSecurityException {
        String adminGroupId = GroupDAO.getInstance().getAdminGroup(adminUser).getId();
        new HierarchyNodeAccessRuleDAOUserPrecedent()
                .setAccessibleByGroup(node, adminGroupId, accessibility);
    }
}
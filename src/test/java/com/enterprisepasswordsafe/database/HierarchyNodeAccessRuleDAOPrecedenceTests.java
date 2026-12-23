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
 * Test cases pinning the user-vs-group hierarchy node accessibility
 * precedence.
 *
 * <p>
 * Both precedence orders are exercised against the same fixture: a node
 * with a conflicting explicit rule for the admin user and for the admin
 * group. The user-precedence DAO must resolve the user's own rule first
 * and the group-precedence DAO must resolve the group's rule first, and
 * when the preferred store has no rule the other store is the fallback.
 * </p>
 */
public class HierarchyNodeAccessRuleDAOPrecedenceTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testUserPrecedencePrefersTheUsersOwnRule()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();
        setConflictingRules(node, adminUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);

        byte accessibility = HierarchyNodeAccessRuleDAOUserPrecedent.getInstance()
                .getAccessibilityForUser(node.getNodeId(), adminUser);

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED, accessibility);
    }

    @Test
    public void testGroupPrecedencePrefersTheGroupsRule()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();
        setConflictingRules(node, adminUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);

        byte accessibility = HierarchyNodeAccessRuleDAOGroupPrecedent.getInstance()
                .getAccessibilityForUser(node.getNodeId(), adminUser);

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED, accessibility);
    }

    @Test
    public void testTheOrdersDisagreeWhenTheUserIsDeniedButTheGroupIsAllowed()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();
        setConflictingRules(node, adminUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED);

        byte userPrecedence = HierarchyNodeAccessRuleDAOUserPrecedent.getInstance()
                .getAccessibilityForUser(node.getNodeId(), adminUser);
        byte groupPrecedence = HierarchyNodeAccessRuleDAOGroupPrecedent.getInstance()
                .getAccessibilityForUser(node.getNodeId(), adminUser);

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED, userPrecedence);
        // The group allow wins under group precedence; the recursive
        // re-check lands on the root node, which is always accessible.
        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED, groupPrecedence);
    }

    @Test
    public void testUserPrecedenceFallsBackToTheGroupsRule()
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        HierarchyNode node = createNode();

        // No rule for the user; only the group has an explicit (deny) rule.
        HierarchyNodeAccessRuleDAO ruleDAO = HierarchyNodeAccessRuleDAOUserPrecedent.getInstance();
        ruleDAO.setAccessibleByGroup(node, getAdminGroupId(adminUser),
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);

        byte accessibility = ruleDAO.getAccessibilityForUser(node.getNodeId(), adminUser);

        Assertions.assertEquals(HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED, accessibility);
    }

    //------------------------

    private HierarchyNode createNode() throws SQLException {
        String runId = Long.toString(System.nanoTime());
        HierarchyNode node = new HierarchyNode("Precedence " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private void setConflictingRules(final HierarchyNode node, final User adminUser,
            final byte userRule, final byte groupRule)
            throws SQLException, GeneralSecurityException {
        HierarchyNodeAccessRuleDAO ruleDAO = HierarchyNodeAccessRuleDAOUserPrecedent.getInstance();
        ruleDAO.setAccessibleByUser(node, adminUser, userRule);
        ruleDAO.setAccessibleByGroup(node, getAdminGroupId(adminUser), groupRule);
    }

    private String getAdminGroupId(final User adminUser)
            throws SQLException, GeneralSecurityException {
        return GroupDAO.getInstance().getAdminGroup(adminUser).getId();
    }
}
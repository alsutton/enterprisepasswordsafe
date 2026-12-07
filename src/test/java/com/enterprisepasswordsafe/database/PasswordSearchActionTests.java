/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

import com.enterprisepasswordsafe.database.actions.PasswordSearchAction;
import com.enterprisepasswordsafe.database.derived.HierarchyNodeSummary;
import com.enterprisepasswordsafe.engine.hierarchy.HierarchyTools;
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Test cases for the ordering of password search results (issue #39) and
 * for the expiry-details query used by the expiry warnings.
 */
public class PasswordSearchActionTests extends EmbeddedDatabaseTestBase {

    private static final List<String> TEST_USERNAMES =
            Arrays.asList("zeta", "Alpha", "mike");

    @Test
    public void testSearchResultsAreSortedByUsername()
            throws Exception {
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        PasswordDAO pDAO = PasswordDAO.getInstance();

        for (String username : TEST_USERNAMES) {
            pDAO.create(adminUser, adminGroup, username, "p", "l", "n",
                    AuditingLevel.FULL, false, Long.MAX_VALUE,
                    HierarchyNode.ROOT_NODE_ID, null, false, 0, 0,
                    Password.TYPE_SYSTEM, null);
        }

        PasswordSearchAction search =
                new PasswordSearchAction(adminUser, Collections.emptyList());
        HierarchyNode rootNode =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);
        new HierarchyTools().processObjectNodes(rootNode, adminUser, search, true);

        Map<HierarchyNodeSummary, List<Password>> results = search.getResults();
        Assertions.assertFalse(results.isEmpty());

        // Collect the usernames in the order they are returned. Nodes are
        // ordered by parentage and passwords within each node by username
        // (case-insensitive), matching the Explorer screen.
        List<String> returnedUsernames = new ArrayList<>();
        for (List<Password> passwords : results.values()) {
            for (Password password : passwords) {
                if (TEST_USERNAMES.contains(password.getUsername())) {
                    returnedUsernames.add(password.getUsername());
                }
            }
        }

        Assertions.assertEquals(
                Arrays.asList("Alpha", "mike", "zeta"), returnedUsernames);
    }

    @Test
    public void testHasExpiringPasswords()
            throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        PasswordTestUtils.createPassword(runId, getAdminUser());

        // Regression test for issue #39: the query used to fetch expiry
        // details selected the wrong number of columns, which caused a
        // SQLException when the results were read.
        Assertions.assertDoesNotThrow(
                () -> PasswordDAO.getInstance().hasExpiringPasswords(getAdminUser()));
    }
}

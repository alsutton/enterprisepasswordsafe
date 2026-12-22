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

import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.HashSet;

/**
 * Tests for {@link ApproverListDAO}.
 */
public class ApproverListDAOTests extends EmbeddedDatabaseTestBase {

    /**
     * SQL to seed a row in the approver lists table.
     */
    private static final String INSERT_APPROVER_SQL =
            "INSERT INTO ra_approver_lists (list_id, user_id, approval_state, dt_l) VALUES (?, ?, ?, ?)";

    @Test
    public void testCountsAndIdsReturnEmptyResultsForUnknownList()
            throws SQLException {
        ApproverListDAO dao = ApproverListDAO.getInstance();

        // An unknown list must report an empty count rather than a
        // sentinel value: callers use these counts to decide whether an
        // approval request can be decided, and 0 is the natural "no
        // approvers" answer.
        Assertions.assertEquals(0, dao.countApprovers("no-such-list"));
        Assertions.assertEquals(0, dao.countBlockers("no-such-list"));
        Assertions.assertTrue(dao.getApproverIDs("no-such-list").isEmpty());
    }

    @Test
    public void testCountsAndIdsOnlySeeRowsInTheRequestedState()
            throws SQLException {
        ApproverListDAO dao = ApproverListDAO.getInstance();
        String listId = "list-" + System.nanoTime();

        insertApprover(listId, "approver-1", ApproverList.APPROVER_FLAG);
        insertApprover(listId, "approver-2", ApproverList.APPROVER_FLAG);
        insertApprover(listId, "blocker-1", ApproverList.BLOCKER_FLAG);
        insertApprover(listId, "not-voted-1", ApproverList.NOT_SELECTED_FLAG);

        Assertions.assertEquals(2, dao.countApprovers(listId));
        Assertions.assertEquals(1, dao.countBlockers(listId));

        // getApproverIDs must return exactly the IDs of the rows in the
        // approver state — and nothing else.
        Assertions.assertEquals(
                new HashSet<>(Arrays.asList("approver-1", "approver-2")),
                new HashSet<>(dao.getApproverIDs(listId)));
    }

    /**
     * Seed a single row into the approver lists table.
     */
    private void insertApprover(final String listId,
                                final String userId,
                                final String approvalState)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(INSERT_APPROVER_SQL)) {
            ps.setString(1, listId);
            ps.setString(2, userId);
            ps.setString(3, approvalState);
            ps.setLong(4, System.currentTimeMillis());
            ps.executeUpdate();
        }
    }
}

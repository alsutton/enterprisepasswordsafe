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

import org.junit.jupiter.api.Test;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the access-role DAOs ({@link GroupAccessRoleDAO} and
 * {@link UserAccessRoleDAO}) now that they share one implementation in
 * {@link AbstractAccessRoleDAO}.
 *
 * <p>The CRUD tests are characterisation: they pin the behaviour both DAOs
 * had before the deduplication. The update-scoping test is the regression
 * test for the old Group DAO's UPDATE statement, which matched on
 * {@code item_id} alone and rewrote {@code actor_id} as well — an update
 * to one row corrupted every other role row for the same item.</p>
 */
public class AccessRoleDAOTests extends EmbeddedDatabaseTestBase {

    //------------------------
    // Characterisation: create/read/delete on both tables.
    //------------------------

    @Test
    public void testGroupRoleRoundTrip() throws SQLException {
        String itemId = Long.toString(System.nanoTime());
        GroupAccessRoleDAO dao = GroupAccessRoleDAO.getInstance();

        dao.create(itemId, "group-1", AccessRole.REQUESTER_ROLE);

        AccessRoleAssignment role = dao.getByIds(itemId, "group-1");
        assertNotNull(role);
        assertEquals(itemId, role.getItemId());
        assertEquals("group-1", role.getActorId());
        assertEquals(AccessRole.REQUESTER_ROLE, role.getRole());

        Map<String, String> all = dao.getAllForItem(itemId);
        assertEquals(1, all.size());
        assertEquals(AccessRole.REQUESTER_ROLE, all.get("group-1"));

        dao.delete(itemId, "group-1", AccessRole.REQUESTER_ROLE);
        assertNull(dao.getByIds(itemId, "group-1"));
        assertTrue(dao.getAllForItem(itemId).isEmpty());
    }

    @Test
    public void testUserRoleRoundTrip() throws SQLException {
        String itemId = Long.toString(System.nanoTime());
        UserAccessRoleDAO dao = UserAccessRoleDAO.getInstance();

        dao.create(itemId, "user-1", AccessRole.APPROVER_ROLE);

        AccessRoleAssignment role = dao.getByIds(itemId, "user-1");
        assertNotNull(role);
        assertEquals(itemId, role.getItemId());
        assertEquals("user-1", role.getActorId());
        assertEquals(AccessRole.APPROVER_ROLE, role.getRole());

        Map<String, String> all = dao.getAllForItem(itemId);
        assertEquals(1, all.size());
        assertEquals(AccessRole.APPROVER_ROLE, all.get("user-1"));

        dao.delete(itemId, "user-1", AccessRole.APPROVER_ROLE);
        assertNull(dao.getByIds(itemId, "user-1"));
        assertTrue(dao.getAllForItem(itemId).isEmpty());
    }

    @Test
    public void testUnknownItemYieldsNoRoles() throws SQLException {
        String itemId = Long.toString(System.nanoTime()) + "-missing";

        assertNull(GroupAccessRoleDAO.getInstance().getByIds(itemId, "group-1"));
        assertTrue(GroupAccessRoleDAO.getInstance().getAllForItem(itemId).isEmpty());
        assertNull(UserAccessRoleDAO.getInstance().getByIds(itemId, "user-1"));
        assertTrue(UserAccessRoleDAO.getInstance().getAllForItem(itemId).isEmpty());
    }

    //------------------------
    // Regression: an update must touch only the targeted row.
    //------------------------

    @Test
    public void testGroupRoleUpdateLeavesOtherRowsForTheItemUntouched() throws SQLException {
        String itemId = Long.toString(System.nanoTime());
        GroupAccessRoleDAO dao = GroupAccessRoleDAO.getInstance();

        dao.create(itemId, "group-1", AccessRole.REQUESTER_ROLE);
        dao.create(itemId, "group-2", AccessRole.APPROVER_ROLE);

        // Change group-1's role.
        dao.update(new AccessRoleAssignment(itemId, "group-1", AccessRole.HISTORYVIEWER_ROLE));

        Map<String, String> roles = dao.getAllForItem(itemId);
        assertEquals(AccessRole.HISTORYVIEWER_ROLE, roles.get("group-1"));
        assertEquals(AccessRole.APPROVER_ROLE, roles.get("group-2"),
                "Updating one role must not rewrite the other rows for the same item");

        // The old Group UPDATE matched on item_id alone and also set
        // actor_id, which reassigned group-2's row to group-1.
        assertEquals(1, countRowsWhere("group_access_roles", itemId, "actor_id = 'group-2'"));
        assertEquals(2, countRows("group_access_roles", itemId));
    }

    @Test
    public void testUserRoleUpdateLeavesOtherRowsForTheItemUntouched() throws SQLException {
        String itemId = Long.toString(System.nanoTime());
        UserAccessRoleDAO dao = UserAccessRoleDAO.getInstance();

        dao.create(itemId, "user-1", AccessRole.REQUESTER_ROLE);
        dao.create(itemId, "user-2", AccessRole.APPROVER_ROLE);

        dao.update(new AccessRoleAssignment(itemId, "user-1", AccessRole.HISTORYVIEWER_ROLE));

        Map<String, String> roles = dao.getAllForItem(itemId);
        assertEquals(AccessRole.HISTORYVIEWER_ROLE, roles.get("user-1"));
        assertEquals(AccessRole.APPROVER_ROLE, roles.get("user-2"),
                "Updating one role must not rewrite the other rows for the same item");

        assertEquals(1, countRowsWhere("user_access_roles", itemId, "actor_id = 'user-2'"));
        assertEquals(2, countRows("user_access_roles", itemId));
    }

    //------------------------

    private static int countRows(final String table, final String itemId)
            throws SQLException {
        return countRowsWhere(table, itemId, "1 = 1");
    }

    private static int countRowsWhere(final String table, final String itemId,
            final String extraCondition)
            throws SQLException {
        // The item id is a nanoTime string, so interpolating it here is
        // safe; this runs in tests only, against the embedded database.
        String sql = "SELECT COUNT(*) FROM " + table
                + " WHERE item_id = '" + itemId + "' AND " + extraCondition;
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql);
                ResultSet rs = ps.executeQuery()) {
            assertTrue(rs.next());
            return rs.getInt(1);
        }
    }
}
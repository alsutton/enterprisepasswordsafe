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
import java.util.Map;

/**
 * Tests for {@link GroupAccessRoleDAO}.
 */
public class GroupAccessRoleDAOTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testUpdateOnlyChangesTheTargetRowsRole()
            throws SQLException {
        GroupAccessRoleDAO dao = GroupAccessRoleDAO.getInstance();
        String itemId = "gar-update-item";
        String actorOne = "gar-actor-one";
        String actorTwo = "gar-actor-two";

        dao.create(itemId, actorOne, AccessRole.HISTORYVIEWER_ROLE);
        dao.create(itemId, actorTwo, AccessRole.APPROVER_ROLE);

        // Update one row's role.
        dao.update(new AccessRoleAssignment(itemId, actorOne, AccessRole.REQUESTER_ROLE));

        // The updated row has the new role...
        Map<String, String> roles = dao.getAllForItem(itemId);
        Assertions.assertEquals(AccessRole.REQUESTER_ROLE, roles.get(actorOne));
        // ...and the other actor's row is untouched: still owned by the
        // same actor, with its original role. The update must not
        // rewrite every row for the item.
        Assertions.assertEquals(AccessRole.APPROVER_ROLE, roles.get(actorTwo));
    }

    @Test
    public void testDeleteRemovesOnlyTheTargetRow()
            throws SQLException {
        GroupAccessRoleDAO dao = GroupAccessRoleDAO.getInstance();
        String itemId = "gar-delete-item";
        String actorOne = "gar-actor-one";
        String actorTwo = "gar-actor-two";

        dao.create(itemId, actorOne, AccessRole.HISTORYVIEWER_ROLE);
        dao.create(itemId, actorTwo, AccessRole.APPROVER_ROLE);

        dao.delete(itemId, actorOne, AccessRole.HISTORYVIEWER_ROLE);

        Map<String, String> roles = dao.getAllForItem(itemId);
        Assertions.assertNull(roles.get(actorOne));
        Assertions.assertEquals(AccessRole.APPROVER_ROLE, roles.get(actorTwo));
    }
}

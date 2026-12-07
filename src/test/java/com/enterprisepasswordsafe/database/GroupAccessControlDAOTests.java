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

import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;

/**
 * Test cases for the GroupAccessControlDAO.
 */
public class GroupAccessControlDAOTests extends EmbeddedDatabaseTestBase {

    private static final String COUNT_GAC_SQL =
            "SELECT COUNT(*) FROM group_access_control WHERE group_id = ? AND item_id = ?";

    @Test
    public void testUpdateReplacesExistingRowInPlace()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        String otherPasswordId = PasswordTestUtils.createPassword(runId + "x", adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherPasswordId);

        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        Group testGroup = createTestGroup(adminUser, runId);

        // Create a read-only access control for the test group.
        gacDAO.create(testGroup, password, PasswordPermission.READ);
        Assertions.assertEquals(1, countGacRows(testGroup.getGroupId(), passwordId));

        // Replace the keys held by the access control with those of a
        // different password via update().
        GroupAccessControl updatedGac = new GroupAccessControl(
                testGroup.getGroupId(), passwordId,
                otherPassword.getModifyKey(), otherPassword.getReadKey());
        gacDAO.update(testGroup, updatedGac);

        // The update must have modified the existing row rather than
        // adding a second one.
        Assertions.assertEquals(1, countGacRows(testGroup.getGroupId(), passwordId));

        GroupAccessControl retrieved = gacDAO.get(testGroup, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(otherPassword.getReadKey(), retrieved.getReadKey()),
                "Read key should have been replaced by the update");
        Assertions.assertTrue(keysEqual(otherPassword.getModifyKey(), retrieved.getModifyKey()),
                "Modify key should have been replaced by the update");
    }

    @Test
    public void testUpdateInsertsRowWhenNoneExists()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        Group testGroup = createTestGroup(adminUser, runId);

        // No access control row exists yet for this group/item pair.
        Assertions.assertEquals(0, countGacRows(testGroup.getGroupId(), passwordId));

        GroupAccessControl gac = new GroupAccessControl(
                testGroup.getGroupId(), passwordId,
                password.getModifyKey(), password.getReadKey());
        gacDAO.update(testGroup, gac);

        Assertions.assertEquals(1, countGacRows(testGroup.getGroupId(), passwordId));

        GroupAccessControl retrieved = gacDAO.get(testGroup, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(password.getReadKey(), retrieved.getReadKey()));
    }

    private Group createTestGroup(final User adminUser, final String runId)
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        Group newGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        // Fetch the group with its access key decrypted so that keys can be
        // encrypted/decrypted through it.
        return GroupDAO.getInstance().getByIdDecrypted(newGroup.getGroupId(), adminUser);
    }

    private int countGacRows(final String groupId, final String itemId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(COUNT_GAC_SQL)) {
            ps.setString(1, groupId);
            ps.setString(2, itemId);
            try(ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    private boolean keysEqual(final Key expected, final Key actual) {
        return expected != null && actual != null
                && Arrays.equals(expected.getEncoded(), actual.getEncoded());
    }
}
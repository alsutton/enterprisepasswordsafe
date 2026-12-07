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

import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;

/**
 * Test cases for the UserAccessControlDAO.
 */
public class UserAccessControlDAOTests extends EmbeddedDatabaseTestBase {

    private static final String COUNT_UAC_SQL =
            "SELECT COUNT(*) FROM user_access_control WHERE user_id = ? AND item_id = ?";

    @Test
    public void testUpdateReplacesExistingRowInPlace()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        String otherPasswordId = PasswordTestUtils.createPassword(runId + "x", adminUser);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherPasswordId);

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        // storeNewPassword() created a user_access_control row for the
        // admin user; replace the keys held by it via update().
        UserAccessControl updatedUac = new UserAccessControl(
                adminUser.getId(), passwordId,
                otherPassword.getModifyKey(), otherPassword.getReadKey());
        uacDAO.update(adminUser, updatedUac);

        // The update must have modified the existing row rather than
        // adding a second one.
        Assertions.assertEquals(1, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl retrieved = uacDAO.get(adminUser, passwordId);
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

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        // Remove the row created when the password was stored so that no
        // user_access_control row exists for this user/item pair.
        UserAccessControl existing = uacDAO.get(adminUser, passwordId);
        Assertions.assertNotNull(existing);
        uacDAO.delete(existing);
        Assertions.assertEquals(0, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl uac = new UserAccessControl(
                adminUser.getId(), passwordId,
                password.getModifyKey(), password.getReadKey());
        uacDAO.update(adminUser, uac);

        Assertions.assertEquals(1, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl retrieved = uacDAO.get(adminUser, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(password.getReadKey(), retrieved.getReadKey()));
    }

    private int countUacRows(final String userId, final String itemId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(COUNT_UAC_SQL)) {
            ps.setString(1, userId);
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
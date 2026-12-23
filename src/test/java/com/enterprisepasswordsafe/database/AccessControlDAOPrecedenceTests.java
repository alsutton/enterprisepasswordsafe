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

import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;

/**
 * Test cases pinning the user-vs-group access control precedence.
 *
 * <p>
 * Both precedence orders are exercised against the same fixture: a
 * password created by the admin user, which gives the user a user access
 * control row and the admin group a group access control row for the same
 * item. The user-precedence DAO must resolve the user's own control and
 * the group-precedence DAO must resolve the group's control, and when the
 * preferred store has no row the other store is the fallback.
 * </p>
 */
public class AccessControlDAOPrecedenceTests extends EmbeddedDatabaseTestBase {

    private static final String DELETE_UAC_SQL =
            "DELETE FROM user_access_control WHERE user_id = ? AND item_id = ?";

    @Test
    public void testUserPrecedencePrefersTheUsersOwnAccessControl()
            throws GeneralSecurityException, IOException, SQLException {
        String passwordId = createPasswordWithUserAndGroupAccessControl();

        AccessControl ac = AccessControlDAOUserPrecedent.getInstance()
                .getAccessControl(getAdminUser(), passwordId);

        Assertions.assertNotNull(ac);
        Assertions.assertEquals(getAdminUser().getId(), ac.getAccessorId());
    }

    @Test
    public void testGroupPrecedencePrefersTheGroupsAccessControl()
            throws GeneralSecurityException, IOException, SQLException {
        String passwordId = createPasswordWithUserAndGroupAccessControl();
        User adminUser = getAdminUser();

        AccessControl ac = AccessControlDAOGroupPrecedent.getInstance()
                .getAccessControl(adminUser, passwordId);

        Assertions.assertNotNull(ac);
        Assertions.assertEquals(getAdminGroupId(adminUser), ac.getAccessorId());
    }

    @Test
    public void testReadAccessControlFollowsThePrecedenceOrder()
            throws GeneralSecurityException, IOException, SQLException {
        String passwordId = createPasswordWithUserAndGroupAccessControl();
        User adminUser = getAdminUser();

        AccessControl userPrecedence = AccessControlDAOUserPrecedent.getInstance()
                .getReadAccessControl(adminUser, passwordId);
        AccessControl groupPrecedence = AccessControlDAOGroupPrecedent.getInstance()
                .getReadAccessControl(adminUser, passwordId);

        Assertions.assertNotNull(userPrecedence);
        Assertions.assertEquals(adminUser.getId(), userPrecedence.getAccessorId());

        Assertions.assertNotNull(groupPrecedence);
        Assertions.assertEquals(getAdminGroupId(adminUser), groupPrecedence.getAccessorId());
    }

    @Test
    public void testAccessControlEvenIfDisabledFollowsThePrecedenceOrder()
            throws GeneralSecurityException, IOException, SQLException {
        String passwordId = createPasswordWithUserAndGroupAccessControl();
        User adminUser = getAdminUser();

        AccessControl userPrecedence = AccessControlDAOUserPrecedent.getInstance()
                .getAccessControlEvenIfDisabled(adminUser, passwordId);
        AccessControl groupPrecedence = AccessControlDAOGroupPrecedent.getInstance()
                .getAccessControlEvenIfDisabled(adminUser, passwordId);

        Assertions.assertNotNull(userPrecedence);
        Assertions.assertEquals(adminUser.getId(), userPrecedence.getAccessorId());

        Assertions.assertNotNull(groupPrecedence);
        Assertions.assertEquals(getAdminGroupId(adminUser), groupPrecedence.getAccessorId());
    }

    @Test
    public void testUserPrecedenceFallsBackToTheGroupsAccessControl()
            throws GeneralSecurityException, IOException, SQLException {
        String passwordId = createPasswordWithUserAndGroupAccessControl();
        User adminUser = getAdminUser();

        // Remove the user's own control so the user-precedence DAO has to
        // fall back to the group store.
        deleteAdminUserAccessControls(passwordId);

        AccessControl userPrecedence = AccessControlDAOUserPrecedent.getInstance()
                .getAccessControl(adminUser, passwordId);
        AccessControl groupPrecedence = AccessControlDAOGroupPrecedent.getInstance()
                .getAccessControl(adminUser, passwordId);

        Assertions.assertNotNull(userPrecedence);
        Assertions.assertEquals(getAdminGroupId(adminUser), userPrecedence.getAccessorId());

        Assertions.assertNotNull(groupPrecedence);
        Assertions.assertEquals(getAdminGroupId(adminUser), groupPrecedence.getAccessorId());
    }

    //------------------------

    /**
     * Create a password owned by the admin user. Password creation writes
     * both a user access control row for the creator and a group access
     * control row for the admin group, so the item has an explicit control
     * in both stores.
     */
    private String createPasswordWithUserAndGroupAccessControl()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        return PasswordTestUtils.createPassword(runId, getAdminUser());
    }

    private String getAdminGroupId(final User adminUser)
            throws SQLException, GeneralSecurityException {
        return GroupDAO.getInstance().getAdminGroup(adminUser).getId();
    }

    private void deleteAdminUserAccessControls(final String itemId)
            throws SQLException, GeneralSecurityException {
        User adminUser = getAdminUser();
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(DELETE_UAC_SQL)) {
            ps.setString(1, adminUser.getId());
            ps.setString(2, itemId);
            ps.executeUpdate();
        }
    }
}
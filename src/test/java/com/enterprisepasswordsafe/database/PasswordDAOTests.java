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

import com.enterprisepasswordsafe.database.derived.ExpiringAccessiblePasswords;
import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Test cases for the PasswordDAO
 */
public class PasswordDAOTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testStoreNewPassword()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, getAdminUser());

        User adminUser = getAdminUser();
        Password retrieved = PasswordDAO.getInstance().getById(adminUser, passwordId);
        Assertions.assertEquals("u" + runId, retrieved.getUsername());
        Assertions.assertEquals("p" + runId, retrieved.getPassword());
        Assertions.assertEquals("l" + runId, retrieved.getLocation());
        Assertions.assertEquals("n" + runId, retrieved.getNotes());
    }

    @Test
    public void testPerformRawAPISearch()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Set<String> ids = PasswordDAO.getInstance().performRawAPISearch(adminUser, "u" + runId, "l" + runId);
        Assertions.assertFalse(ids.isEmpty());
        Assertions.assertTrue(ids.contains(passwordId));
    }

    @Test
    public void testGetPasswordsRestrictionAppliesTo()
            throws SQLException, GeneralSecurityException, IOException {
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, getAdminUser());

        PasswordRestrictionDAO prDAO = PasswordRestrictionDAO.getInstance();
        PasswordRestriction createdRestriction = new PasswordRestriction("pr_"+runId, 0, 0, 0, 0, 0, 0, "", 0);
        prDAO.store(createdRestriction);

        PasswordDAO pDAO = PasswordDAO.getInstance();
        User adminUser = getAdminUser();
        Password password = pDAO.getById(adminUser, passwordId);
        password.setRestrictionId(createdRestriction.getId());
        pDAO.update(password, adminUser);

        List<Password> passwords= pDAO.getPasswordsRestrictionAppliesTo(createdRestriction.getId());
        Assertions.assertFalse(passwords.isEmpty());

        boolean found = false;
        for(Password thisPassword: passwords) {
            if(thisPassword.getId().equals(passwordId)) {
                found = true;
                break;
            }
        }
        Assertions.assertTrue(found);
    }

    @Test
    public void testWriteToGroupCreatesModifyGacBeforeWritingPassword()
            throws GeneralSecurityException, IOException, SQLException,
            UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        PasswordDAO passwordDAO = PasswordDAO.getInstance();

        Group testGroup = createTestGroup(adminUser, runId);

        // A brand new password that is not in the database yet: write(password,
        // group) must first create a MODIFY group access control for the group
        // and only then store the password encrypted with that access control's
        // keys.
        Password newPassword =
                new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        passwordDAO.write(newPassword, testGroup);

        // The MODIFY GAC is persisted holding the password's key pair.
        GroupAccessControl gac =
                GroupAccessControlDAO.getInstance().get(testGroup, newPassword.getId());
        Assertions.assertNotNull(gac,
                "write(password, group) must create a GAC for the group");
        Assertions.assertTrue(keysEqual(newPassword.getReadKey(), gac.getReadKey()),
                "The GAC must hold the password's read key");
        Assertions.assertTrue(keysEqual(newPassword.getModifyKey(), gac.getModifyKey()),
                "A MODIFY GAC must hold the password's modify key");

        // The password row was written encrypted with that GAC's keys: the
        // stored blob decrypts - via the GAC as persisted in the database - to
        // the password's properties, which is only possible when the GAC (and
        // its keys) were created before the password was written.
        try(PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("SELECT password_data FROM passwords WHERE password_id = ?")) {
            ps.setString(1, newPassword.getId());
            try(ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(),
                        "write(password, group) must store the password row");
                Password stored = new Password(newPassword.getId(), rs.getBytes(1), gac);
                Assertions.assertEquals("u" + runId, stored.getUsername());
                Assertions.assertEquals("p" + runId, stored.getPassword());
                Assertions.assertEquals("l" + runId, stored.getLocation());
                Assertions.assertEquals("n" + runId, stored.getNotes());
            }
        }
    }

    @Test
    public void testGetExpiringPasswordsReturnsExpiredAndExpiringCollections()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);
        PasswordDAO pDAO = PasswordDAO.getInstance();

        // Pin the warning window so the assertions do not depend on whatever
        // EPASSWARN happens to hold (the default is 7 days).
        ConfigurationDAO configDAO = ConfigurationDAO.getInstance();
        String originalWarningPeriod =
                configDAO.getValue(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN);
        configDAO.set(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN, "7");
        try {
            long dayInMillis = 24 * 60 * 60 * 1000L;
            long now = System.currentTimeMillis();

            // Already expired: the expiry date is in the past.
            Password expiredPassword = pDAO.create(adminUser, adminGroup,
                    "u" + runId + "-expired", "p", "l", "n",
                    AuditingLevel.FULL, false, now - dayInMillis,
                    HierarchyNode.ROOT_NODE_ID, null, false, 0, 0,
                    Password.TYPE_SYSTEM, null);

            // Expiring soon: inside the 7-day warning window.
            Password expiringPassword = pDAO.create(adminUser, adminGroup,
                    "u" + runId + "-expiring", "p", "l", "n",
                    AuditingLevel.FULL, false, now + (3 * dayInMillis),
                    HierarchyNode.ROOT_NODE_ID, null, false, 0, 0,
                    Password.TYPE_SYSTEM, null);

            // Never expires: must not appear in either collection.
            Password neverExpiresPassword = pDAO.create(adminUser, adminGroup,
                    "u" + runId + "-never", "p", "l", "n",
                    AuditingLevel.FULL, false, Long.MAX_VALUE,
                    HierarchyNode.ROOT_NODE_ID, null, false, 0, 0,
                    Password.TYPE_SYSTEM, null);

            ExpiringAccessiblePasswords result = pDAO.getExpiringPasswords(adminUser);
            Assertions.assertNotNull(result);

            Set<String> expiredIds = idsOf(result.getExpired());
            Set<String> expiringIds = idsOf(result.getExpiring());

            Assertions.assertTrue(expiredIds.contains(expiredPassword.getId()),
                    "The expired password must be reported in the expired collection");
            Assertions.assertFalse(expiringIds.contains(expiredPassword.getId()),
                    "An already expired password must not also be reported as expiring");

            Assertions.assertTrue(expiringIds.contains(expiringPassword.getId()),
                    "A password expiring within the warning window must be reported as expiring");
            Assertions.assertFalse(expiredIds.contains(expiringPassword.getId()),
                    "A not-yet-expired password must not be reported as expired");

            Assertions.assertFalse(expiredIds.contains(neverExpiresPassword.getId()),
                    "A password that never expires must not be reported as expired");
            Assertions.assertFalse(expiringIds.contains(neverExpiresPassword.getId()),
                    "A password that never expires must not be reported as expiring");
        } finally {
            if (originalWarningPeriod == null) {
                configDAO.delete(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN);
            } else {
                configDAO.set(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN,
                        originalWarningPeriod);
            }
        }
    }

    @Test
    public void testGetEmailsOfUsersWithAccessCombinesAndDeduplicates()
            throws GeneralSecurityException, IOException, SQLException,
            UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        String uacOnlyEmail = "uaconly" + runId + "@example.com";
        String gacOnlyEmail = "gaconly" + runId + "@example.com";
        String sharedEmail = "shared" + runId + "@example.com";

        // A user with direct (UAC) access only.
        User uacOnlyUser =
                createEmailTestUser(adminUser, runId, "uaconly", uacOnlyEmail);
        UserAccessControlDAO.getInstance().create(uacOnlyUser, password, PasswordPermission.MODIFY);

        // A user reached via group membership and a group GAC only.
        User gacOnlyUser =
                createEmailTestUser(adminUser, runId, "gaconly", gacOnlyEmail);

        // A user with both UAC and group access - must appear only once.
        User bothUser =
                createEmailTestUser(adminUser, runId, "both", sharedEmail);
        UserAccessControlDAO.getInstance().create(bothUser, password, PasswordPermission.MODIFY);

        // A second user sharing the same email address via a UAC - the
        // address must still appear only once.
        User duplicateEmailUser =
                createEmailTestUser(adminUser, runId, "dup", sharedEmail);
        UserAccessControlDAO.getInstance().create(duplicateEmailUser, password, PasswordPermission.MODIFY);

        // A user with access but no email address - must be skipped.
        User noEmailUser =
                createEmailTestUser(adminUser, runId, "noemail", null);
        UserAccessControlDAO.getInstance().create(noEmailUser, password, PasswordPermission.MODIFY);

        // A disabled user with access - must be excluded.
        User disabledUser =
                createEmailTestUser(adminUser, runId, "disabled", "disabled" + runId + "@example.com");
        disabledUser.setEnabled(false);
        UserDAO.getInstance().update(disabledUser);
        UserAccessControlDAO.getInstance().create(disabledUser, password, PasswordPermission.MODIFY);

        // The group route: a group holding a MODIFY GAC on the password, with
        // the group-only user and the both-paths user as members.
        Group testGroup = createTestGroup(adminUser, runId);
        MembershipDAO.getInstance().create(gacOnlyUser, testGroup);
        MembershipDAO.getInstance().create(bothUser, testGroup);
        GroupAccessControlDAO.getInstance().create(testGroup, password, PasswordPermission.MODIFY);

        Set<String> emails =
                PasswordDAO.getInstance().getEmailsOfUsersWithAccess(password);

        // The seeded admin user (disabled = 'N', email "unknown") holds a
        // UAC on every password created through PasswordTestUtils; since the
        // issue #371 fix the email queries treat disabled = 'N' users as
        // enabled, so the admin's address is legitimately part of the result.
        Assertions.assertEquals(
                Set.of(uacOnlyEmail, gacOnlyEmail, sharedEmail, "unknown"),
                emails,
                "Emails must combine the UAC and GAC routes, deduplicate shared "
                        + "addresses and skip users without an email address");
    }

    @Test
    public void testGetEmailsOfUsersWithAccessIncludesEnabledUsersWithDirectAccess()
            throws SQLException, GeneralSecurityException, IOException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        // createUser() writes disabled = 'N' for new users; the email
        // queries must treat those users as enabled (issue #371).
        String email = "emailuser" + runId + "@example.com";
        User newUser = UserDAO.getInstance().createUser(
                adminUser, "emailuser" + runId, "Email User", "password123", email);

        UserAccessControlDAO.getInstance().create(newUser, password, PasswordPermission.READ);

        Set<String> emails = PasswordDAO.getInstance().getEmailsOfUsersWithAccess(password);
        Assertions.assertTrue(emails.contains(email),
                "Enabled users with access should receive the notification email");
    }

    @Test
    public void testGetEmailsOfUsersWithAccessExcludesDisabledUsers()
            throws SQLException, GeneralSecurityException, IOException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        String email = "disableduser" + runId + "@example.com";
        User newUser = UserDAO.getInstance().createUser(
                adminUser, "disableduser" + runId, "Disabled User", "password123", email);

        UserAccessControlDAO.getInstance().create(newUser, password, PasswordPermission.READ);

        newUser.setEnabled(false);
        UserDAO.getInstance().update(newUser);

        Set<String> emails = PasswordDAO.getInstance().getEmailsOfUsersWithAccess(password);
        Assertions.assertFalse(emails.contains(email),
                "Disabled users should not receive the notification email");
    }

    @Test
    public void testGetEmailsOfUsersWithAccessIncludesEnabledUsersWithGroupAccess()
            throws SQLException, GeneralSecurityException, IOException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        String email = "groupmember" + runId + "@example.com";
        User newUser = UserDAO.getInstance().createUser(
                adminUser, "groupmember" + runId, "Group Member", "password123", email);

        Group newGroup = GroupDAO.getInstance().create(adminUser, "emailgroup" + runId);
        Group decryptedGroup = GroupDAO.getInstance().getByIdDecrypted(newGroup.getId(), adminUser);
        MembershipDAO.getInstance().create(newUser, decryptedGroup);
        GroupAccessControlDAO.getInstance().create(decryptedGroup, password, PasswordPermission.READ);

        Set<String> emails = PasswordDAO.getInstance().getEmailsOfUsersWithAccess(password);
        Assertions.assertTrue(emails.contains(email),
                "Enabled users with group access should receive the notification email");
    }

    //------------------------

    private Group createTestGroup(final User adminUser, final String runId)
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        Group newGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        // Fetch the group with its access key decrypted so that keys can be
        // encrypted/decrypted through it.
        return GroupDAO.getInstance().getByIdDecrypted(newGroup.getId(), adminUser);
    }

    /**
     * Create a user for the email-address tests. The fixture normalises the
     * disabled flag to NULL so the legacy row shape stays covered; the email
     * queries now match both NULL and 'N' (issue #371), so normalising is no
     * longer required for the queries to find the user.
     */
    private User createEmailTestUser(final User adminUser, final String runId,
            final String suffix, final String email)
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User user = UserDAO.getInstance().createUser(adminUser, suffix + runId,
                "Test User " + suffix, "password" + runId + suffix, email);
        try(PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("UPDATE application_users SET disabled = NULL WHERE user_id = ?")) {
            ps.setString(1, user.getId());
            ps.executeUpdate();
        }
        return user;
    }

    private static Set<String> idsOf(final Set<Password> passwords) {
        Set<String> ids = new HashSet<>();
        for (Password password : passwords) {
            ids.add(password.getId());
        }
        return ids;
    }

    private boolean keysEqual(final Key expected, final Key actual) {
        return expected != null && actual != null
                && Arrays.equals(expected.getEncoded(), actual.getEncoded());
    }
}

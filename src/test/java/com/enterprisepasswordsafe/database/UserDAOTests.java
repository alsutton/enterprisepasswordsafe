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

import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.users.UserClassifier;
import com.enterprisepasswordsafe.engine.utils.KeyUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link UserDAO}.
 */
public class UserDAOTests {

    /**
     * The password of the synthetic master-admin user built by
     * {@link #createMasterAdminUser}.
     */
    private static final String MASTER_ADMIN_PASSWORD = "masterOldPw";

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testDeleteRemovesMembershipsAndAccessControls()
            throws Exception {
        seedUserData("delete_user", "group_delete", "node_delete");

        UserDAO.getInstance().delete(mockUser("delete_user"));

        assertEquals(0, count("SELECT COUNT(*) FROM user_access_control WHERE user_id = 'delete_user'"));
        assertEquals(0, count("SELECT COUNT(*) FROM membership WHERE user_id = 'delete_user'"));
        assertEquals(0, count("SELECT COUNT(*) FROM hierarchy_access_control WHERE user_id = 'delete_user'"));
        assertEquals("D", string("SELECT disabled FROM application_users WHERE user_id = 'delete_user'"));
    }

    @Test
    public void testDeleteIsAtomicWhenACleanupStatementFails()
            throws Exception {
        seedUserData("atomic_user", "group_atomic", "node_atomic");

        // Make the second of the four cleanup statements (the
        // hierarchy_access_control delete) fail: with the statements
        // running outside a transaction, the user_access_control row
        // deleted by the first statement would already be committed,
        // leaving the user half-deleted. The whole sequence must roll
        // back instead.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.execute("DROP TABLE hierarchy_access_control");
        }

        try {
            assertThrows(SQLException.class,
                    () -> UserDAO.getInstance().delete(mockUser("atomic_user")));

            assertEquals(1, count("SELECT COUNT(*) FROM user_access_control WHERE user_id = 'atomic_user'"));
            assertEquals(1, count("SELECT COUNT(*) FROM membership WHERE user_id = 'atomic_user'"));
            assertNull(string("SELECT disabled FROM application_users WHERE user_id = 'atomic_user'"));
        } finally {
            // Recreate the table (column types as rendered by the
            // Derby DAL: TYPE_ID -> VARCHAR(20), TYPE_BLOB -> BLOB)
            // so later tests in this class see the normal schema.
            try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
                stmt.execute("CREATE TABLE hierarchy_access_control "
                        + "(node_id VARCHAR(20) NOT NULL, user_id VARCHAR(20), setting BLOB)");
            }
        }
    }

    /**
     * The seeded admin user does NOT carry the reserved master-admin ID
     * ("0"), so the master-admin branch of updatePassword has to be
     * exercised with a user that does: this test builds one and pins that
     * the password change re-encrypts the login password key (akey), the
     * admin key (aakey, via updateAdminKey) and the membership keys, all
     * consistently.
     */
    @Test
    public void testUpdatePasswordForMasterAdminReEncryptsAdminKey()
            throws Exception {
        resetMasterAdminState();
        Group adminGroup = getDecryptedAdminGroup();
        User masterAdmin = createMasterAdminUser(adminGroup);

        byte[] akeyBefore = bytes("SELECT akey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");
        byte[] aakeyBefore = bytes("SELECT aakey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");

        UserDAO.getInstance().updatePassword(masterAdmin, "masterNewPw");

        // The login password hash must have been replaced...
        User reloaded = UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
        assertTrue(reloaded.checkPassword("masterNewPw"));
        assertFalse(reloaded.checkPassword(MASTER_ADMIN_PASSWORD));

        // ...and the access key must be decryptable with the new password,
        // proving akey was re-encrypted with it.
        reloaded.decryptAccessKey("masterNewPw");

        // The admin key must have been re-encrypted with the admin group's
        // key (updateAdminKey). The group key is now only reachable through
        // the membership row, which must itself have been re-encrypted with
        // the NEW user access key - so this chain also pins that.
        User decryptedMasterAdmin = UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
        decryptedMasterAdmin.decryptAccessKey("masterNewPw");
        Group refreshedAdminGroup = GroupDAO.getInstance().getAdminGroup(decryptedMasterAdmin);
        User adminKeyProbe = UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
        adminKeyProbe.decryptAdminAccessKey(refreshedAdminGroup);

        // Both key columns must actually have changed on disk - if the
        // master-admin branch had been skipped the original aakey (also
        // group-encrypted) would still decrypt and only this would catch it.
        assertFalse(Arrays.equals(akeyBefore,
                bytes("SELECT akey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'")));
        assertFalse(Arrays.equals(aakeyBefore,
                bytes("SELECT aakey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'")));
    }

    /**
     * A user that is neither an administrator nor a sub-administrator has
     * no admin group, so getAdminUserForUser must reject them instead of
     * dereferencing a null group.
     */
    @Test
    public void testGetAdminUserForUserRejectsNonAdminGroup()
            throws Exception {
        seedUserData("regular_user", "group_regular", "node_regular");
        User regularUser = UserDAO.getInstance().getByName("regular_user");

        GeneralSecurityException ex = assertThrows(GeneralSecurityException.class,
                () -> UserDAO.getInstance().getAdminUserForUser(regularUser));
        assertEquals("Attempt to get admin user with non-admin group", ex.getMessage());
    }

    /**
     * updatePassword manages a transaction and must restore the caller's
     * auto-commit state even when a statement inside it fails. The
     * master-admin path re-encrypts the user's access control keys before
     * it fails here (the membership key is corrupted so that
     * MembershipDAO.updateEncryptionOnKeys throws mid-transaction), so
     * there is real in-transaction work for the rollback to undo.
     */
    @Test
    public void testUpdatePasswordRollsBackAndRestoresAutoCommitOnFailure()
            throws Exception {
        resetMasterAdminState();
        Group adminGroup = getDecryptedAdminGroup();
        User masterAdmin = createMasterAdminUser(adminGroup);

        // Give the master admin a user access control row whose keys are
        // encrypted with his access key: the transaction rewrites them
        // before the failure point.
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO user_access_control (user_id, item_id, rkey, mkey) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, UserClassifier.ADMIN_USER_ID);
            ps.setString(2, "rollback_item");
            ps.setBytes(3, KeyUtils.encryptKey(keyPair.getPublic(), masterAdmin.getKeyEncrypter()));
            ps.setBytes(4, KeyUtils.encryptKey(keyPair.getPrivate(), masterAdmin.getKeyEncrypter()));
            ps.executeUpdate();
        }

        byte[] rkeyBefore = bytes("SELECT rkey FROM user_access_control WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "' AND item_id = 'rollback_item'");
        byte[] mkeyBefore = bytes("SELECT mkey FROM user_access_control WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "' AND item_id = 'rollback_item'");
        byte[] aakeyBefore = bytes("SELECT aakey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");
        byte[] akeyBefore = bytes("SELECT akey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");
        byte[] passwordBefore = bytes("SELECT user_pass_b FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");

        // Corrupt the membership key so that re-encrypting the memberships
        // fails after the access control keys have already been rewritten.
        // All-zero bytes are guaranteed to fail PKCS#5 padding checks.
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE membership SET akey = ? WHERE user_id = ? AND group_id = ?")) {
            ps.setBytes(1, new byte[32]);
            ps.setString(2, UserClassifier.ADMIN_USER_ID);
            ps.setString(3, Group.ADMIN_GROUP_ID);
            ps.executeUpdate();
        }

        try {
            assertThrows(GeneralSecurityException.class,
                    () -> UserDAO.getInstance().updatePassword(masterAdmin, "shouldNotStick"));

            // Everything the failed transaction touched must have been
            // rolled back: the re-encrypted access control keys, the admin
            // key and the login password/key columns alike.
            assertArrayEquals(rkeyBefore, bytes("SELECT rkey FROM user_access_control WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "' AND item_id = 'rollback_item'"));
            assertArrayEquals(mkeyBefore, bytes("SELECT mkey FROM user_access_control WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "' AND item_id = 'rollback_item'"));
            assertArrayEquals(aakeyBefore, bytes("SELECT aakey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'"));
            assertArrayEquals(akeyBefore, bytes("SELECT akey FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'"));
            assertArrayEquals(passwordBefore, bytes("SELECT user_pass_b FROM application_users WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'"));

            // The caller's auto-commit state must be restored even though
            // the transaction blew up half way through.
            assertTrue(BOMFactory.getCurrentConntection().getAutoCommit());
        } finally {
            resetMasterAdminState();
        }
    }

    /**
     * A user row without a login_attempts value must read as zero failed
     * attempts rather than null/NPE, so the first failure counts as 1.
     */
    @Test
    public void testGetFailedLoginAttemptsTreatsNullCountAsZero()
            throws Exception {
        seedUserData("nullatt_user", "group_nullatt", "node_nullatt");
        // The seeded row never sets login_attempts, so it carries NULL.
        assertNull(string("SELECT login_attempts FROM application_users WHERE user_id = 'nullatt_user'"));

        User user = UserDAO.getInstance().getByName("nullatt_user");
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user));
    }

    /**
     * increaseFailedLogins counts up and, on reaching the configured
     * user.login_attempts threshold, disables the user in memory and on
     * disk and writes a USER_MANIPULATION event log entry.
     */
    @Test
    public void testIncreaseFailedLoginsDisablesAtConfiguredThreshold()
            throws Exception {
        seedUserData("locked_user", "group_locked", "node_locked");
        User user = UserDAO.getInstance().getByName("locked_user");
        assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(user));

        // Pin the threshold explicitly rather than relying on the default.
        ConfigurationDAO.getInstance().set(ConfigurationOption.LOGIN_ATTEMPTS, "2");
        try {
            UserDAO.getInstance().increaseFailedLogins(user);
            assertEquals(1, UserDAO.getInstance().getFailedLoginAttempts(user));
            assertTrue(user.isEnabled());

            UserDAO.getInstance().increaseFailedLogins(user);
            assertEquals(2, UserDAO.getInstance().getFailedLoginAttempts(user));
            assertFalse(user.isEnabled());
            assertEquals("Y", string("SELECT disabled FROM application_users WHERE user_id = 'locked_user'"));
            assertEquals(1, count("SELECT COUNT(*) FROM event_log WHERE user_id = 'locked_user' AND event LIKE '%too many failed login attempts%'"));
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.LOGIN_ATTEMPTS);
        }
    }

    private static User mockUser(final String userId) {
        User user = Mockito.mock(User.class);
        when(user.getId()).thenReturn(userId);
        return user;
    }

    private static void seedUserData(final String userId, final String groupId, final String nodeId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, full_name) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO user_access_control (user_id, item_id) VALUES (?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, "item_" + userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO membership (group_id, user_id) VALUES (?, ?)")) {
            ps.setString(1, groupId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO hierarchy_access_control (node_id, user_id) VALUES (?, ?)")) {
            ps.setString(1, nodeId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private static int count(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static String string(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    private static byte[] bytes(final String sql)
            throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            return rs.next() ? rs.getBytes(1) : null;
        }
    }

    /**
     * Remove any state left behind by a previous master-admin test: the
     * seeded admin user does NOT use the reserved ID "0", so user "0"
     * only ever exists because one of these tests built it.
     */
    private static void resetMasterAdminState()
            throws SQLException {
        for(String table : new String[] {"user_access_control", "membership", "application_users"}) {
            try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
                stmt.executeUpdate("DELETE FROM " + table + " WHERE user_id = '" + UserClassifier.ADMIN_USER_ID + "'");
            }
        }
    }

    /**
     * Get the admin group with its access key decrypted, via the seeded
     * admin user (whose password is "admin").
     */
    private static Group getDecryptedAdminGroup()
            throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return GroupDAO.getInstance().getAdminGroup(admin);
    }

    /**
     * Build a user carrying the reserved master-admin ID ("0") - the only
     * ID for which UserClassifier.isMasterAdmin is true - with a valid
     * membership of the admin group, entirely through the production DAO
     * code paths. The ID is fixed up afterwards because the User
     * constructor always allocates a generated ID.
     */
    private static User createMasterAdminUser(final Group adminGroup)
            throws NoSuchAlgorithmException, SQLException, GeneralSecurityException {
        User tempUser = new User("masteradmin", MASTER_ADMIN_PASSWORD, "Master Administrator", "masteradmin@example.com");
        UserDAO.getInstance().write(tempUser, adminGroup, MASTER_ADMIN_PASSWORD);
        MembershipDAO.getInstance().create(tempUser, adminGroup);

        // Move the user (and its membership) onto the reserved master-admin ID.
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE application_users SET user_id = ? WHERE user_id = ?")) {
            ps.setString(1, UserClassifier.ADMIN_USER_ID);
            ps.setString(2, tempUser.getId());
            ps.executeUpdate();
        }
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE membership SET user_id = ? WHERE user_id = ?")) {
            ps.setString(1, UserClassifier.ADMIN_USER_ID);
            ps.setString(2, tempUser.getId());
            ps.executeUpdate();
        }

        User masterAdmin = UserDAO.getInstance().getById(UserClassifier.ADMIN_USER_ID);
        masterAdmin.decryptAccessKey(MASTER_ADMIN_PASSWORD);
        return masterAdmin;
    }
}
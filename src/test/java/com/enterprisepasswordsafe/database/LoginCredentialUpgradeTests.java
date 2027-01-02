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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for moving a stored login credential out of a superseded hash format.
 *
 * <p>Superseded credentials stay verifiable — an account written before PBKDF2
 * existed has to be able to log in — so they only disappear if something
 * replaces them while the password is in hand. That something is
 * {@code UserDAO.authenticateUser}, which every authentication path goes
 * through; these tests pin that it happens on a successful login, that it
 * happens to nothing else, and that it is not treated as the user having
 * changed their password.</p>
 */
public class LoginCredentialUpgradeTests extends EmbeddedDatabaseTestBase {

    /** Version byte of the salted single-round MD5 format. */
    private static final byte LEGACY_VERSION = 2;

    /** Version byte of the PBKDF2 format written now. */
    private static final byte CURRENT_VERSION = 3;

    private static final String PASSWORD = "password awaiting an upgrade";

    @Test
    public void aSuccessfulLoginRewritesALegacyCredentialInTheCurrentFormat() throws Exception {
        String userId = userWithLegacyCredential("legacycredentialuser");

        User theUser = UserDAO.getInstance().getByName("legacycredentialuser");
        assertEquals(LEGACY_VERSION, theUser.getPassword()[0], "Fixture: a legacy credential to start with");

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        assertEquals(CURRENT_VERSION, credentialBytes(userId)[0],
                "A legacy credential must be rewritten in the current format");
    }

    @Test
    public void anUpgradedCredentialStillVerifiesTheSamePassword() throws Exception {
        String userId = userWithLegacyCredential("upgradedworksuser");

        UserDAO.getInstance().authenticateUser(UserDAO.getInstance().getByName("upgradedworksuser"), PASSWORD);

        User reloaded = UserDAO.getInstance().getById(userId);
        assertTrue(reloaded.checkPassword(PASSWORD),
                "The password must still be accepted after the rewrite");
        assertFalse(reloaded.checkPassword("a different password"),
                "and nothing else may be");
    }

    /**
     * Re-encoding what is stored is not the user changing their password, so
     * the timestamp behind expiry and "password changed on" reporting has to
     * stay where it was.
     */
    @Test
    public void upgradingTheFormatDoesNotLookLikeAPasswordChange() throws Exception {
        String userId = userWithLegacyCredential("upgradenotchangeuser");
        long lastChangedBefore = passwordLastChanged(userId);

        UserDAO.getInstance().authenticateUser(UserDAO.getInstance().getByName("upgradenotchangeuser"), PASSWORD);

        assertEquals(CURRENT_VERSION, credentialBytes(userId)[0], "Fixture: the rewrite must have run");
        assertEquals(lastChangedBefore, passwordLastChanged(userId),
                "Rewriting a credential must not reset the password change time");
    }

    @Test
    public void aFailedLoginLeavesTheCredentialAlone() throws Exception {
        String userId = userWithLegacyCredential("upgradefailureuser");
        byte[] credentialBefore = credentialBytes(userId);

        assertThrows(Exception.class, () -> UserDAO.getInstance()
                .authenticateUser(UserDAO.getInstance().getByName("upgradefailureuser"), "not the password"));

        assertArrayEquals(credentialBefore, credentialBytes(userId),
                "A refused login must not touch the stored credential");
    }

    /**
     * A credential already in the current format must be written by nothing,
     * so the rewrite cannot quietly turn into a write on every login.
     */
    @Test
    public void aCurrentCredentialIsNotRewritten() throws Exception {
        User user = UserDAO.getInstance().createUser(getAdminUser(),
                "currentcredentialuser", "Current Credential User", PASSWORD,
                "currentcredentialuser@example.com");
        byte[] credentialBefore = credentialBytes(user.getId());
        assertEquals(CURRENT_VERSION, credentialBefore[0],
                "A new account is created in the current format");

        UserDAO.getInstance().authenticateUser(UserDAO.getInstance().getByName("currentcredentialuser"), PASSWORD);

        assertArrayEquals(credentialBefore, credentialBytes(user.getId()));
    }

    //------------------------
    // Fixtures and helpers.
    //------------------------

    /**
     * Creates a user whose stored credential is then replaced with one in the
     * legacy salted-MD5 format, as
     * {@code UsersTable.convertPasswordStorage} would have written it.
     *
     * @return the new user's id.
     */
    private String userWithLegacyCredential(final String userName) throws Exception {
        User user = UserDAO.getInstance().createUser(getAdminUser(),
                userName, userName, PASSWORD, userName + "@example.com");

        storeCredential(user.getId(), legacyCredential(PASSWORD));

        return user.getId();
    }

    /** The legacy version 2 blob: version, salt length, salt, MD5(password + salt). */
    private static byte[] legacyCredential(final String password) throws Exception {
        byte[] salt = {0x01, 0x02, 0x03, 0x04};
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] toHash = new byte[passwordBytes.length + salt.length];
        System.arraycopy(passwordBytes, 0, toHash, 0, passwordBytes.length);
        System.arraycopy(salt, 0, toHash, passwordBytes.length, salt.length);
        byte[] digest = MessageDigest.getInstance("MD5").digest(toHash);

        byte[] blob = new byte[2 + salt.length + digest.length];
        blob[0] = LEGACY_VERSION;
        blob[1] = (byte) salt.length;
        System.arraycopy(salt, 0, blob, 2, salt.length);
        System.arraycopy(digest, 0, blob, 2 + salt.length, digest.length);

        return blob;
    }

    private static void storeCredential(final String userId, final byte[] credential) throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE application_users SET user_pass_b = ? WHERE user_id = ?")) {
            ps.setBytes(1, credential);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private static byte[] credentialBytes(final String userId) throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT user_pass_b FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "The user row should still be present");
                return rs.getBytes(1);
            }
        }
    }

    private static long passwordLastChanged(final String userId) throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT pwd_last_changed_l FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "The user row should still be present");
                return rs.getLong(1);
            }
        }
    }
}

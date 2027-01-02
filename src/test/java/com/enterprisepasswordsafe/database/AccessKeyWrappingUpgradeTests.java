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

import com.enterprisepasswordsafe.engine.users.UserPasswordEncryptionHandler;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;

/**
 * Tests that a user's access key is moved onto the current wrapping format by
 * logging in, rather than staying in the format it was created in until
 * somebody thinks to change their password.
 */
public class AccessKeyWrappingUpgradeTests extends EmbeddedDatabaseTestBase {

    private static final String PASSWORD = "a users password";

    /** The version byte of the format the current release writes. */
    private static final byte CURRENT_VERSION = 4;

    private static final String LEGACY_ALGORITHM = "PBEWithMD5AndDES";

    private static final byte[] LEGACY_SALT = {(byte) 0xc7, (byte) 0x73,
            (byte) 0x21, (byte) 0x8c, (byte) 0x7e, (byte) 0xc8, (byte) 0xee,
            (byte) 0x99 };

    private static final int LEGACY_ITERATIONS = 3;

    private static final String READ_WRAPPED_KEY_SQL =
            "SELECT akey FROM application_users WHERE user_id = ?";

    private static final String STORE_WRAPPED_KEY_SQL =
            "UPDATE application_users SET akey = ? WHERE user_id = ?";

    private static final String READ_STORED_CREDENTIAL_SQL =
            "SELECT user_pass_b FROM application_users WHERE user_id = ?";

    @Test
    public void testALegacyWrappedKeyIsRewrittenWhenTheUserAuthenticates()
            throws Exception {
        User theUser = createUserWithLegacyWrappedKey("rewrap_user");
        byte[] legacy = readWrappedKey(theUser.getId());

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        byte[] rewritten = readWrappedKey(theUser.getId());
        Assertions.assertEquals(CURRENT_VERSION, rewritten[0],
                "The access key is rewritten in the current format");
        Assertions.assertFalse(Arrays.equals(legacy, rewritten));
    }

    /**
     * Rewriting has to preserve the key, not just the format: the access key
     * is what unlocks every group and password the user can reach.
     */
    @Test
    public void testARewrappedKeyStillUnlocksWhatTheOldOneDid()
            throws Exception {
        User theUser = createUserWithLegacyWrappedKey("rewrapped_key_user");
        theUser.decryptAccessKey(PASSWORD);
        byte[] originalKey = theUser.getAccessKey().getEncoded();

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        User refetched = UserDAO.getInstance().getByName("rewrapped_key_user");
        refetched.decryptAccessKey(PASSWORD);
        Assertions.assertArrayEquals(originalKey, refetched.getAccessKey().getEncoded(),
                "Re-writing the wrapping must not change the key it seals");
    }

    /**
     * Re-writing leaves the unwrapped key on the user, which is what keeps a
     * login at two key derivations rather than three: the caller that unwraps
     * the key next has nothing left to do.
     */
    @Test
    public void testTheUserIsLeftUnwrappedByASuccessfulAuthentication()
            throws Exception {
        User theUser = createUserWithLegacyWrappedKey("unwrapped_user");
        Assertions.assertNull(theUser.getAccessKey());

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        Assertions.assertNotNull(theUser.getAccessKey());
        Assertions.assertEquals(CURRENT_VERSION, theUser.getEncodedAccessKey()[0],
                "The user carries the same wrapping the row now holds");
    }

    @Test
    public void testACurrentlyWrappedKeyIsNotRewritten()
            throws Exception {
        User theUser = UserDAO.getInstance().createUser(getAdminUser(), "current_user",
                "Current", PASSWORD, "current@example.com");
        byte[] current = readWrappedKey(theUser.getId());
        Assertions.assertEquals(CURRENT_VERSION, current[0]);

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        Assertions.assertArrayEquals(current, readWrappedKey(theUser.getId()),
                "A key in the current format is left exactly as it is");
    }

    /**
     * An authentication that did not happen must not touch the wrapping, so a
     * wrong password leaves the key it could not open where it was.
     */
    @Test
    public void testAFailedAuthenticationLeavesAWrappedKeyAlone()
            throws Exception {
        User theUser = createUserWithLegacyWrappedKey("denied_user");
        byte[] legacy = readWrappedKey(theUser.getId());

        Assertions.assertThrows(GeneralSecurityException.class,
                () -> UserDAO.getInstance().authenticateUser(theUser, "not the password"));

        Assertions.assertArrayEquals(legacy, readWrappedKey(theUser.getId()));
    }

    /**
     * The rewrite covers the wrapping and nothing else: a user's credential,
     * their password age and their failed logins are not this method's
     * business.
     */
    @Test
    public void testRewritingTheWrappedKeyLeavesTheCredentialAlone()
            throws Exception {
        User theUser = createUserWithLegacyWrappedKey("credential_user");
        byte[] credential = readStoredCredential(theUser.getId());

        UserDAO.getInstance().authenticateUser(theUser, PASSWORD);

        Assertions.assertArrayEquals(credential, readStoredCredential(theUser.getId()));
    }

    /**
     * A user whose access key is still wrapped in the superseded format.
     */
    private User createUserWithLegacyWrappedKey(final String userName)
            throws Exception {
        User created = UserDAO.getInstance().createUser(getAdminUser(), userName,
                "A User", PASSWORD, userName + "@example.com");

        storeWrappedKey(created.getId(), legacyWrap(PASSWORD, created.getAccessKey().getEncoded()));

        // Read the user back, so that what the test holds is what a login
        // holds: the wrapped key from the database and nothing unwrapped.
        User theUser = UserDAO.getInstance().getByName(userName);
        Assertions.assertTrue(UserPasswordEncryptionHandler.isUpgradeRequired(theUser.getEncodedAccessKey()),
                "The test user should have started with a superseded wrapping");
        return theUser;
    }

    private static byte[] legacyWrap(final String password, final byte[] key)
            throws GeneralSecurityException {
        SecretKey secretKey = SecretKeyFactory.getInstance(LEGACY_ALGORITHM)
                .generateSecret(new PBEKeySpec(password.toCharArray()));

        Cipher cipher = Cipher.getInstance(LEGACY_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey,
                new PBEParameterSpec(LEGACY_SALT, LEGACY_ITERATIONS));
        return cipher.doFinal(key);
    }

    private static void storeWrappedKey(final String userId, final byte[] wrappedKey)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement(STORE_WRAPPED_KEY_SQL)) {
            ps.setBytes(1, wrappedKey);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private static byte[] readWrappedKey(final String userId)
            throws SQLException {
        return readBytes(READ_WRAPPED_KEY_SQL, userId);
    }

    private static byte[] readStoredCredential(final String userId)
            throws SQLException {
        return readBytes(READ_STORED_CREDENTIAL_SQL, userId);
    }

    private static byte[] readBytes(final String sql, final String userId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(), "The user should still be in the database");
                return rs.getBytes(1);
            }
        }
    }
}

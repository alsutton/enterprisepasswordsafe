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

package com.enterprisepasswordsafe.database.schema;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.users.PasswordHasher;
import com.enterprisepasswordsafe.engine.utils.HexConverter;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Arrays;

/**
 * Test cases for upgrading the application_users password storage from the
 * pre-SCHEMA_201212 string format in user_pass (either the hex of an
 * unsalted hash, or hex salt*hash) into the versioned blob format in
 * user_pass_b understood by {@link PasswordHasher}.
 */
public class UsersTableUpgradeTest {

    private static final String UNSALTED_PASSWORD = "legacy-unsalted-password";
    private static final String SALTED_PASSWORD = "legacy-salted-password";
    private static final byte[] TEST_SALT = {0x01, 0x23, 0x45, 0x67};

    private static final String UNSALTED_USER_ID = "LEGACY_UNSALTED_USER";
    private static final String SALTED_USER_ID = "LEGACY_SALTED_USER";

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testLegacyPasswordsAreConvertedToVerifiableBlobs()
            throws Exception {
        // The current schema stores passwords only in the user_pass_b blob
        // column; pre-SCHEMA_201212 databases kept the password as a string
        // in user_pass. Simulate that legacy state.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE application_users ADD COLUMN user_pass VARCHAR(200)");
        }

        insertLegacyUser(UNSALTED_USER_ID, "Legacy Unsalted User",
                HexConverter.fromBytes(md5(UNSALTED_PASSWORD.getBytes(StandardCharsets.UTF_8))));
        insertLegacyUser(SALTED_USER_ID, "Legacy Salted User",
                HexConverter.fromBytes(TEST_SALT) + "*"
                        + HexConverter.fromBytes(md5WithSalt(SALTED_PASSWORD, TEST_SALT)));

        // A schema ID of 201112 skips the 201112 steps (already applied in
        // this simulation) and runs the 201212 ones, where the password
        // storage conversion lives.
        new UsersTable().updateSchema(SchemaVersion.SCHEMA_201112);

        byte[] unsaltedConverted = queryUserPassBlob(UNSALTED_USER_ID);
        Assertions.assertEquals(1, unsaltedConverted[0]);
        Assertions.assertArrayEquals(
                md5(UNSALTED_PASSWORD.getBytes(StandardCharsets.UTF_8)),
                Arrays.copyOfRange(unsaltedConverted, 1, unsaltedConverted.length));
        Assertions.assertTrue(new PasswordHasher().equalsSaltedHash(UNSALTED_PASSWORD, unsaltedConverted));

        byte[] saltedConverted = queryUserPassBlob(SALTED_USER_ID);
        Assertions.assertEquals(2, saltedConverted[0]);
        Assertions.assertEquals(TEST_SALT.length, saltedConverted[1]);
        Assertions.assertArrayEquals(TEST_SALT,
                Arrays.copyOfRange(saltedConverted, 2, 2 + TEST_SALT.length));
        Assertions.assertArrayEquals(
                md5WithSalt(SALTED_PASSWORD, TEST_SALT),
                Arrays.copyOfRange(saltedConverted, 2 + TEST_SALT.length, saltedConverted.length));
        // Regression: the salted conversion used to copy bytes out of the
        // uninitialised destination array instead of into it, producing a
        // zeroed salt and hash that no password could ever verify against.
        Assertions.assertTrue(new PasswordHasher().equalsSaltedHash(SALTED_PASSWORD, saltedConverted));
    }

    private static byte[] md5(final byte[] data)
            throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }

    /**
     * The hash layout the pre-201212 salted passwords used: MD5 over the
     * password bytes followed by the salt bytes, matching
     * {@link PasswordHasher}'s v2 verification.
     */
    private static byte[] md5WithSalt(final String password, final byte[] salt)
            throws Exception {
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] saltedBytes = new byte[passwordBytes.length + salt.length];
        System.arraycopy(passwordBytes, 0, saltedBytes, 0, passwordBytes.length);
        System.arraycopy(salt, 0, saltedBytes, passwordBytes.length, salt.length);
        return MessageDigest.getInstance("MD5").digest(saltedBytes);
    }

    private void insertLegacyUser(final String userId, final String userName, final String legacyPassword)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users(user_id, user_name, user_pass) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userName);
            ps.setString(3, legacyPassword);
            ps.executeUpdate();
        }
    }

    private static byte[] queryUserPassBlob(final String userId)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT user_pass_b FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getBytes(1);
            }
        }
    }
}
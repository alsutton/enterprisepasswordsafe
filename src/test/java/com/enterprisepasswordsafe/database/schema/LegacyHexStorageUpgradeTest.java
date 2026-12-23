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
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Test cases for the schema upgrades that decode the legacy
 * hex-encoded credential storage — {@code application_users.user_pass}
 * and {@code membership.access_key} — into BLOB columns.
 *
 * <p>The hand-rolled hex decoding was replaced with
 * {@link java.util.HexFormat}, which must produce identical bytes for
 * valid input (including upper-case hex, which the old converter
 * accepted by lower-casing its input) and fail fast with an
 * {@link IllegalArgumentException} on malformed input instead of
 * silently decoding it into garbage credential bytes.
 */
public class LegacyHexStorageUpgradeTest {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        // The current schema has no legacy hex columns; add them back
        // so the upgrade paths have something to convert. The seeded
        // rows have NULL in these columns, so the upgrade only touches
        // the rows each test inserts.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE application_users ADD COLUMN user_pass VARCHAR(255)");
            stmt.executeUpdate("ALTER TABLE membership ADD COLUMN access_key VARCHAR(255)");
        }
    }

    @Test
    public void testLegacyHexUserPasswordIsConvertedToBlob()
            throws Exception {
        insertApplicationUser("hexuser1", "Hex User One", "0a1b2c");

        UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112);

        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT user_pass, user_pass_b FROM application_users WHERE user_id = 'hexuser1'")) {
            Assertions.assertTrue(rs.next());
            Assertions.assertEquals("!", rs.getString(1));
            // Type-1 (unsalted) format: version byte 1 followed by the
            // decoded password bytes.
            Assertions.assertArrayEquals(
                    new byte[] { 1, 0x0a, 0x1b, 0x2c },
                    rs.getBytes(2));
        }
    }

    @Test
    public void testInvalidHexUserPasswordFailsTheUpgrade()
            throws Exception {
        // Malformed hex — odd length and non-hex characters — must
        // fail the upgrade loudly rather than store garbage credential
        // bytes, which is what the hand-rolled converter did.
        insertApplicationUser("badhex", "Bad Hex", "nothex!");

        try {
            Assertions.assertThrows(IllegalArgumentException.class,
                    () -> UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112));
        } finally {
            // On the old code the row was "converted" to garbage
            // instead of throwing; remove it so it cannot poison the
            // other tests.
            deleteApplicationUser("badhex");
        }
    }

    @Test
    public void testLegacyHexMembershipKeyIsConvertedToBlob()
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO membership (user_id, group_id, access_key) VALUES (?, ?, ?)")) {
            ps.setString(1, "hexmember");
            ps.setString(2, "hexgroup");
            ps.setString(3, "0A1B2C");
            ps.executeUpdate();
        }

        MembershipTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112);

        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT access_key, akey FROM membership"
                     + " WHERE user_id = 'hexmember' AND group_id = 'hexgroup'")) {
            Assertions.assertTrue(rs.next());
            Assertions.assertEquals("!", rs.getString(1));
            // Upper-case hex must decode identically to lower-case
            // hex: the old converter lower-cased its input, and
            // HexFormat's parse methods accept both cases.
            Assertions.assertArrayEquals(
                    new byte[] { 0x0a, 0x1b, 0x2c },
                    rs.getBytes(2));
        }
    }

    private static void insertApplicationUser(final String userId, final String userName, final String userPass)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, user_pass) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userName);
            ps.setString(3, userPass);
            ps.executeUpdate();
        }
    }

    private static void deleteApplicationUser(final String userId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "DELETE FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            ps.executeUpdate();
        }
    }
}
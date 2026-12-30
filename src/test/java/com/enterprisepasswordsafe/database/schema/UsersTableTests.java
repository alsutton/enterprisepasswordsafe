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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Calendar;

/**
 * Test cases for the {@link UsersTable} upgrade paths not covered by
 * {@link UsersTableUpgradeTest} (user_pass to user_pass_b) or
 * {@link LegacyHexStorageUpgradeTest} (hex decoding of user_pass and
 * membership.access_key):
 *
 * <ul>
 *   <li>{@code schemaUpdateTo201212} must complete — recreating the
 *       modern columns — even when every old-column conversion throws
 *       because the legacy string columns do not exist.</li>
 *   <li>{@code findAffectedUsers}/{@code getKeyById} must convert
 *       hex-encoded access keys, resolve {@code refid...} references
 *       against the legacy keystore table, and tolerate keystore rows
 *       that are missing.</li>
 *   <li>{@code convertPasswordLastChangedStorage} must convert
 *       {@code yyyyMMdd} dates and move the {@code '!'} marker, fall
 *       back to midnight today for malformed dates, and fail loudly on
 *       short dates.</li>
 * </ul>
 *
 * <p>Each test adds the legacy columns it needs and drops them again
 * when it finishes, so the tests are independent of execution order
 * and {@code schemaUpdateTo201212} sees a database without the legacy
 * columns unless the test under discussion provides them.
 */
public class UsersTableTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * schemaUpdateTo201212 recreates every modern column it owns even
     * when all four old-column conversions throw SQLExceptions because
     * the legacy string columns (user_pass, access_key,
     * admin_access_key and pwd_last_changed) do not exist.
     */
    @Test
    public void testSchemaUpdateTo201212CreatesMissingColumnsDespiteOldColumnConversionFailures()
            throws Exception {
        // Simulate a table part-way through the upgrade: none of the
        // columns the 201212 steps are responsible for creating exist.
        try (Statement stmt = connection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN user_pass_b");
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN akey");
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN aakey");
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN last_login_l");
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN pwd_last_changed_l");
        }

        // No legacy column exists in this database (every test drops
        // the ones it added again), so each conversion step must throw
        // and schemaUpdateTo201212 must swallow the failures rather
        // than abort the upgrade.
        Assertions.assertDoesNotThrow(
                () -> UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112));

        // The upgrade must have recreated every column it owns; if any
        // of them were still missing, this SELECT would fail.
        try (Statement stmt = connection().createStatement();
             ResultSet rs = stmt.executeQuery(
                     "SELECT user_id, user_pass_b, akey, aakey, last_login_l,"
                     + " login_attempts, auth_source, disabled, pwd_last_changed_l"
                     + " FROM application_users")) {
            Assertions.assertTrue(rs.next(),
                    "the seeded admin row should still be present after the upgrade");
        }
    }

    /**
     * findAffectedUsers/getKeyById convert hex-encoded access keys
     * (in both cases), resolve {@code refid} references through the
     * legacy keystore table, and store a null blob — with the marker
     * still moved — when the referenced keystore row is missing.
     */
    @Test
    public void testFindAffectedUsersHandlesHexKeysRefidReferencesAndMissingKeystoreRows()
            throws Exception {
        addLegacyColumn("access_key");
        addLegacyColumn("admin_access_key");
        try {
            // The keystore table is not part of the schema registry —
            // it is a legacy table that "refid" references point at —
            // so create a minimal stand-in for the converter.
            try (Statement stmt = connection().createStatement()) {
                stmt.executeUpdate(
                        "CREATE TABLE keystore (key_id VARCHAR(255) NOT NULL, key_data BLOB)");
            }
            insertKeystoreKey("KEY-1", new byte[] { 0x0A, 0x0B, 0x0C, 0x0D });
            insertKeystoreKey("ADMIN-1", new byte[] { 0x77, (byte) 0x88 });

            insertUserWithAccessKeys("HEXKEYUSER", "Hex Key User", "0a1b2c", "AABB");
            // The converter strips the six-character "refid:" prefix
            // before looking the remainder up in the keystore.
            insertUserWithAccessKeys("REFIDUSER", "Refid User", "refid:KEY-1", "refid:ADMIN-1");
            // "refid:MISSING" has no keystore row: the conversion must
            // store a null blob rather than fail the upgrade.
            insertUserWithAccessKeys("NOKEYUSER", "No Key User", "refid:MISSING", "0a0b");

            UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112);

            // Hex storage (lower- and upper-case) decodes to the same
            // bytes and the old column is replaced with the marker.
            assertAccessKeyConversion("HEXKEYUSER",
                    new byte[] { 0x0a, 0x1b, 0x2c },
                    new byte[] { (byte) 0xaa, (byte) 0xbb });
            // refid references resolve to the keystore's key_data.
            assertAccessKeyConversion("REFIDUSER",
                    new byte[] { 0x0A, 0x0B, 0x0C, 0x0D },
                    new byte[] { 0x77, (byte) 0x88 });
            // A missing keystore row yields a null blob, not a failure.
            assertAccessKeyConversion("NOKEYUSER",
                    null,
                    new byte[] { 0x0a, 0x0b });
        } finally {
            deleteApplicationUser("HEXKEYUSER");
            deleteApplicationUser("REFIDUSER");
            deleteApplicationUser("NOKEYUSER");
            dropLegacyColumn("access_key");
            dropLegacyColumn("admin_access_key");
        }
    }

    /**
     * Valid yyyyMMdd values are converted to epoch milliseconds and
     * the old column is replaced with the '!' marker.
     *
     * <p>Note that {@link Calendar#MONTH} is zero-based, so the
     * converter reads the stored month component as-is and interprets
     * every date one month later than it reads: "20120315" lands on
     * 15 April 2012 and "20121225" rolls over into January 2013. The
     * assertions pin that actual behaviour so any change to the
     * conversion is visible.
     */
    @Test
    public void testConvertPasswordLastChangedStorageConvertsValidDatesAndMovesMarkers()
            throws Exception {
        addLegacyColumn("pwd_last_changed");
        try {
            insertUserWithPasswordLastChanged("DATEUSER1", "Date User One", "20120315");
            insertUserWithPasswordLastChanged("DATEUSER2", "Date User Two", "20121225");

            UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112);

            assertPasswordLastChangedStorage("DATEUSER1", "!",
                    millisAtMidnight(2012, Calendar.APRIL, 15));
            assertPasswordLastChangedStorage("DATEUSER2", "!",
                    millisAtMidnight(2013, Calendar.JANUARY, 25));
        } finally {
            deleteApplicationUser("DATEUSER1");
            deleteApplicationUser("DATEUSER2");
            dropLegacyColumn("pwd_last_changed");
        }
    }

    /**
     * Malformed dates that are long enough to substring log and fall
     * back to midnight today; the marker is still moved, so the rows
     * are not reprocessed by a later upgrade run.
     */
    @Test
    public void testConvertPasswordLastChangedStorageFallsBackToCurrentMidnightForMalformedDates()
            throws Exception {
        addLegacyColumn("pwd_last_changed");
        try {
            insertUserWithPasswordLastChanged("BADDATE1", "Bad Date One", "not-a-date");
            insertUserWithPasswordLastChanged("BADDATE2", "Bad Date Two", "12ab34cd");

            // Neither row can mutate the converter's calendar, so both
            // must land on midnight today — the value its calendar was
            // left at after zeroing the time of day.
            long fallback = millisAtMidnightToday();

            UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112);

            assertPasswordLastChangedStorage("BADDATE1", "!", fallback);
            assertPasswordLastChangedStorage("BADDATE2", "!", fallback);
        } finally {
            deleteApplicationUser("BADDATE1");
            deleteApplicationUser("BADDATE2");
            dropLegacyColumn("pwd_last_changed");
        }
    }

    /**
     * A date too short to substring throws
     * {@link StringIndexOutOfBoundsException}, which is not an
     * SQLException, so schemaUpdateTo201212 does not swallow it and
     * the upgrade fails loudly rather than storing garbage. Because
     * the whole update map is built before any UPDATE runs, no
     * partial conversion is applied.
     */
    @Test
    public void testShortPasswordLastChangedDateFailsTheUpgradeLoudly()
            throws Exception {
        addLegacyColumn("pwd_last_changed");
        try {
            insertUserWithPasswordLastChanged("SHORTDATE", "Short Date", "2012");

            Assertions.assertThrows(StringIndexOutOfBoundsException.class,
                    () -> UsersTable.getInstance().updateSchema(SchemaVersion.SCHEMA_201112));

            // The upgrade aborted before applying any updates, so the
            // row must be untouched.
            assertPasswordLastChangedStorage("SHORTDATE", "2012", null);
        } finally {
            deleteApplicationUser("SHORTDATE");
            dropLegacyColumn("pwd_last_changed");
        }
    }

    private static Connection connection()
            throws SQLException {
        return BOMFactory.getCurrentConntection();
    }

    private static void addLegacyColumn(final String name)
            throws SQLException {
        try (Statement stmt = connection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE application_users ADD COLUMN "
                    + name + " VARCHAR(255)");
        }
    }

    private static void dropLegacyColumn(final String name)
            throws SQLException {
        try (Statement stmt = connection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE application_users DROP COLUMN " + name);
        }
    }

    private static void insertKeystoreKey(final String keyId, final byte[] keyData)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "INSERT INTO keystore (key_id, key_data) VALUES (?, ?)")) {
            ps.setString(1, keyId);
            ps.setBytes(2, keyData);
            ps.executeUpdate();
        }
    }

    private static void insertUserWithAccessKeys(final String userId,
            final String userName, final String accessKey, final String adminAccessKey)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, access_key,"
                + " admin_access_key) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userName);
            ps.setString(3, accessKey);
            ps.setString(4, adminAccessKey);
            ps.executeUpdate();
        }
    }

    private static void insertUserWithPasswordLastChanged(final String userId,
            final String userName, final String lastChanged)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, pwd_last_changed)"
                + " VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userName);
            ps.setString(3, lastChanged);
            ps.executeUpdate();
        }
    }

    private static void deleteApplicationUser(final String userId)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "DELETE FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            ps.executeUpdate();
        }
    }

    private static void assertAccessKeyConversion(final String userId,
            final byte[] expectedAkey, final byte[] expectedAakey)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "SELECT access_key, akey, admin_access_key, aakey"
                + " FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(),
                        "user " + userId + " should still exist");
                Assertions.assertEquals("!", rs.getString(1),
                        "access_key marker for " + userId);
                Assertions.assertEquals("!", rs.getString(3),
                        "admin_access_key marker for " + userId);
                if (expectedAkey == null) {
                    Assertions.assertNull(rs.getBytes(2),
                            "akey for " + userId
                            + " should be null when the keystore row is missing");
                } else {
                    Assertions.assertArrayEquals(expectedAkey, rs.getBytes(2),
                            "akey for " + userId);
                }
                Assertions.assertArrayEquals(expectedAakey, rs.getBytes(4),
                        "aakey for " + userId);
            }
        }
    }

    private static void assertPasswordLastChangedStorage(final String userId,
            final String expectedMarker, final Long expectedMillis)
            throws SQLException {
        try (PreparedStatement ps = connection().prepareStatement(
                "SELECT pwd_last_changed, pwd_last_changed_l"
                + " FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(),
                        "user " + userId + " should still exist");
                Assertions.assertEquals(expectedMarker, rs.getString(1),
                        "pwd_last_changed marker for " + userId);
                if (expectedMillis == null) {
                    Assertions.assertNull(rs.getObject(2),
                            "pwd_last_changed_l for " + userId);
                } else {
                    Assertions.assertEquals(expectedMillis.longValue(),
                            rs.getLong(2), "pwd_last_changed_l for " + userId);
                }
            }
        }
    }

    private static long millisAtMidnight(final int year, final int month,
            final int dayOfMonth) {
        Calendar cal = Calendar.getInstance();
        cal.set(year, month, dayOfMonth, 0, 0, 0);
        cal.set(Calendar.MILLISECOND, 0);
        return cal.getTimeInMillis();
    }

    private static long millisAtMidnightToday() {
        Calendar cal = Calendar.getInstance();
        cal.set(Calendar.HOUR_OF_DAY, 0);
        cal.set(Calendar.MINUTE, 0);
        cal.set(Calendar.SECOND, 0);
        cal.set(Calendar.MILLISECOND, 0);
        return cal.getTimeInMillis();
    }
}
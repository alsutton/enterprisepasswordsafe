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

package com.enterprisepasswordsafe.database.schema;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Test cases for upgrading the passwords table from a pre-201112 schema
 * (e.g. the EPS 1.58.15 schema 20041114).
 */
public class PasswordsTableUpgradeTest {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testLegacyDateBasedSchemaVersionIsNormalised() {
        // EPS 1.58.15 used the date-based version 20041114, which is
        // numerically greater than the current schema (201212). It must be
        // normalised to a value older than any known schema so that all
        // upgrade steps are applied.
        Assertions.assertTrue(
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.SCHEMA_20041114)
                        < SchemaVersion.SCHEMA_201112);
        Assertions.assertEquals(SchemaVersion.LEGACY_SCHEMA,
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.SCHEMA_20041114));

        // Current version numbers must be left alone.
        Assertions.assertEquals(SchemaVersion.SCHEMA_201112,
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.SCHEMA_201112));
        Assertions.assertEquals(SchemaVersion.CURRENT_SCHEMA,
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.CURRENT_SCHEMA));
    }

    @Test
    public void testUpgradeFromLegacySchemaAddsLocationIdColumn()
            throws Exception {
        // Simulate the state of a database upgraded from EPS 1.58.15: the
        // passwords table exists but has no location_id column, which the
        // password write and search queries require.
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("ALTER TABLE passwords DROP COLUMN location_id");
        }

        Assertions.assertThrows(SQLException.class,
                PasswordsTableUpgradeTest::queryLocationIdColumn);

        new PasswordsTable().updateSchema(
                SchemaVersion.normalizeSchemaVersion(SchemaVersion.SCHEMA_20041114));

        // The upgrade must have added the missing column.
        Assertions.assertDoesNotThrow(
                PasswordsTableUpgradeTest::queryLocationIdColumn);
    }

    private static void queryLocationIdColumn() throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement();
             ResultSet rs = stmt.executeQuery("SELECT location_id FROM passwords")) {
            Assertions.assertNotNull(rs.getMetaData());
        }
    }
}
